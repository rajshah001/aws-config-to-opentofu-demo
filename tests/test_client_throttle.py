"""Offline tests for throttle back-off in ConfigDiscoveryClient using botocore.stub.Stubber."""

from __future__ import annotations

import inspect
import time
from typing import Any

import botocore.session
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import Stubber

from ac2ot.client import LIST_PAGE_LIMIT, ConfigDiscoveryClient

RESOURCE_TYPE = "AWS::EC2::VPC"
LIST_PARAMS = {"resourceType": RESOURCE_TYPE, "limit": LIST_PAGE_LIMIT}


def _stubbed_client(**kwargs: Any) -> tuple[ConfigDiscoveryClient, Stubber, list[float]]:
    """Return a discovery client over a stubbed Config client plus its recorded sleep delays."""
    session = botocore.session.get_session()
    raw_client = session.create_client(
        "config",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        aws_session_token="testing",
    )
    delays: list[float] = []
    discovery = ConfigDiscoveryClient(client=raw_client, sleep=delays.append, **kwargs)
    return discovery, Stubber(raw_client), delays


def _throttle(stubber: Stubber, method_name: str, **expected_params: Any) -> None:
    stubber.add_client_error(
        method_name,
        service_error_code="ThrottlingException",
        service_message="Rate exceeded",
        expected_params=expected_params,
    )


def test_list_discovered_resources_succeeds_after_two_throttled_calls() -> None:
    discovery, stubber, delays = _stubbed_client()

    for _ in range(2):
        _throttle(stubber, "list_discovered_resources", **LIST_PARAMS)
    stubber.add_response(
        "list_discovered_resources",
        {"resourceIdentifiers": [{"resourceType": RESOURCE_TYPE, "resourceId": "vpc-1"}]},
        LIST_PARAMS,
    )

    with stubber:
        keys = discovery.list_discovered_resources(RESOURCE_TYPE)
        stubber.assert_no_pending_responses()

    assert keys == [{"resourceType": RESOURCE_TYPE, "resourceId": "vpc-1"}]
    assert delays == [0.5, 1.0]


def test_throttle_exhaustion_reraises_last_client_error() -> None:
    discovery, stubber, delays = _stubbed_client()
    # The last code is unique, so it proves the fourth error (not the first) is re-raised.
    codes = ["Throttling", "Throttling", "TooManyRequestsException", "ThrottlingException"]

    for code in codes:
        stubber.add_client_error(
            "list_discovered_resources",
            service_error_code=code,
            expected_params=LIST_PARAMS,
        )

    with stubber, pytest.raises(ClientError) as exc_info:
        discovery.list_discovered_resources(RESOURCE_TYPE)
    stubber.assert_no_pending_responses()

    assert exc_info.value.response["Error"]["Code"] == "ThrottlingException"
    assert delays == [0.5, 1.0, 2.0]


def test_non_throttle_client_error_is_not_retried() -> None:
    discovery, stubber, delays = _stubbed_client()
    stubber.add_client_error(
        "list_discovered_resources",
        service_error_code="AccessDeniedException",
        expected_params=LIST_PARAMS,
    )

    with stubber, pytest.raises(ClientError) as exc_info:
        discovery.list_discovered_resources(RESOURCE_TYPE)
    stubber.assert_no_pending_responses()

    assert exc_info.value.response["Error"]["Code"] == "AccessDeniedException"
    assert delays == []


def test_non_client_error_propagates_on_first_call() -> None:
    calls: list[dict[str, Any]] = []

    class UnreachableConfigClient:
        def list_discovered_resources(self, **params: Any) -> dict[str, Any]:
            calls.append(params)
            raise EndpointConnectionError(endpoint_url="config.us-east-1.amazonaws.com")

    delays: list[float] = []
    discovery = ConfigDiscoveryClient(client=UnreachableConfigClient(), sleep=delays.append)

    with pytest.raises(EndpointConnectionError):
        discovery.list_discovered_resources(RESOURCE_TYPE)

    assert calls == [LIST_PARAMS]
    assert delays == []


@pytest.mark.parametrize(
    ("backoff_seconds", "max_throttle_retries", "expected_delays"),
    [
        (0.5, 5, [0.5, 1.0, 2.0, 4.0, 8.0]),
        (4.0, 3, [4.0, 8.0, 8.0]),
    ],
)
def test_backoff_delay_is_capped_at_eight_seconds(
    backoff_seconds: float, max_throttle_retries: int, expected_delays: list[float]
) -> None:
    discovery, stubber, delays = _stubbed_client(
        backoff_seconds=backoff_seconds,
        max_throttle_retries=max_throttle_retries,
    )
    for _ in range(max_throttle_retries + 1):
        _throttle(stubber, "list_discovered_resources", **LIST_PARAMS)

    with stubber, pytest.raises(ClientError):
        discovery.list_discovered_resources(RESOURCE_TYPE)
    stubber.assert_no_pending_responses()

    assert delays == expected_delays


def test_zero_throttle_retries_makes_one_call() -> None:
    discovery, stubber, delays = _stubbed_client(max_throttle_retries=0)
    # One response is queued and no delay is allowed, so any retry fails the test.
    _throttle(stubber, "list_discovered_resources", **LIST_PARAMS)

    with stubber, pytest.raises(ClientError) as exc_info:
        discovery.list_discovered_resources(RESOURCE_TYPE)
    stubber.assert_no_pending_responses()

    assert exc_info.value.response["Error"]["Code"] == "ThrottlingException"
    assert delays == []


def test_batch_get_resource_config_succeeds_on_retry() -> None:
    discovery, stubber, delays = _stubbed_client()
    keys = [{"resourceType": RESOURCE_TYPE, "resourceId": "vpc-1"}]
    _throttle(stubber, "batch_get_resource_config", resourceKeys=keys)
    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    "resourceType": RESOURCE_TYPE,
                    "resourceId": "vpc-1",
                    "awsRegion": "us-east-1",
                    "configuration": "{}",
                }
            ]
        },
        {"resourceKeys": keys},
    )

    with stubber:
        items = discovery.batch_get_resource_config(keys)
        stubber.assert_no_pending_responses()

    assert [item["resourceId"] for item in items] == ["vpc-1"]
    assert delays == [0.5]


def test_retry_resumes_pagination_with_the_same_next_token() -> None:
    discovery, stubber, delays = _stubbed_client()
    second_page_params = {**LIST_PARAMS, "nextToken": "page-2"}
    stubber.add_response(
        "list_discovered_resources",
        {
            "resourceIdentifiers": [{"resourceType": RESOURCE_TYPE, "resourceId": "vpc-1"}],
            "nextToken": "page-2",
        },
        LIST_PARAMS,
    )
    _throttle(stubber, "list_discovered_resources", **second_page_params)
    stubber.add_response(
        "list_discovered_resources",
        {"resourceIdentifiers": [{"resourceType": RESOURCE_TYPE, "resourceId": "vpc-2"}]},
        second_page_params,
    )

    with stubber:
        keys = discovery.list_discovered_resources(RESOURCE_TYPE)
        stubber.assert_no_pending_responses()

    assert [key["resourceId"] for key in keys] == ["vpc-1", "vpc-2"]
    assert delays == [0.5]


def test_sleep_defaults_to_time_sleep() -> None:
    # Every other test injects ``sleep``, so pin the real default that backs off in production.
    sleep_default = inspect.signature(ConfigDiscoveryClient.__init__).parameters["sleep"].default
    assert sleep_default is time.sleep
