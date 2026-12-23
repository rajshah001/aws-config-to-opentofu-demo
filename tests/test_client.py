"""Offline tests for ConfigDiscoveryClient using botocore.stub.Stubber."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import botocore.session
import pytest
from botocore.stub import Stubber

from ac2ot.allowlist import SUPPORTED_CONFIG_TYPES
from ac2ot.client import BATCH_GET_LIMIT, ConfigDiscoveryClient, DiscoveryError
from ac2ot.discovery import (
    dump_discovery,
    load_discovery,
    parse_resource_types,
    parse_tag_filters,
)


def _make_stubbed_config_client(region: str = "us-east-1") -> tuple[Any, Stubber]:
    session = botocore.session.get_session()
    raw_client = session.create_client(
        "config",
        region_name=region,
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        aws_session_token="testing",
    )
    return raw_client, Stubber(raw_client)


def test_two_page_pagination_and_batch_get_via_stubber() -> None:
    raw_client, stubber = _make_stubbed_config_client("us-east-1")

    stubber.add_response(
        "list_discovered_resources",
        {
            "resourceIdentifiers": [
                {"resourceType": "AWS::EC2::VPC", "resourceId": "vpc-0001"},
                {"resourceType": "AWS::EC2::VPC", "resourceId": "vpc-0002"},
            ],
            "nextToken": "page-2-token",
        },
        {"resourceType": "AWS::EC2::VPC", "limit": 100},
    )
    stubber.add_response(
        "list_discovered_resources",
        {
            "resourceIdentifiers": [
                {"resourceType": "AWS::EC2::VPC", "resourceId": "vpc-0003"},
            ],
        },
        {"resourceType": "AWS::EC2::VPC", "limit": 100, "nextToken": "page-2-token"},
    )
    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    "resourceType": "AWS::EC2::VPC",
                    "resourceId": "vpc-0001",
                    "awsRegion": "us-east-1",
                    "configuration": json.dumps(
                        {
                            "cidrBlock": "10.0.0.0/16",
                            "tags": [{"key": "team", "value": "platform"}],
                        }
                    ),
                },
                {
                    "resourceType": "AWS::EC2::VPC",
                    "resourceId": "vpc-0002",
                    "awsRegion": "us-east-1",
                    "configuration": json.dumps(
                        {
                            "cidrBlock": "10.1.0.0/16",
                            "tags": [{"key": "team", "value": "platform"}],
                        }
                    ),
                },
                {
                    "resourceType": "AWS::EC2::VPC",
                    "resourceId": "vpc-0003",
                    "awsRegion": "us-east-1",
                    "configuration": json.dumps(
                        {
                            "cidrBlock": "10.2.0.0/16",
                            "tags": [{"key": "team", "value": "platform"}],
                        }
                    ),
                },
            ],
        },
        {
            "resourceKeys": [
                {"resourceType": "AWS::EC2::VPC", "resourceId": "vpc-0001"},
                {"resourceType": "AWS::EC2::VPC", "resourceId": "vpc-0002"},
                {"resourceType": "AWS::EC2::VPC", "resourceId": "vpc-0003"},
            ]
        },
    )

    with stubber:
        discovery = ConfigDiscoveryClient(client=raw_client).discover(
            resource_types=["AWS::EC2::VPC"],
            tag_filters={"team": "platform"},
        )
        stubber.assert_no_pending_responses()

    assert discovery.region == "us-east-1"
    assert discovery.tag_filter_count == 1
    assert [r.resource_id for r in discovery.resources] == ["vpc-0001", "vpc-0002", "vpc-0003"]
    assert all(r.has_tags and r.tag_count == 1 for r in discovery.resources)
    assert discovery.resources[0].configuration == {"cidrBlock": "10.0.0.0/16"}


def test_repeated_next_token_raises_discovery_error() -> None:
    raw_client, stubber = _make_stubbed_config_client()

    stubber.add_response(
        "list_discovered_resources",
        {
            "resourceIdentifiers": [{"resourceType": "AWS::EC2::VPC", "resourceId": "vpc-1"}],
            "nextToken": "stuck-token",
        },
        {"resourceType": "AWS::EC2::VPC", "limit": 100},
    )
    stubber.add_response(
        "list_discovered_resources",
        {
            "resourceIdentifiers": [{"resourceType": "AWS::EC2::VPC", "resourceId": "vpc-2"}],
            "nextToken": "stuck-token",
        },
        {"resourceType": "AWS::EC2::VPC", "limit": 100, "nextToken": "stuck-token"},
    )

    with stubber, pytest.raises(DiscoveryError, match="repeated nextToken"):
        ConfigDiscoveryClient(client=raw_client).list_discovered_resources("AWS::EC2::VPC")


def test_batch_get_chunks_over_100_keys() -> None:
    raw_client, stubber = _make_stubbed_config_client()
    total_keys = BATCH_GET_LIMIT + 5
    keys = [
        {"resourceType": "AWS::S3::Bucket", "resourceId": f"example-bucket-{i:03d}"}
        for i in range(total_keys)
    ]

    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    "resourceType": "AWS::S3::Bucket",
                    "resourceId": k["resourceId"],
                    "resourceName": k["resourceId"],
                    "awsRegion": "us-east-1",
                    "configuration": "{}",
                }
                for k in keys[:BATCH_GET_LIMIT]
            ],
        },
        {"resourceKeys": keys[:BATCH_GET_LIMIT]},
    )
    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    "resourceType": "AWS::S3::Bucket",
                    "resourceId": k["resourceId"],
                    "resourceName": k["resourceId"],
                    "awsRegion": "us-east-1",
                    "configuration": "{}",
                }
                for k in keys[BATCH_GET_LIMIT:]
            ],
        },
        {"resourceKeys": keys[BATCH_GET_LIMIT:]},
    )

    with stubber:
        items = ConfigDiscoveryClient(client=raw_client).batch_get_resource_config(keys)
        stubber.assert_no_pending_responses()

    assert len(items) == total_keys


def test_batch_get_retries_unprocessed_keys_then_succeeds() -> None:
    raw_client, stubber = _make_stubbed_config_client()
    keys = [
        {"resourceType": "AWS::S3::Bucket", "resourceId": "bucket-a"},
        {"resourceType": "AWS::S3::Bucket", "resourceId": "bucket-b"},
    ]

    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    "resourceType": "AWS::S3::Bucket",
                    "resourceId": "bucket-a",
                    "resourceName": "bucket-a",
                    "configuration": "{}",
                }
            ],
            "unprocessedResourceKeys": [
                {"resourceType": "AWS::S3::Bucket", "resourceId": "bucket-b"}
            ],
        },
        {"resourceKeys": keys},
    )
    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    "resourceType": "AWS::S3::Bucket",
                    "resourceId": "bucket-b",
                    "resourceName": "bucket-b",
                    "configuration": "{}",
                }
            ],
        },
        {"resourceKeys": [{"resourceType": "AWS::S3::Bucket", "resourceId": "bucket-b"}]},
    )

    with stubber:
        items = ConfigDiscoveryClient(client=raw_client).batch_get_resource_config(keys)
        stubber.assert_no_pending_responses()

    assert [item["resourceId"] for item in items] == ["bucket-a", "bucket-b"]


def test_batch_get_raises_when_unprocessed_retries_exhausted() -> None:
    raw_client, stubber = _make_stubbed_config_client()
    keys = [{"resourceType": "AWS::S3::Bucket", "resourceId": "bucket-stuck"}]

    for _ in range(2):
        stubber.add_response(
            "batch_get_resource_config",
            {
                "baseConfigurationItems": [],
                "unprocessedResourceKeys": keys,
            },
            {"resourceKeys": keys},
        )

    with stubber, pytest.raises(DiscoveryError, match="unprocessed"):
        ConfigDiscoveryClient(
            client=raw_client,
            max_unprocessed_retries=1,
        ).batch_get_resource_config(keys)


def test_tag_filtering_excludes_missing_and_mismatched_tags(tmp_path: Path) -> None:
    raw_client, stubber = _make_stubbed_config_client()

    stubber.add_response(
        "list_discovered_resources",
        {
            "resourceIdentifiers": [
                {"resourceType": "AWS::S3::Bucket", "resourceId": "matched-bucket"},
                {"resourceType": "AWS::S3::Bucket", "resourceId": "wrong-team-bucket"},
                {"resourceType": "AWS::S3::Bucket", "resourceId": "untagged-bucket"},
            ]
        },
        {"resourceType": "AWS::S3::Bucket", "limit": 100},
    )
    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    "resourceType": "AWS::S3::Bucket",
                    "resourceId": "matched-bucket",
                    "resourceName": "matched-bucket",
                    "configuration": "{}",
                    "supplementaryConfiguration": {
                        "Tags": json.dumps(
                            [
                                {"key": "team", "value": "platform"},
                                {"key": "secret-owner", "value": "canary-do-not-write"},
                            ]
                        )
                    },
                },
                {
                    "resourceType": "AWS::S3::Bucket",
                    "resourceId": "wrong-team-bucket",
                    "resourceName": "wrong-team-bucket",
                    "configuration": "{}",
                    "supplementaryConfiguration": {
                        "Tags": json.dumps([{"key": "team", "value": "marketing"}])
                    },
                },
                {
                    "resourceType": "AWS::S3::Bucket",
                    "resourceId": "untagged-bucket",
                    "resourceName": "untagged-bucket",
                    "configuration": "{}",
                },
            ],
        },
        {
            "resourceKeys": [
                {"resourceType": "AWS::S3::Bucket", "resourceId": "matched-bucket"},
                {"resourceType": "AWS::S3::Bucket", "resourceId": "wrong-team-bucket"},
                {"resourceType": "AWS::S3::Bucket", "resourceId": "untagged-bucket"},
            ]
        },
    )

    with stubber:
        doc = ConfigDiscoveryClient(client=raw_client).discover(
            resource_types=["AWS::S3::Bucket"],
            tag_filters={"team": "platform"},
        )
        stubber.assert_no_pending_responses()

    assert [r.resource_id for r in doc.resources] == ["matched-bucket"]
    assert doc.resources[0].has_tags is True
    assert doc.resources[0].tag_count == 2

    out_file = tmp_path / "discovery.json"
    dump_discovery(doc, out_file)
    written_text = out_file.read_text(encoding="utf-8")
    assert "canary-do-not-write" not in written_text
    assert "secret-owner" not in written_text
    assert "platform" not in written_text


def test_missing_tags_preserved_when_no_tag_filter_given() -> None:
    raw_client, stubber = _make_stubbed_config_client()

    stubber.add_response(
        "list_discovered_resources",
        {
            "resourceIdentifiers": [
                {"resourceType": "AWS::DynamoDB::Table", "resourceId": "untagged-table"},
            ]
        },
        {"resourceType": "AWS::DynamoDB::Table", "limit": 100},
    )
    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    "resourceType": "AWS::DynamoDB::Table",
                    "resourceId": "untagged-table",
                    "resourceName": "untagged-table",
                    "configuration": json.dumps({"tableName": "untagged-table"}),
                }
            ],
        },
        {
            "resourceKeys": [
                {"resourceType": "AWS::DynamoDB::Table", "resourceId": "untagged-table"}
            ]
        },
    )

    with stubber:
        doc = ConfigDiscoveryClient(client=raw_client).discover(
            resource_types=["AWS::DynamoDB::Table"],
        )
        stubber.assert_no_pending_responses()

    assert len(doc.resources) == 1
    assert doc.resources[0].has_tags is False
    assert doc.resources[0].tag_count == 0


def test_discover_retains_events_rule_fields_and_strips_tags(tmp_path: Path) -> None:
    raw_client, stubber = _make_stubbed_config_client()
    rule_name = "example-nightly-maintenance"
    rule_key = {"resourceType": "AWS::Events::Rule", "resourceId": rule_name}
    event_pattern = (
        '{"source":["aws.ec2"],"detail-type":["EC2 Instance State-change Notification"]}'
    )
    stubber.add_response(
        "list_discovered_resources",
        {"resourceIdentifiers": [rule_key]},
        {"resourceType": "AWS::Events::Rule", "limit": 100},
    )
    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    **rule_key,
                    "resourceName": rule_name,
                    "awsRegion": "us-east-1",
                    # AWS Config delivers `configuration` as a JSON string, with the event
                    # pattern nested inside it as a second JSON string.
                    "configuration": json.dumps(
                        {
                            "name": rule_name,
                            "arn": f"arn:aws:events:us-east-1:111122223333:rule/{rule_name}",
                            "scheduleExpression": "cron(0 3 * * ? *)",
                            "eventPattern": event_pattern,
                            "state": "DISABLED",
                            "description": "Example maintenance window",
                            "eventBusName": "default",
                            "roleArn": None,
                            "targets": [
                                {
                                    "id": "Target0",
                                    "arn": "arn:aws:lambda:us-east-1:111122223333:function:"
                                    "canary-events-rule-target",
                                }
                            ],
                            "tags": [
                                {"key": "team", "value": "platform"},
                                {"key": "cost-center", "value": "canary-events-rule-tag"},
                            ],
                        }
                    ),
                }
            ]
        },
        {"resourceKeys": [rule_key]},
    )

    with stubber:
        doc = ConfigDiscoveryClient(client=raw_client).discover(
            resource_types=["AWS::Events::Rule"],
            tag_filters={"team": "platform"},
        )
        stubber.assert_no_pending_responses()

    (resource,) = doc.resources
    assert resource.has_tags is True
    assert resource.tag_count == 2
    # Only the allowlisted fields survive; arn, eventBusName, roleArn, and targets are dropped.
    assert resource.configuration == {
        "name": "example-nightly-maintenance",
        "scheduleExpression": "cron(0 3 * * ? *)",
        "eventPattern": event_pattern,
        "state": "DISABLED",
        "description": "Example maintenance window",
    }

    out_file = tmp_path / "discovery.json"
    dump_discovery(doc, out_file)
    # Raw tag keys and values and the unmapped target never reach the snapshot.
    written = out_file.read_text(encoding="utf-8")
    assert "cost-center" not in written
    assert "canary-events-rule" not in written
    assert "platform" not in written
    # The written snapshot must reload losslessly so generate can render the same rule.
    (reloaded,) = load_discovery(out_file).resources
    assert reloaded.configuration == resource.configuration


def test_empty_discovery_skips_batch_get_and_defaults_to_allowlist() -> None:
    raw_client, stubber = _make_stubbed_config_client("us-west-2")

    for config_type in SUPPORTED_CONFIG_TYPES:
        stubber.add_response(
            "list_discovered_resources",
            {"resourceIdentifiers": []},
            {"resourceType": config_type, "limit": 100},
        )

    with stubber:
        doc = ConfigDiscoveryClient(client=raw_client).discover()
        stubber.assert_no_pending_responses()

    assert doc.region == "us-west-2"
    assert doc.requested_types == SUPPORTED_CONFIG_TYPES
    assert doc.resources == ()


def test_parse_tag_filters_repeatable_and_comma_separated() -> None:
    assert parse_tag_filters(["team=platform,env=prod", "tier=core"]) == {
        "team": "platform",
        "env": "prod",
        "tier": "core",
    }


@pytest.mark.parametrize("bad_tag", ["team", "=value", "key=", "", "team=platform,"])
def test_parse_tag_filters_rejects_malformed_input_without_echoing_value(bad_tag: str) -> None:
    with pytest.raises(ValueError) as exc_info:
        parse_tag_filters([bad_tag])
    if bad_tag:
        assert "value" not in str(exc_info.value) or "key=value" in str(exc_info.value)


def test_parse_resource_types_deduplicates_and_sorts() -> None:
    parsed = parse_resource_types(["AWS::S3::Bucket,AWS::EC2::VPC", "AWS::S3::Bucket"])
    assert parsed == ("AWS::EC2::VPC", "AWS::S3::Bucket")


def test_extract_tags_handles_uppercase_eks_dict_and_bucket_tagging() -> None:
    from ac2ot.discovery import extract_tags

    uppercase_ec2 = {
        "configuration": json.dumps({"tags": [{"Key": "team", "Value": "platform"}]}),
    }
    assert extract_tags(uppercase_ec2) == {"team": "platform"}

    eks_dict = {
        "configuration": json.dumps({"tags": {"team": "platform", "env": "prod"}}),
    }
    assert extract_tags(eks_dict) == {"team": "platform", "env": "prod"}

    bucket_tagging = {
        "supplementaryConfiguration": {
            "BucketTaggingConfiguration": json.dumps({"tagSets": [{"tags": {"team": "platform"}}]})
        }
    }
    assert extract_tags(bucket_tagging) == {"team": "platform"}

    malformed_config = {"configuration": "{not-valid-json"}
    assert extract_tags(malformed_config) == {}
