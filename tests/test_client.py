"""Offline tests for ConfigDiscoveryClient using botocore.stub.Stubber."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

import botocore.session
import pytest
from botocore.stub import Stubber

from ac2ot.allowlist import SUPPORTED_CONFIG_TYPES
from ac2ot.client import BATCH_GET_LIMIT, ConfigDiscoveryClient, DiscoveryError
from ac2ot.discovery import (
    dump_discovery,
    load_discovery,
    normalize_config_item,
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


_POLICY_DOCUMENT = (
    '{\n  "Version": "2012-10-17",\n  "Statement": [ {"Effect": "Allow", "Action": "s3:GetObject",'
    ' "Resource": "*"} ]\n}\n'
)
_SUPERSEDED_DOCUMENT = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*"}]}'


def _raw_iam_policy_configuration(policy_version_list: list[dict[str, Any]]) -> str:
    """Serialize an ``AWS::IAM::Policy`` configuration the way AWS Config returns it."""
    return json.dumps(
        {
            "policyName": "example-platform-readonly",
            "policyId": "ANPAEXAMPLE0000000001",
            "arn": "arn:aws:iam::123456789012:policy/example-platform-readonly",
            "path": "/",
            "defaultVersionId": "v2",
            "attachmentCount": 1,
            "isAttachable": True,
            "description": "Read-only inventory access for the platform team",
            "tags": [
                {"key": "team", "value": "platform"},
                {"key": "cost-center", "value": "canary-policy-tag-value-001"},
            ],
            "policyVersionList": policy_version_list,
        }
    )


def test_iam_policy_document_survives_discover_and_snapshot_round_trip(tmp_path: Path) -> None:
    raw_client, stubber = _make_stubbed_config_client()
    key = {"resourceType": "AWS::IAM::Policy", "resourceId": "ANPAEXAMPLE0000000001"}
    stubber.add_response(
        "list_discovered_resources",
        {"resourceIdentifiers": [key]},
        {"resourceType": "AWS::IAM::Policy", "limit": 100},
    )
    stubber.add_response(
        "batch_get_resource_config",
        {
            "baseConfigurationItems": [
                {
                    **key,
                    "resourceName": "example-platform-readonly",
                    "awsRegion": "global",
                    "configuration": _raw_iam_policy_configuration(
                        [
                            {
                                "document": quote(_SUPERSEDED_DOCUMENT),
                                "versionId": "v1",
                                "isDefaultVersion": False,
                            },
                            {
                                "document": quote(_POLICY_DOCUMENT),
                                "versionId": "v2",
                                "isDefaultVersion": True,
                            },
                        ]
                    ),
                }
            ]
        },
        {"resourceKeys": [key]},
    )

    with stubber:
        doc = ConfigDiscoveryClient(client=raw_client).discover(resource_types=["AWS::IAM::Policy"])
        stubber.assert_no_pending_responses()

    expected_configuration = {
        "policyName": "example-platform-readonly",
        "path": "/",
        "description": "Read-only inventory access for the platform team",
        "policyVersion.document": _POLICY_DOCUMENT,
    }
    policy = doc.resources[0]
    assert policy.configuration == expected_configuration
    assert policy.has_tags is True
    assert policy.tag_count == 2

    snapshot = tmp_path / "discovery.json"
    dump_discovery(doc, snapshot)
    assert "canary-policy-tag-value-001" not in snapshot.read_text(encoding="utf-8")
    assert load_discovery(snapshot).resources[0].configuration == expected_configuration


@pytest.mark.parametrize(
    ("policy_version_list", "expected_document"),
    [
        # AWS Config records each policy version's document URL-encoded.
        pytest.param(
            [
                {"document": quote(_SUPERSEDED_DOCUMENT), "isDefaultVersion": False},
                {"document": quote(_POLICY_DOCUMENT), "isDefaultVersion": True},
            ],
            _POLICY_DOCUMENT,
            id="url-encoded-default-version-is-decoded",
        ),
        pytest.param(
            [{"document": _POLICY_DOCUMENT, "isDefaultVersion": True}],
            _POLICY_DOCUMENT,
            id="plain-json-document-is-never-trimmed",
        ),
        pytest.param(
            [{"document": quote(_SUPERSEDED_DOCUMENT), "versionId": "v1"}],
            None,
            id="no-default-version",
        ),
        pytest.param([{"document": "  ", "isDefaultVersion": True}], None, id="blank-document"),
        pytest.param([], None, id="no-versions"),
    ],
)
def test_normalize_config_item_retains_default_iam_policy_document(
    policy_version_list: list[dict[str, Any]],
    expected_document: str | None,
) -> None:
    raw_item = {
        "resourceType": "AWS::IAM::Policy",
        "resourceId": "ANPAEXAMPLE0000000001",
        "configuration": json.dumps({"policyVersionList": policy_version_list}),
    }
    resource, _ = normalize_config_item(raw_item)
    assert resource.configuration.get("policyVersion.document") == expected_document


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
