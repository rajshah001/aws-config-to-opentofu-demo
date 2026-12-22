"""Tests for the single AWS Config -> OpenTofu allowlist mapping table."""

from __future__ import annotations

import pytest

from ac2ot.allowlist import (
    ALLOWLIST,
    SAFE_CONFIG_KEYS,
    SUPPORTED_CONFIG_TYPES,
    lookup_spec,
)

EXPECTED_MAPPINGS = [
    ("AWS::EC2::Instance", "aws_instance", "id"),
    ("AWS::EC2::SecurityGroup", "aws_security_group", "id"),
    ("AWS::EC2::VPC", "aws_vpc", "id"),
    ("AWS::EC2::Subnet", "aws_subnet", "id"),
    ("AWS::EC2::RouteTable", "aws_route_table", "id"),
    ("AWS::EC2::Volume", "aws_ebs_volume", "id"),
    ("AWS::S3::Bucket", "aws_s3_bucket", "bucket"),
    ("AWS::IAM::Role", "aws_iam_role", "name"),
    ("AWS::DynamoDB::Table", "aws_dynamodb_table", "name"),
    ("AWS::EKS::Cluster", "aws_eks_cluster", "name"),
]


def test_allowlist_contains_exact_ten_supported_types() -> None:
    assert len(ALLOWLIST) == 10
    assert set(ALLOWLIST.keys()) == {row[0] for row in EXPECTED_MAPPINGS}


@pytest.mark.parametrize(("config_type", "tf_resource", "id_attribute"), EXPECTED_MAPPINGS)
def test_allowlist_mapping_entry(
    config_type: str,
    tf_resource: str,
    id_attribute: str,
) -> None:
    spec = lookup_spec(config_type)
    assert spec is not None
    assert spec.config_type == config_type
    assert spec.tf_resource == tf_resource
    assert spec.id_attribute == id_attribute
    assert len(spec.import_id_sources) >= 1
    assert len(spec.identity_fields) >= 1


@pytest.mark.parametrize("config_type", ["AWS::EC2::RouteTable", "AWS::EC2::Volume"])
def test_ec2_routetable_and_volume_import_by_resource_id(config_type: str) -> None:
    spec = lookup_spec(config_type)
    assert spec is not None
    assert spec.import_id_sources == ("resourceId",)


def test_ec2_routetable_maps_only_vpc_id() -> None:
    spec = lookup_spec("AWS::EC2::RouteTable")
    assert spec is not None
    # Routes and associations arrive as nested lists and tags are never rendered,
    # so only the VPC membership maps.
    assert spec.identity_fields == (("vpc_id", ("configuration.vpcId",)),)


def test_ec2_volume_maps_only_fields_that_round_trip_as_hcl() -> None:
    spec = lookup_spec("AWS::EC2::Volume")
    assert spec is not None
    # aws_ebs_volume takes `type`; AWS Config records the volume type as volumeType.
    # State, attachments, timestamps, ARNs, and tags stay out of the skeleton.
    assert spec.identity_fields == (
        ("availability_zone", ("configuration.availabilityZone", "availabilityZone")),
        ("size", ("configuration.size",)),
        ("type", ("configuration.volumeType",)),
        ("encrypted", ("configuration.encrypted",)),
        ("kms_key_id", ("configuration.kmsKeyId",)),
    )


@pytest.mark.parametrize(
    "unsupported_type",
    [
        "AWS::RDS::DBInstance",
        "AWS::Lambda::Function",
        "AWS::SQS::Queue",
        "AWS::KMS::Key",
        "AWS::SNS::Topic",
        "",
    ],
)
def test_lookup_spec_returns_none_for_unsupported_types(unsupported_type: str) -> None:
    assert lookup_spec(unsupported_type) is None


def test_allowlist_is_immutable() -> None:
    with pytest.raises(TypeError):
        ALLOWLIST["AWS::RDS::DBInstance"] = ALLOWLIST["AWS::S3::Bucket"]  # type: ignore[index]


def test_supported_config_types_is_sorted_and_matches_allowlist() -> None:
    assert tuple(sorted(ALLOWLIST.keys())) == SUPPORTED_CONFIG_TYPES


def test_safe_config_keys_never_include_raw_tags() -> None:
    assert "tags" not in SAFE_CONFIG_KEYS
    assert "tagList" not in SAFE_CONFIG_KEYS
    assert "cidrBlock" in SAFE_CONFIG_KEYS
    assert "vpcId" in SAFE_CONFIG_KEYS
    assert "roleName" in SAFE_CONFIG_KEYS
