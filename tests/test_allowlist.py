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
    ("AWS::EC2::NatGateway", "aws_nat_gateway", "id"),
    ("AWS::ECR::Repository", "aws_ecr_repository", "name"),
    ("AWS::S3::Bucket", "aws_s3_bucket", "bucket"),
    ("AWS::IAM::Role", "aws_iam_role", "name"),
    ("AWS::DynamoDB::Table", "aws_dynamodb_table", "name"),
    ("AWS::EKS::Cluster", "aws_eks_cluster", "name"),
]


def test_allowlist_contains_exact_ten_supported_types() -> None:
    assert len(ALLOWLIST) == 10
    assert set(ALLOWLIST.keys()) == {row[0] for row in EXPECTED_MAPPINGS}


@pytest.mark.parametrize(
    ("config_type", "import_id_sources", "identity_fields"),
    [
        (
            "AWS::EC2::NatGateway",
            ("resourceId",),
            (
                ("subnet_id", ("configuration.subnetId",)),
                ("connectivity_type", ("configuration.connectivityType",)),
            ),
        ),
        (
            "AWS::ECR::Repository",
            ("configuration.RepositoryName", "resourceName"),
            (
                ("name", ("configuration.RepositoryName", "resourceName")),
                ("image_tag_mutability", ("configuration.ImageTagMutability",)),
            ),
        ),
    ],
)
def test_allowlist_paths_match_aws_config_configuration_key_names(
    config_type: str,
    import_id_sources: tuple[str, ...],
    identity_fields: tuple[tuple[str, tuple[str, ...]], ...],
) -> None:
    spec = lookup_spec(config_type)
    assert spec is not None
    assert spec.import_id_sources == import_id_sources
    assert spec.identity_fields == identity_fields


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


@pytest.mark.parametrize(
    "unsupported_type",
    [
        "AWS::RDS::DBInstance",
        "AWS::Lambda::Function",
        "AWS::SQS::Queue",
        "AWS::KMS::Key",
        "AWS::SNS::Topic",
        "AWS::EC2::InternetGateway",
        "AWS::ECR::RepositoryCreationTemplate",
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
