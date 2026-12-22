"""Tests for the single AWS Config -> OpenTofu allowlist mapping table."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ac2ot.allowlist import (
    ALLOWLIST,
    SAFE_CONFIG_KEYS,
    SUPPORTED_CONFIG_TYPES,
    lookup_spec,
)
from ac2ot.discovery import DiscoveryDocument, normalize_config_item
from ac2ot.generator import generate_imports

EXPECTED_MAPPINGS = [
    ("AWS::EC2::Instance", "aws_instance", "id"),
    ("AWS::EC2::SecurityGroup", "aws_security_group", "id"),
    ("AWS::EC2::VPC", "aws_vpc", "id"),
    ("AWS::EC2::Subnet", "aws_subnet", "id"),
    ("AWS::S3::Bucket", "aws_s3_bucket", "bucket"),
    ("AWS::IAM::Role", "aws_iam_role", "name"),
    ("AWS::DynamoDB::Table", "aws_dynamodb_table", "name"),
    ("AWS::RDS::DBInstance", "aws_db_instance", "identifier"),
    ("AWS::EKS::Cluster", "aws_eks_cluster", "name"),
]


def test_allowlist_contains_exact_nine_supported_types() -> None:
    assert len(ALLOWLIST) == 9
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


@pytest.mark.parametrize(
    "unsupported_type",
    [
        "AWS::Lambda::Function",
        "AWS::SQS::Queue",
        "AWS::KMS::Key",
        "AWS::SNS::Topic",
        "",
    ],
)
def test_lookup_spec_returns_none_for_unsupported_types(unsupported_type: str) -> None:
    assert lookup_spec(unsupported_type) is None


def test_rds_dbinstance_imports_by_db_instance_identifier() -> None:
    spec = lookup_spec("AWS::RDS::DBInstance")
    assert spec is not None
    assert spec.import_id_sources == (
        "configuration.dBInstanceIdentifier",
        "resourceName",
        "resourceId",
    )


def test_rds_dbinstance_maps_only_fields_that_round_trip_as_hcl() -> None:
    spec = lookup_spec("AWS::RDS::DBInstance")
    assert spec is not None
    # Discovery keeps only top-level string configuration members. Storage, port, backup
    # retention, the flags, and the subnet/parameter/option groups arrive as numbers,
    # booleans, nested objects, or lists, so they do not round-trip and are not mapped.
    assert [hcl_attr for hcl_attr, _ in spec.identity_fields] == [
        "engine",
        "instance_class",
        "storage_type",
        "db_name",
        "kms_key_id",
    ]


def test_rds_dbinstance_renders_only_string_members_of_a_real_config_item(
    fixture_rds_dbinstance_path: Path,
    tmp_path: Path,
) -> None:
    item = json.loads(fixture_rds_dbinstance_path.read_text(encoding="utf-8"))[0]
    # AWS Config's BatchGetResourceConfig API returns `configuration` as a JSON string.
    item["configuration"] = json.dumps(item["configuration"])
    resource, _ = normalize_config_item(item)
    generate_imports(DiscoveryDocument(resources=(resource,)), tmp_path)
    rendered = (tmp_path / "aws_db_instance.tf").read_text(encoding="utf-8")

    assert (
        'resource "aws_db_instance" "database_1" {\n'
        '  engine         = "postgres"\n'
        '  instance_class = "db.t3.micro"\n'
        '  storage_type   = "gp3"\n'
        '  db_name        = "appdb"\n'
        '  kms_key_id     = "arn:aws:kms:us-east-1:123456789012:key/'
        '11111111-2222-3333-4444-555555555555"\n'
        "}\n"
    ) in rendered
    # Read-only or sensitive values never render: username, endpoint address, ARN, status.
    for value in ("app_admin", "rds.amazonaws.com", "arn:aws:rds", "available"):
        assert value not in rendered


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
