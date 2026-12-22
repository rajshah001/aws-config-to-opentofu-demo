"""Tests for OpenTofu import rendering, sanitization, canonical HCL, and determinism."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from ac2ot.allowlist import ALLOWLIST
from ac2ot.discovery import DiscoveredResource, DiscoveryDocument, load_discovery
from ac2ot.generator import (
    assign_hcl_labels,
    generate_imports,
    hcl_quote,
    render_tf_file,
    sanitize_hcl_name,
)


@pytest.mark.parametrize(
    ("raw", "fallback", "expected"),
    [
        ("app-web-sg", "", "app_web_sg"),
        ("My.Prod/Bucket:01", "", "my_prod_bucket_01"),
        ("123-leading-digit", "", "r_123_leading_digit"),
        ("---", "sg-001", "sg_001"),
        ("", "", "r_resource"),
        ("___weird___name___", "", "weird_name"),
    ],
)
def test_sanitize_hcl_name(raw: str, fallback: str, expected: str) -> None:
    assert sanitize_hcl_name(raw, fallback=fallback) == expected


def test_sanitize_hcl_name_truncates_long_names_deterministically() -> None:
    long_name = "a" * 90
    first = sanitize_hcl_name(long_name)
    second = sanitize_hcl_name(long_name)
    assert first == second
    assert len(first) <= 64
    assert first != sanitize_hcl_name("a" * 89 + "b")


def test_hcl_quote_escapes_special_sequences() -> None:
    quoted = hcl_quote('val "with" \\ ${interp} %{dir}\nline2')
    assert quoted == '"val \\"with\\" \\\\ $${interp} %%{dir}\\nline2"'


KMS_KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"


@pytest.mark.parametrize(
    ("config_type", "resource", "expected_import_id", "expected_snippet"),
    [
        (
            "AWS::EC2::Instance",
            DiscoveredResource(
                resource_type="AWS::EC2::Instance",
                resource_id="i-0001",
                configuration={"imageId": "ami-0001", "instanceType": "t3.micro"},
            ),
            "i-0001",
            '  ami           = "ami-0001"\n  instance_type = "t3.micro"',
        ),
        (
            "AWS::EC2::SecurityGroup",
            DiscoveredResource(
                resource_type="AWS::EC2::SecurityGroup",
                resource_id="sg-0001",
                resource_name="web-sg",
                configuration={"groupName": "web-sg", "vpcId": "vpc-0001"},
            ),
            "sg-0001",
            '  name   = "web-sg"\n  vpc_id = "vpc-0001"',
        ),
        (
            "AWS::EC2::VPC",
            DiscoveredResource(
                resource_type="AWS::EC2::VPC",
                resource_id="vpc-0001",
                configuration={"cidrBlock": "10.0.0.0/16"},
            ),
            "vpc-0001",
            '  cidr_block = "10.0.0.0/16"',
        ),
        (
            "AWS::EC2::Subnet",
            DiscoveredResource(
                resource_type="AWS::EC2::Subnet",
                resource_id="subnet-0001",
                availability_zone="us-east-1b",
                configuration={"vpcId": "vpc-0001", "cidrBlock": "10.0.1.0/24"},
            ),
            "subnet-0001",
            '  vpc_id            = "vpc-0001"\n  cidr_block        = "10.0.1.0/24"',
        ),
        (
            "AWS::EC2::RouteTable",
            DiscoveredResource(
                resource_type="AWS::EC2::RouteTable",
                resource_id="rtb-0001",
                resource_name="example-rt",
                configuration={"routeTableId": "rtb-decoy", "vpcId": "vpc-0001"},
            ),
            "rtb-0001",
            '  vpc_id = "vpc-0001"',
        ),
        (
            "AWS::EC2::Volume",
            DiscoveredResource(
                resource_type="AWS::EC2::Volume",
                resource_id="vol-0001",
                resource_name="example-vol",
                availability_zone="us-east-1a",
                configuration={
                    "volumeType": "gp3",
                    "size": "200",
                    "encrypted": "true",
                    "kmsKeyId": KMS_KEY_ARN,
                },
            ),
            "vol-0001",
            '  availability_zone = "us-east-1a"\n'
            '  size              = "200"\n'
            '  type              = "gp3"\n'
            '  encrypted         = "true"\n'
            f'  kms_key_id        = "{KMS_KEY_ARN}"',
        ),
        (
            "AWS::S3::Bucket",
            DiscoveredResource(
                resource_type="AWS::S3::Bucket",
                resource_id="example-logs",
                resource_name="example-logs",
            ),
            "example-logs",
            '  bucket = "example-logs"',
        ),
        (
            "AWS::IAM::Role",
            DiscoveredResource(
                resource_type="AWS::IAM::Role",
                resource_id="AROAEXAMPLE1234567890",
                resource_name="app-runner-role",
            ),
            "app-runner-role",
            '  name = "app-runner-role"',
        ),
        (
            "AWS::DynamoDB::Table",
            DiscoveredResource(
                resource_type="AWS::DynamoDB::Table",
                resource_id="orders-table",
                resource_name="orders-table",
            ),
            "orders-table",
            '  name = "orders-table"',
        ),
        (
            "AWS::EKS::Cluster",
            DiscoveredResource(
                resource_type="AWS::EKS::Cluster",
                resource_id="core-eks",
                resource_name="core-eks",
            ),
            "core-eks",
            '  name = "core-eks"',
        ),
    ],
)
def test_render_tf_file_all_supported_types(
    config_type: str,
    resource: DiscoveredResource,
    expected_import_id: str,
    expected_snippet: str,
) -> None:
    spec = ALLOWLIST[config_type]
    rendered = render_tf_file(spec, [resource])
    assert f'  id = "{expected_import_id}"' in rendered
    assert f'resource "{spec.tf_resource}" ' in rendered
    assert expected_snippet in rendered


def test_iam_role_imports_by_role_name_never_aroa_id() -> None:
    spec = ALLOWLIST["AWS::IAM::Role"]
    role = DiscoveredResource(
        resource_type="AWS::IAM::Role",
        resource_id="AROAEXAMPLE9999999999",
        resource_name="platform-readonly",
    )
    rendered = render_tf_file(spec, [role])
    assert 'id = "platform-readonly"' in rendered
    assert "AROAEXAMPLE9999999999" not in rendered


def test_duplicate_sanitized_names_get_stable_collision_suffixes() -> None:
    spec = ALLOWLIST["AWS::EC2::SecurityGroup"]
    sg_a = DiscoveredResource(
        resource_type="AWS::EC2::SecurityGroup",
        resource_id="sg-0001",
        resource_name="default",
    )
    sg_b = DiscoveredResource(
        resource_type="AWS::EC2::SecurityGroup",
        resource_id="sg-0002",
        resource_name="default",
    )

    forward = assign_hcl_labels([sg_a, sg_b], spec)
    reversed_order = assign_hcl_labels([sg_b, sg_a], spec)

    labels = [item[0] for item in forward]
    assert len(set(labels)) == 2
    assert all(label.startswith("default_") for label in labels)
    assert forward == reversed_order


@pytest.mark.parametrize(
    ("fixture_name", "tf_name", "expected_tf"),
    [
        (
            "ec2-routetable.json",
            "aws_route_table.tf",
            "# Generated by ac2ot from AWS Config discovery.\n"
            "# AWS Config type: AWS::EC2::RouteTable -> aws_route_table\n"
            "\n"
            "import {\n"
            "  to = aws_route_table.rtb_0a1b2c3d4e5f00001\n"
            '  id = "rtb-0a1b2c3d4e5f00001"\n'
            "}\n"
            "\n"
            'resource "aws_route_table" "rtb_0a1b2c3d4e5f00001" {\n'
            '  vpc_id = "vpc-0a1b2c3d4e5f00001"\n'
            "}\n",
        ),
        (
            "ec2-volume.json",
            "aws_ebs_volume.tf",
            # AWS Config reports size as a number and encrypted as a boolean, and
            # discovery keeps only string configuration members, so neither survives
            # a real snapshot into the skeleton.
            "# Generated by ac2ot from AWS Config discovery.\n"
            "# AWS Config type: AWS::EC2::Volume -> aws_ebs_volume\n"
            "\n"
            "import {\n"
            "  to = aws_ebs_volume.example_data_vol\n"
            '  id = "vol-0a1b2c3d4e5f00001"\n'
            "}\n"
            "\n"
            'resource "aws_ebs_volume" "example_data_vol" {\n'
            '  availability_zone = "us-east-1a"\n'
            '  type              = "gp3"\n'
            f'  kms_key_id        = "{KMS_KEY_ARN}"\n'
            "}\n",
        ),
    ],
)
def test_ec2_routetable_and_volume_fixtures_render_exact_import_blocks(
    fixture_name: str,
    tf_name: str,
    expected_tf: str,
    tmp_path: Path,
) -> None:
    # Full-file equality pins the import ID (resourceId, never the ARN or a name), the
    # identity attributes, and that routes, associations, state, attachments,
    # timestamps, and tags never render.
    fixture_path = Path(__file__).parent / "fixtures" / fixture_name
    result = generate_imports(load_discovery(fixture_path), tmp_path)

    (tf_path,) = result.written_tf_files
    assert tf_path == tmp_path / tf_name
    assert tf_path.read_text(encoding="utf-8") == expected_tf
    assert result.unsupported_count == 0


@pytest.mark.parametrize(
    ("resource", "expected_resource_block"),
    [
        (
            DiscoveredResource(resource_type="AWS::EC2::RouteTable", resource_id="rtb-0001"),
            'resource "aws_route_table" "rtb_0001" {\n'
            "  # Identity attributes not present in snapshot; fill via tofu plan.\n"
            "}\n",
        ),
        (
            DiscoveredResource(
                resource_type="AWS::EC2::Volume",
                resource_id="vol-0001",
                availability_zone="us-east-1a",
                # Unencrypted volume: no kmsKeyId, size, or encrypted in the snapshot.
                configuration={"volumeType": "gp2"},
            ),
            'resource "aws_ebs_volume" "vol_0001" {\n'
            '  availability_zone = "us-east-1a"\n'
            '  type              = "gp2"\n'
            "}\n",
        ),
    ],
)
def test_ec2_routetable_and_volume_omit_missing_values(
    resource: DiscoveredResource,
    expected_resource_block: str,
) -> None:
    rendered = render_tf_file(ALLOWLIST[resource.resource_type], [resource])
    assert f'  id = "{resource.resource_id}"' in rendered
    assert expected_resource_block in rendered


def test_unsupported_types_are_never_rendered_to_tf(
    fixture_discovery_path: Path,
    tmp_path: Path,
) -> None:
    doc = load_discovery(fixture_discovery_path)
    result = generate_imports(doc, tmp_path)

    tf_names = sorted(p.name for p in result.written_tf_files)
    assert tf_names == [
        "aws_dynamodb_table.tf",
        "aws_eks_cluster.tf",
        "aws_iam_role.tf",
        "aws_instance.tf",
        "aws_s3_bucket.tf",
        "aws_security_group.tf",
        "aws_subnet.tf",
        "aws_vpc.tf",
    ]
    assert result.supported_count == 9
    assert result.unsupported_count == 3
    assert result.unsupported_types == (
        "AWS::Lambda::Function",
        "AWS::RDS::DBInstance",
        "AWS::SQS::Queue",
    )

    all_tf_text = "\n".join(p.read_text(encoding="utf-8") for p in result.written_tf_files)
    assert "example-analytics-db" not in all_tf_text
    assert "example-billing-sync" not in all_tf_text
    assert "example-dead-letter-queue" not in all_tf_text


def test_only_unsupported_types_writes_zero_tf_files_and_report(tmp_path: Path) -> None:
    doc = DiscoveryDocument(
        resources=(
            DiscoveredResource(
                resource_type="AWS::RDS::DBInstance",
                resource_id="db-only-unsupported",
            ),
        )
    )
    result = generate_imports(doc, tmp_path)
    assert result.written_tf_files == ()
    assert list(tmp_path.glob("*.tf")) == []
    assert result.report_path.exists()
    assert "AWS::RDS::DBInstance" in result.report_path.read_text(encoding="utf-8")


def test_byte_identical_output_on_rerun_and_reordered_input(
    fixture_discovery_path: Path,
    tmp_path: Path,
) -> None:
    doc = load_discovery(fixture_discovery_path)
    reordered = DiscoveryDocument(
        resources=tuple(reversed(doc.resources)),
        schema_version=doc.schema_version,
        region=doc.region,
        requested_types=tuple(reversed(doc.requested_types)),
        tag_filter_count=doc.tag_filter_count,
    )

    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"
    dir_c = tmp_path / "run_c"

    generate_imports(doc, dir_a)
    generate_imports(doc, dir_b)
    # Rerun over existing directory in place as well.
    generate_imports(doc, dir_a)
    generate_imports(reordered, dir_c)

    files_a = sorted(p.name for p in dir_a.iterdir())
    files_b = sorted(p.name for p in dir_b.iterdir())
    files_c = sorted(p.name for p in dir_c.iterdir())
    assert files_a == files_b == files_c

    for name in files_a:
        bytes_a = (dir_a / name).read_bytes()
        assert bytes_a == (dir_b / name).read_bytes()
        assert bytes_a == (dir_c / name).read_bytes()


def test_raw_tags_never_appear_in_generated_files(
    fixture_discovery_path: Path,
    tmp_path: Path,
) -> None:
    doc = load_discovery(fixture_discovery_path)
    generate_imports(doc, tmp_path)

    canary_strings = (
        "canary-raw-tag-value-001",
        "canary-sensitive-tag@example.invalid",
        "cost-center",
        "owner-email",
    )
    for out_file in tmp_path.iterdir():
        content = out_file.read_text(encoding="utf-8")
        for canary in canary_strings:
            assert canary not in content, f"Leaked raw tag {canary!r} in {out_file.name}"


def test_generated_hcl_passes_tofu_fmt_check(
    fixture_discovery_path: Path,
    tmp_path: Path,
) -> None:
    tofu_bin = shutil.which("tofu")
    if tofu_bin is None:
        pytest.skip("tofu CLI not installed in PATH")

    doc = load_discovery(fixture_discovery_path)
    # Also include a minimal resource with empty configuration (comment-only skeleton body).
    extra_vpc = DiscoveredResource(
        resource_type="AWS::EC2::VPC",
        resource_id="vpc-minimal-empty",
        configuration={},
    )
    combined = DiscoveryDocument(
        resources=(*doc.resources, extra_vpc),
        region=doc.region,
        requested_types=doc.requested_types,
        tag_filter_count=doc.tag_filter_count,
    )
    generate_imports(combined, tmp_path)

    proc = subprocess.run(
        [tofu_bin, "fmt", "-check", "-diff", "-recursive", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"tofu fmt check failed:\n{proc.stdout}\n{proc.stderr}"
