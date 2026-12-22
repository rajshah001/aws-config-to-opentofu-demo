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

QUEUE_URL = "https://sqs.us-east-1.amazonaws.com/123456789012/example-dead-letter-queue"
TOPIC_ARN = "arn:aws:sns:us-east-1:123456789012:example-alerts-topic"
FUNCTION_ARN = "arn:aws:lambda:us-east-1:123456789012:function:example-billing-sync"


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
        # Decoy resource ids and names prove each import ID and identity attribute
        # is resolved from the highest-priority declared source only.
        (
            "AWS::SQS::Queue",
            DiscoveredResource(
                resource_type="AWS::SQS::Queue",
                resource_id="sqs-resource-id-decoy",
                resource_name="example-dead-letter-queue",
                configuration={"QueueName": "queue-name-decoy", "QueueUrl": QUEUE_URL},
            ),
            QUEUE_URL,
            '  name = "example-dead-letter-queue"',
        ),
        (
            "AWS::SNS::Topic",
            DiscoveredResource(
                resource_type="AWS::SNS::Topic",
                resource_id="sns-resource-id-decoy",
                resource_name="example-alerts-topic",
                configuration={"TopicArn": TOPIC_ARN},
            ),
            TOPIC_ARN,
            '  name = "example-alerts-topic"',
        ),
        (
            "AWS::Lambda::Function",
            DiscoveredResource(
                resource_type="AWS::Lambda::Function",
                resource_id=FUNCTION_ARN,
                resource_name="function-name-decoy",
                configuration={
                    "functionName": "example-billing-sync",
                    "runtime": "python3.12",
                    "handler": "app.handler",
                },
            ),
            "example-billing-sync",
            '  function_name = "example-billing-sync"\n'
            '  runtime       = "python3.12"\n'
            '  handler       = "app.handler"',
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


def test_sqs_and_sns_skeletons_omit_computed_only_provider_attributes() -> None:
    # `url` (aws_sqs_queue) and `arn` (aws_sns_topic) are computed-only in the AWS
    # provider: the queue URL and topic ARN may only ever appear as the import ID.
    queue = DiscoveredResource(
        resource_type="AWS::SQS::Queue",
        resource_id=QUEUE_URL,
        resource_name="example-dead-letter-queue",
        configuration={"QueueName": "example-dead-letter-queue", "QueueUrl": QUEUE_URL},
    )
    queue_rendered = render_tf_file(ALLOWLIST["AWS::SQS::Queue"], [queue])
    assert queue_rendered.count(QUEUE_URL) == 1
    assert (
        'resource "aws_sqs_queue" "example_dead_letter_queue" {\n'
        '  name = "example-dead-letter-queue"\n'
        "}"
    ) in queue_rendered

    topic = DiscoveredResource(
        resource_type="AWS::SNS::Topic",
        resource_id=TOPIC_ARN,
        resource_name="example-alerts-topic",
        configuration={"TopicArn": TOPIC_ARN},
    )
    topic_rendered = render_tf_file(ALLOWLIST["AWS::SNS::Topic"], [topic])
    assert topic_rendered.count(TOPIC_ARN) == 1
    assert (
        'resource "aws_sns_topic" "example_alerts_topic" {\n  name = "example-alerts-topic"\n}'
    ) in topic_rendered


@pytest.mark.parametrize(
    ("config_type", "resource", "expected_import_id"),
    [
        (
            "AWS::SQS::Queue",
            DiscoveredResource(
                resource_type="AWS::SQS::Queue",
                resource_id=QUEUE_URL,
                resource_name="example-dead-letter-queue",
                configuration={},
            ),
            QUEUE_URL,
        ),
        (
            "AWS::SNS::Topic",
            DiscoveredResource(
                resource_type="AWS::SNS::Topic",
                resource_id=TOPIC_ARN,
                resource_name="example-alerts-topic",
                configuration={},
            ),
            TOPIC_ARN,
        ),
        (
            "AWS::Lambda::Function",
            DiscoveredResource(
                resource_type="AWS::Lambda::Function",
                resource_id=FUNCTION_ARN,
                resource_name="example-billing-sync",
                configuration={"runtime": "python3.12", "handler": "app.handler"},
            ),
            "example-billing-sync",
        ),
    ],
)
def test_new_types_import_id_falls_back_in_declared_order(
    config_type: str,
    resource: DiscoveredResource,
    expected_import_id: str,
) -> None:
    rendered = render_tf_file(ALLOWLIST[config_type], [resource])
    assert f'  id = "{expected_import_id}"' in rendered


def test_lambda_function_without_a_name_never_uses_its_arn_as_function_name() -> None:
    spec = ALLOWLIST["AWS::Lambda::Function"]
    unnamed = DiscoveredResource(
        resource_type="AWS::Lambda::Function",
        resource_id=FUNCTION_ARN,
    )
    rendered = render_tf_file(spec, [unnamed])
    assert f'  id = "{FUNCTION_ARN}"' in rendered
    assert "function_name" not in rendered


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
        "aws_lambda_function.tf",
        "aws_s3_bucket.tf",
        "aws_security_group.tf",
        "aws_sns_topic.tf",
        "aws_sqs_queue.tf",
        "aws_subnet.tf",
        "aws_vpc.tf",
    ]
    assert result.supported_count == 12
    assert result.unsupported_count == 1
    assert result.unsupported_types == ("AWS::RDS::DBInstance",)

    all_tf_text = "\n".join(p.read_text(encoding="utf-8") for p in result.written_tf_files)
    assert "example-analytics-db" not in all_tf_text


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
