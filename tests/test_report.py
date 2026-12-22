"""Tests for deterministic Markdown report generation."""

from __future__ import annotations

from pathlib import Path

from ac2ot.discovery import DiscoveredResource, DiscoveryDocument, load_discovery
from ac2ot.report import render_report, summarize_discovery


def test_report_counts_and_unsupported_types_from_fixture(
    fixture_discovery_path: Path,
) -> None:
    doc = load_discovery(fixture_discovery_path)
    summary = summarize_discovery(doc)

    assert summary.total_resources == 13
    assert summary.supported_resources == 12
    assert summary.unsupported_resources == 1
    assert summary.missing_tags_count == 5
    assert summary.unsupported_by_type == (("AWS::RDS::DBInstance", 1),)

    markdown = render_report(doc)
    assert "| Total discovered resources | 13 |" in markdown
    assert "| Supported resources (rendered) | 12 |" in markdown
    assert "| Unsupported resources (not rendered) | 1 |" in markdown
    assert "| Resources missing tags | 5 |" in markdown
    assert "| `AWS::RDS::DBInstance` | 1 |" in markdown
    assert "| `AWS::SQS::Queue` | `aws_sqs_queue` | `url` | `aws_sqs_queue.tf` | 1 |" in markdown
    assert "| `AWS::SNS::Topic` | `aws_sns_topic` | `arn` | `aws_sns_topic.tf` | 1 |" in markdown
    assert (
        "| `AWS::Lambda::Function` | `aws_lambda_function` | `function_name` "
        "| `aws_lambda_function.tf` | 1 |"
    ) in markdown


def test_report_never_prints_raw_tags(fixture_discovery_path: Path) -> None:
    doc = load_discovery(fixture_discovery_path)
    markdown = render_report(doc)

    for forbidden in (
        "canary-raw-tag-value-001",
        "canary-sensitive-tag@example.invalid",
        "cost-center",
        "owner-email",
    ):
        assert forbidden not in markdown


def test_report_is_byte_identical_across_runs(fixture_discovery_path: Path) -> None:
    doc = load_discovery(fixture_discovery_path)
    assert render_report(doc) == render_report(doc)


def test_report_handles_all_supported_resources() -> None:
    doc = DiscoveryDocument(
        resources=(
            DiscoveredResource(
                resource_type="AWS::S3::Bucket",
                resource_id="example-bucket",
                resource_name="example-bucket",
                has_tags=True,
                tag_count=1,
            ),
        )
    )
    markdown = render_report(doc)
    assert "## Unsupported Resource Types\n\n_None._" in markdown
    assert "| Resources missing tags | 0 |" in markdown


def test_report_handles_empty_discovery() -> None:
    doc = DiscoveryDocument(resources=())
    markdown = render_report(doc)
    assert "| Total discovered resources | 0 |" in markdown
    assert "_No supported resources discovered._" in markdown
    assert "## Unsupported Resource Types\n\n_None._" in markdown


def test_report_states_read_only_safety_guarantee() -> None:
    doc = DiscoveryDocument(resources=())
    markdown = render_report(doc)
    assert "never runs `tofu apply`" in markdown
    assert "never touches OpenTofu state" in markdown
