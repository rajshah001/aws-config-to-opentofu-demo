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

    assert summary.total_resources == 12
    assert summary.supported_resources == 9
    assert summary.unsupported_resources == 3
    assert summary.missing_tags_count == 4
    assert summary.unsupported_by_type == (
        ("AWS::Lambda::Function", 1),
        ("AWS::RDS::DBInstance", 1),
        ("AWS::SQS::Queue", 1),
    )

    markdown = render_report(doc)
    assert "| Total discovered resources | 12 |" in markdown
    assert "| Supported resources (rendered) | 9 |" in markdown
    assert "| Unsupported resources (not rendered) | 3 |" in markdown
    assert "| Resources missing tags | 4 |" in markdown
    assert "| `AWS::RDS::DBInstance` | 1 |" in markdown
    assert "| `AWS::Lambda::Function` | 1 |" in markdown
    assert "| `AWS::SQS::Queue` | 1 |" in markdown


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


def test_report_lists_log_group_as_supported() -> None:
    doc = DiscoveryDocument(
        resources=(
            DiscoveredResource(
                resource_type="AWS::Logs::LogGroup",
                resource_id="/aws/lambda/example-billing-sync",
                has_tags=True,
                tag_count=1,
            ),
        )
    )
    markdown = render_report(doc)
    assert (
        "| `AWS::Logs::LogGroup` | `aws_cloudwatch_log_group` | `name` "
        "| `aws_cloudwatch_log_group.tf` | 1 |" in markdown
    )
    assert "| Supported resources (rendered) | 1 |" in markdown
    assert "## Unsupported Resource Types\n\n_None._" in markdown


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
