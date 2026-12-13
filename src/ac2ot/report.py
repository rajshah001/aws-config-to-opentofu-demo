"""Deterministic Markdown reporting for AWS Config discovery snapshots."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from ac2ot.allowlist import ALLOWLIST, lookup_spec
from ac2ot.discovery import DiscoveryDocument


@dataclass(frozen=True, slots=True)
class ReportSummary:
    """Aggregated counts from a ``DiscoveryDocument`` (contains no raw tags)."""

    total_resources: int
    supported_resources: int
    unsupported_resources: int
    missing_tags_count: int
    supported_by_type: tuple[tuple[str, str, str, str, int], ...]
    unsupported_by_type: tuple[tuple[str, int], ...]


def summarize_discovery(doc: DiscoveryDocument) -> ReportSummary:
    """Compute deterministic summary statistics for a discovery document."""
    supported_counter: Counter[str] = Counter()
    unsupported_counter: Counter[str] = Counter()
    missing_tags = 0

    for resource in doc.resources:
        if not resource.has_tags:
            missing_tags += 1
        if lookup_spec(resource.resource_type) is not None:
            supported_counter[resource.resource_type] += 1
        else:
            unsupported_counter[resource.resource_type] += 1

    supported_rows = tuple(
        (
            config_type,
            ALLOWLIST[config_type].tf_resource,
            ALLOWLIST[config_type].id_attribute,
            f"{ALLOWLIST[config_type].tf_resource}.tf",
            supported_counter[config_type],
        )
        for config_type in sorted(supported_counter.keys())
    )
    unsupported_rows = tuple(
        (config_type, unsupported_counter[config_type])
        for config_type in sorted(unsupported_counter.keys())
    )

    return ReportSummary(
        total_resources=len(doc.resources),
        supported_resources=sum(supported_counter.values()),
        unsupported_resources=sum(unsupported_counter.values()),
        missing_tags_count=missing_tags,
        supported_by_type=supported_rows,
        unsupported_by_type=unsupported_rows,
    )


def render_report(doc: DiscoveryDocument) -> str:
    """Render a deterministic Markdown report with counts and unsupported types.

    Intentionally excludes timestamps and raw tags so repeated runs produce
    byte-identical output and never leak tag values.
    """
    summary = summarize_discovery(doc)
    lines: list[str] = [
        "# AWS Config to OpenTofu Import Report",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Total discovered resources | {summary.total_resources} |",
        f"| Supported resources (rendered) | {summary.supported_resources} |",
        f"| Unsupported resources (not rendered) | {summary.unsupported_resources} |",
        f"| Resources missing tags | {summary.missing_tags_count} |",
        f"| Tag filters applied | {doc.tag_filter_count} |",
    ]
    if doc.region:
        lines.append(f"| AWS region | `{doc.region}` |")

    lines.extend(["", "## Supported Resource Types", ""])
    if summary.supported_by_type:
        lines.extend(
            [
                "| AWS Config Type | OpenTofu Resource | ID Attribute | Output File | Count |",
                "| --- | --- | --- | --- | ---: |",
            ]
        )
        for config_type, tf_resource, id_attr, filename, count in summary.supported_by_type:
            lines.append(
                f"| `{config_type}` | `{tf_resource}` | `{id_attr}` | `{filename}` | {count} |"
            )
    else:
        lines.append("_No supported resources discovered._")

    lines.extend(["", "## Unsupported Resource Types", ""])
    if summary.unsupported_by_type:
        lines.extend(
            [
                "The following AWS Config resource types are outside the `ac2ot` allowlist "
                "and are never rendered to HCL:",
                "",
                "| AWS Config Type | Count |",
                "| --- | ---: |",
            ]
        )
        for config_type, count in summary.unsupported_by_type:
            lines.append(f"| `{config_type}` | {count} |")
    else:
        lines.append("_None._")

    lines.extend(
        [
            "",
            "## Next Steps",
            "",
            "1. Verify formatting: `tofu fmt -check -recursive <out_dir>`",
            "2. Configure your OpenTofu AWS provider block and run `tofu init`.",
            "3. Inspect planned imports with `tofu plan` (or generate full resource bodies with "
            "`tofu plan -generate-config-out=generated/` against `import {}` blocks).",
            "4. `ac2ot` never runs `tofu apply` and never touches OpenTofu state.",
            "",
        ]
    )

    return "\n".join(lines)
