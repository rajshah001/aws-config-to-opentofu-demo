"""Command-line interface for ac2ot."""

from __future__ import annotations

from pathlib import Path

import click

from ac2ot import __version__
from ac2ot.clickops import (
    NO_BYPASS_MESSAGE,
    detect_clickops,
    load_events,
    render_clickops_json,
    render_clickops_markdown,
)
from ac2ot.discovery import (
    dump_discovery,
    load_discovery,
    parse_resource_types,
    parse_tag_filters,
)
from ac2ot.generator import generate_imports
from ac2ot.report import render_report


@click.group()
@click.version_option(version=__version__, prog_name="ac2ot")
def main() -> None:
    """Convert AWS Config discovery into OpenTofu import blocks and skeleton HCL."""


@main.command()
@click.option("--profile", default=None, help="AWS CLI profile name.")
@click.option("--region", default=None, help="AWS region name (for example, us-east-1).")
@click.option(
    "--tags",
    "raw_tags",
    multiple=True,
    help="Filter discovered resources by key=value tag (repeatable or comma-separated).",
)
@click.option(
    "--types",
    "raw_types",
    multiple=True,
    help="AWS Config resource types to query (repeatable or comma-separated; default: allowlist).",
)
@click.option(
    "--out",
    "out_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=Path("discovery.json"),
    show_default=True,
    help="Output path for the discovery JSON snapshot.",
)
def discover(
    profile: str | None,
    region: str | None,
    raw_tags: tuple[str, ...],
    raw_types: tuple[str, ...],
    out_path: Path,
) -> None:
    """Discover AWS resources via read-only AWS Config APIs."""
    # Lazy import keeps `generate` and `report` fully offline with no boto3 import.
    from botocore.exceptions import BotoCoreError, ClientError

    from ac2ot.client import ConfigDiscoveryClient, DiscoveryError

    try:
        tag_filters = parse_tag_filters(raw_tags)
        resource_types = parse_resource_types(raw_types) if raw_types else None
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from exc

    try:
        client = ConfigDiscoveryClient(profile=profile, region=region)
        doc = client.discover(resource_types=resource_types, tag_filters=tag_filters)
    except (DiscoveryError, ClientError, BotoCoreError) as exc:
        raise click.ClickException(str(exc)) from exc

    dump_discovery(doc, out_path)
    click.echo(
        f"Discovered {len(doc.resources)} resource(s) across "
        f"{len(doc.requested_types)} type(s) -> {out_path}"
    )


@main.command()
@click.option(
    "--input",
    "input_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False, readable=True, path_type=Path),
    help="Path to discovery.json snapshot.",
)
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("imports"),
    show_default=True,
    help="Output directory for <type>.tf files and report.md.",
)
def generate(input_path: Path, out_dir: Path) -> None:
    """Generate OpenTofu import blocks, skeleton HCL, and report.md offline."""
    try:
        doc = load_discovery(input_path)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    result = generate_imports(doc, out_dir)
    click.echo(
        f"Generated {len(result.written_tf_files)} .tf file(s) "
        f"({result.supported_count} supported, {result.unsupported_count} unsupported) "
        f"and {result.report_path}"
    )


@main.command()
@click.option(
    "--input",
    "input_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False, readable=True, path_type=Path),
    help="Path to discovery.json snapshot.",
)
@click.option(
    "--out",
    "out_path",
    default=None,
    type=click.Path(dir_okay=False, path_type=Path),
    help="Optional path to write report.md (defaults to stdout).",
)
def report(input_path: Path, out_path: Path | None) -> None:
    """Render a Markdown discovery report offline (counts and unsupported types)."""
    try:
        doc = load_discovery(input_path)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    markdown = render_report(doc)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(markdown, encoding="utf-8", newline="\n")
        click.echo(f"Wrote report -> {out_path}")
    else:
        click.echo(markdown, nl=False)


@main.command()
@click.option(
    "--input",
    "input_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False, readable=True, path_type=Path),
    help="Path to a CloudTrail export (log file, record array, single record, or JSON Lines).",
)
@click.option(
    "--iac-principal",
    "iac_principals",
    multiple=True,
    help="Case-insensitive substring matching the IaC identity to ignore (repeatable).",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    show_default=True,
    help="Output format for findings.",
)
@click.option(
    "--out",
    "out_path",
    default=None,
    type=click.Path(dir_okay=False, path_type=Path),
    help="Optional path to write findings (defaults to stdout).",
)
def clickops(
    input_path: Path,
    iac_principals: tuple[str, ...],
    output_format: str,
    out_path: Path | None,
) -> None:
    """Detect ClickOps bypass (writes outside the IaC principal) in a CloudTrail export offline."""
    try:
        findings = detect_clickops(load_events(input_path), iac_principals)
    except ValueError as exc:
        # UsageError is the ClickException that exits with code 2 on malformed input.
        raise click.UsageError(str(exc)) from exc

    if not findings and (output_format == "json" or out_path is not None):
        click.echo(NO_BYPASS_MESSAGE, err=True)
    if output_format == "json":
        content = render_clickops_json(findings)
    else:
        content = render_clickops_markdown(findings)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8", newline="\n")
        click.echo(f"Wrote ClickOps bypass report -> {out_path}")
    else:
        click.echo(content, nl=False)
