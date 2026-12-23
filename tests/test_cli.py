"""End-to-end CLI tests for ac2ot discover, generate, and report."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import botocore.session
import pytest
from botocore.stub import Stubber
from click.testing import CliRunner

import ac2ot.client as client_module
from ac2ot.cli import main


def test_cli_version() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "ac2ot, version 0.1.0" in result.output


def test_cli_generate_offline_and_no_raw_tags(
    fixture_discovery_path: Path,
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    out_dir = tmp_path / "imports"
    result = runner.invoke(
        main,
        ["generate", "--input", str(fixture_discovery_path), "--out", str(out_dir)],
    )
    assert result.exit_code == 0, result.output
    assert "Generated 9 .tf file(s) (10 supported, 3 unsupported)" in result.output
    assert "canary-raw-tag-value-001" not in result.output
    assert "canary-alarm-tag@example.invalid" not in result.output
    assert (out_dir / "report.md").exists()
    assert (out_dir / "aws_cloudwatch_metric_alarm.tf").exists()
    assert (out_dir / "aws_s3_bucket.tf").exists()


def test_cli_report_stdout_and_out_file_match_generate_report(
    fixture_discovery_path: Path,
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    out_dir = tmp_path / "imports"
    gen_res = runner.invoke(
        main,
        ["generate", "--input", str(fixture_discovery_path), "--out", str(out_dir)],
    )
    assert gen_res.exit_code == 0

    stdout_res = runner.invoke(main, ["report", "--input", str(fixture_discovery_path)])
    assert stdout_res.exit_code == 0
    assert stdout_res.output == (out_dir / "report.md").read_text(encoding="utf-8")

    report_file = tmp_path / "standalone-report.md"
    file_res = runner.invoke(
        main,
        ["report", "--input", str(fixture_discovery_path), "--out", str(report_file)],
    )
    assert file_res.exit_code == 0
    assert report_file.read_bytes() == (out_dir / "report.md").read_bytes()


def test_cli_discover_with_stubbed_config_client(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = botocore.session.get_session()
    raw_client = session.create_client(
        "config",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    stubber = Stubber(raw_client)
    stubber.add_response(
        "list_discovered_resources",
        {
            "resourceIdentifiers": [
                {"resourceType": "AWS::S3::Bucket", "resourceId": "example-prod-bucket"}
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
                    "resourceId": "example-prod-bucket",
                    "resourceName": "example-prod-bucket",
                    "awsRegion": "us-east-1",
                    "configuration": "{}",
                    "supplementaryConfiguration": {
                        "Tags": json.dumps(
                            [
                                {"key": "team", "value": "platform"},
                                {"key": "internal-note", "value": "canary-cli-secret"},
                            ]
                        )
                    },
                }
            ],
        },
        {
            "resourceKeys": [
                {"resourceType": "AWS::S3::Bucket", "resourceId": "example-prod-bucket"}
            ]
        },
    )

    real_init = client_module.ConfigDiscoveryClient.__init__
    captured_kwargs: dict[str, Any] = {}

    def _patched_init(
        self: client_module.ConfigDiscoveryClient,
        *,
        profile: str | None = None,
        region: str | None = None,
        client: Any | None = None,
        max_unprocessed_retries: int = 3,
    ) -> None:
        captured_kwargs["profile"] = profile
        captured_kwargs["region"] = region
        real_init(
            self,
            profile=profile,
            region=region,
            client=raw_client,
            max_unprocessed_retries=max_unprocessed_retries,
        )

    monkeypatch.setattr(client_module.ConfigDiscoveryClient, "__init__", _patched_init)

    out_json = tmp_path / "discovery.json"
    runner = CliRunner()
    with stubber:
        result = runner.invoke(
            main,
            [
                "discover",
                "--profile",
                "readonly-demo",
                "--region",
                "us-east-1",
                "--tags",
                "team=platform",
                "--types",
                "AWS::S3::Bucket",
                "--out",
                str(out_json),
            ],
        )
        stubber.assert_no_pending_responses()

    assert result.exit_code == 0, result.output
    assert captured_kwargs == {"profile": "readonly-demo", "region": "us-east-1"}
    assert "Discovered 1 resource(s) across 1 type(s)" in result.output
    assert "canary-cli-secret" not in result.output
    assert "team=platform" not in result.output

    saved = json.loads(out_json.read_text(encoding="utf-8"))
    assert saved["region"] == "us-east-1"
    assert saved["tagFilterCount"] == 1
    assert len(saved["resources"]) == 1
    assert saved["resources"][0]["resourceId"] == "example-prod-bucket"
    assert "canary-cli-secret" not in out_json.read_text(encoding="utf-8")


def test_cli_discover_handles_aws_client_error_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = botocore.session.get_session()
    raw_client = session.create_client(
        "config",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    stubber = Stubber(raw_client)
    stubber.add_client_error(
        "list_discovered_resources",
        service_error_code="AccessDeniedException",
        service_message="User is not authorized to perform config:ListDiscoveredResources",
        expected_params={"resourceType": "AWS::S3::Bucket", "limit": 100},
    )

    real_init = client_module.ConfigDiscoveryClient.__init__

    def _patched_init(
        self: client_module.ConfigDiscoveryClient,
        *,
        profile: str | None = None,
        region: str | None = None,
        client: Any | None = None,
        max_unprocessed_retries: int = 3,
    ) -> None:
        real_init(
            self,
            profile=profile,
            region=region,
            client=raw_client,
            max_unprocessed_retries=max_unprocessed_retries,
        )

    monkeypatch.setattr(client_module.ConfigDiscoveryClient, "__init__", _patched_init)

    runner = CliRunner()
    with stubber:
        result = runner.invoke(
            main,
            [
                "discover",
                "--region",
                "us-east-1",
                "--tags",
                "team=canary-never-echo-on-error",
                "--types",
                "AWS::S3::Bucket",
                "--out",
                str(tmp_path / "discovery.json"),
            ],
        )
        stubber.assert_no_pending_responses()

    assert result.exit_code != 0
    assert "AccessDeniedException" in result.output
    assert "canary-never-echo-on-error" not in result.output


def test_cli_discover_rejects_malformed_tag_filter(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["discover", "--tags", "missing-equals", "--out", str(tmp_path / "d.json")],
    )
    assert result.exit_code != 0
    assert "key=value" in result.output
    assert "missing-equals" not in result.output


def test_cli_generate_invalid_json_exits_nonzero(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["generate", "--input", str(bad_file), "--out", str(tmp_path / "out")],
    )
    assert result.exit_code != 0
    assert "Invalid JSON" in result.output


def test_generate_and_report_never_import_boto3(
    fixture_discovery_path: Path,
    tmp_path: Path,
) -> None:
    out_dir = tmp_path / "offline_out"
    code = (
        "import sys; from click.testing import CliRunner; from ac2ot.cli import main; "
        f"r1 = CliRunner().invoke(main, ['generate', '--input', {str(fixture_discovery_path)!r}, "
        f"'--out', {str(out_dir)!r}]); "
        f"r2 = CliRunner().invoke(main, ['report', '--input', {str(fixture_discovery_path)!r}]); "
        "assert r1.exit_code == 0 and r2.exit_code == 0; "
        "assert 'boto3' not in sys.modules and 'botocore' not in sys.modules"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"Offline import check failed:\n{proc.stdout}\n{proc.stderr}"
