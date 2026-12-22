"""Tests for offline ClickOps bypass detection from CloudTrail exports."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from ac2ot.allowlist import lookup_spec
from ac2ot.cli import main
from ac2ot.clickops import EVENT_TYPE_FALLBACK, detect_clickops, load_events

_INSTANCE_ARN = "arn:aws:ec2:us-east-1:123456789012:instance/i-0f1e2d3c4b5a69788"
_VOLUME_ARN = "arn:aws:ec2:us-east-1:123456789012:volume/vol-0a1b2c3d4e5f60701"

_ASSUMED_ROLE = {
    "type": "AssumedRole",
    "principalId": "AROA6ON6E4XEGIEXAMPLE:session-1",
    "arn": "arn:aws:sts::123456789012:assumed-role/ops-deploy/session-1",
    "accountId": "123456789012",
    "sessionContext": {
        "sessionIssuer": {
            "type": "Role",
            "principalId": "AROA6ON6E4XEGIEXAMPLE",
            "arn": "arn:aws:iam::123456789012:role/ops-deploy",
            "userName": "ops-deploy",
        }
    },
}

_ROOT = {
    "type": "Root",
    "principalId": "123456789012",
    "arn": "arn:aws:iam::123456789012:root",
    "accountId": "123456789012",
    "userName": "raj",
}

_FALLBACK_COVERAGE: dict[tuple[str, str], str] = {
    ("ec2.amazonaws.com", "RunInstances"): "AWS::EC2::Instance",
    ("ec2.amazonaws.com", "CreateSecurityGroup"): "AWS::EC2::SecurityGroup",
    ("ec2.amazonaws.com", "CreateVpc"): "AWS::EC2::VPC",
    ("ec2.amazonaws.com", "CreateSubnet"): "AWS::EC2::Subnet",
    ("s3.amazonaws.com", "CreateBucket"): "AWS::S3::Bucket",
    ("iam.amazonaws.com", "CreateRole"): "AWS::IAM::Role",
    ("dynamodb.amazonaws.com", "CreateTable"): "AWS::DynamoDB::Table",
    ("eks.amazonaws.com", "CreateCluster"): "AWS::EKS::Cluster",
    ("sqs.amazonaws.com", "CreateQueue"): "AWS::SQS::Queue",
    ("sns.amazonaws.com", "CreateTopic"): "AWS::SNS::Topic",
    ("lambda.amazonaws.com", "CreateFunction20150331"): "AWS::Lambda::Function",
    ("rds.amazonaws.com", "CreateDBInstance"): "AWS::RDS::DBInstance",
}


def _event(**overrides: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDA6ON6E4XEGIEXAMPLE",
            "arn": "arn:aws:iam::123456789012:user/alice",
            "accountId": "123456789012",
            "userName": "alice",
        },
        "eventTime": "2026-01-14T10:41:07Z",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "RunInstances",
        "awsRegion": "us-east-1",
        "readOnly": False,
        "eventType": "AwsApiCall",
    }
    event.update(overrides)
    return event


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "events.json"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture()
def fixture_cloudtrail_path() -> Path:
    """Return path to the bundled offline CloudTrail export fixture."""
    return Path(__file__).parent / "fixtures" / "cloudtrail_events.json"


def test_load_events_accepts_array_single_record_and_json_lines(tmp_path: Path) -> None:
    records = [_event(), _event(eventTime="2026-01-14T11:00:00Z")]
    array_path = _write(tmp_path, json.dumps(records, indent=2))
    single_path = tmp_path / "single.json"
    single_path.write_text(json.dumps(records[0]), encoding="utf-8")
    jsonl_path = tmp_path / "events.jsonl"
    jsonl_path.write_text(
        "\n".join(json.dumps(record) for record in records) + "\n\n", encoding="utf-8"
    )

    assert load_events(array_path) == tuple(records)
    assert load_events(single_path) == tuple(records[:1])
    assert load_events(jsonl_path) == tuple(records)


def test_load_events_unwraps_cloudtrail_log_file_envelope(tmp_path: Path) -> None:
    records = [_event(), _event(eventTime="2026-01-14T11:00:00Z")]
    path = _write(tmp_path, json.dumps({"Records": records}))
    assert load_events(path) == tuple(records)


@pytest.mark.parametrize(
    "text",
    [
        "{not valid json",
        '[{"eventTime": "x"},]',
        '{"eventTime": "x"}\n{broken\n',
        "not json at all",
    ],
)
def test_load_events_rejects_malformed_json(tmp_path: Path, text: str) -> None:
    with pytest.raises(ValueError, match="Invalid JSON"):
        load_events(_write(tmp_path, text))


@pytest.mark.parametrize(
    "text", ['[{"eventTime": "x"}, 7]', '{"eventTime": "x"}\n"text"\n', '"text"', "null", "42"]
)
def test_load_events_rejects_records_that_are_not_objects(tmp_path: Path, text: str) -> None:
    with pytest.raises(ValueError, match="JSON object"):
        load_events(_write(tmp_path, text))


def test_load_events_rejects_empty_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no records"):
        load_events(_write(tmp_path, "  \n"))


def test_read_only_and_unknown_event_types_are_filtered() -> None:
    records = [
        _event(readOnly=True),
        _event(eventType="AwsServiceEvent"),
        _event(eventType="AwsConsoleSignIn"),
        {key: value for key, value in _event().items() if key != "eventType"},
    ]
    assert detect_clickops(records) == ()


@pytest.mark.parametrize("event_type", ["AwsApiCall", "AwsConsoleAction", "AWSConsoleAction"])
def test_write_event_types_are_flagged(event_type: str) -> None:
    assert len(detect_clickops([_event(eventType=event_type)])) == 1


def test_resource_types_come_from_resources_and_allowlist_filters_them() -> None:
    typed = _event(
        resources=[
            {"accountId": "123456789012", "type": "AWS::EC2::Instance", "ARN": _INSTANCE_ARN},
            {"accountId": "123456789012", "type": "AWS::EC2::Volume", "ARN": _VOLUME_ARN},
        ]
    )
    (finding,) = detect_clickops([typed])
    assert finding.resource_types == ("AWS::EC2::Instance",)
    assert finding.resource_arns == (_INSTANCE_ARN,)

    spelled_out = _event(
        resources=[{"resourceType": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::example-prod-logs"}]
    )
    assert detect_clickops([spelled_out])[0].resource_types == ("AWS::S3::Bucket",)

    kms_key = _event(
        resources=[{"type": "AWS::KMS::Key", "ARN": "arn:aws:kms:us-east-1:1:key/k-1"}]
    )
    assert detect_clickops([kms_key]) == ()


def test_resource_type_falls_back_to_event_table_without_typed_resources() -> None:
    create_bucket = _event(eventName="CreateBucket", eventSource="s3.amazonaws.com")

    for record in (create_bucket, {**create_bucket, "resources": []}):
        (finding,) = detect_clickops([record])
        assert finding.resource_types == ("AWS::S3::Bucket",)
        assert finding.resource_arns == ()

    unmapped = _event(eventName="CreateVolume")
    assert detect_clickops([unmapped]) == ()

    # Typed resources take precedence over the event table.
    typed_vpc = _event(resources=[{"type": "AWS::EC2::VPC"}])
    assert detect_clickops([typed_vpc])[0].resource_types == ("AWS::EC2::VPC",)


def test_event_type_fallback_covers_allowlisted_families() -> None:
    assert len(EVENT_TYPE_FALLBACK) >= len(_FALLBACK_COVERAGE) >= 12
    for key, config_type in _FALLBACK_COVERAGE.items():
        assert EVENT_TYPE_FALLBACK[key] == config_type
    # Every row stays inside the allowlisted families and under its own service.
    assert {*EVENT_TYPE_FALLBACK.values()} == set(_FALLBACK_COVERAGE.values())
    for (event_source, _), config_type in EVENT_TYPE_FALLBACK.items():
        assert config_type.split("::")[1].lower() == event_source.split(".")[0]


@pytest.mark.parametrize("key", sorted(_FALLBACK_COVERAGE))
def test_fallback_records_are_gated_by_the_allowlist(key: tuple[str, str]) -> None:
    record = _event(eventSource=key[0], eventName=key[1])
    kept = bool(detect_clickops([record]))
    assert kept is (lookup_spec(_FALLBACK_COVERAGE[key]) is not None)


@pytest.mark.parametrize(
    ("identity", "principal"),
    [
        (_ASSUMED_ROLE, "arn:aws:sts::123456789012:assumed-role/ops-deploy/session-1"),
        (_ASSUMED_ROLE, "OPS-DEPLOY"),
        (_ASSUMED_ROLE, "arOa6On6E4XeGiExample:Session-1"),
        (_ASSUMED_ROLE, "arn:aws:iam::123456789012:role/ops-deploy"),
        (_event()["userIdentity"], "Alice"),
    ],
)
def test_iac_principal_skips_identity_by_substring(
    identity: dict[str, Any], principal: str
) -> None:
    assert detect_clickops([_event(userIdentity=identity)], [principal]) == ()
    assert len(detect_clickops([_event(userIdentity=identity)], ["someone-else"])) == 1


def test_any_matching_iac_principal_skips_the_record() -> None:
    assert detect_clickops([_event()], ["nobody", "alice"]) == ()


def test_blank_iac_principal_never_skips_a_record() -> None:
    assert len(detect_clickops([_event()], ["", "   "])) == 1


def test_root_identity_is_always_flagged() -> None:
    root = _event(userIdentity=_ROOT)
    assert len(detect_clickops([root], ["123456789012", "raj"])) == 1
    assert len(detect_clickops([root], ["arn:aws:iam::123456789012:root"])) == 1


def test_findings_are_sorted_by_event_time_and_hold_identity() -> None:
    earlier = _event(
        eventTime="2026-01-14T09:12:44Z",
        eventSource="s3.amazonaws.com",
        eventName="CreateBucket",
        awsRegion="eu-west-1",
    )
    findings = detect_clickops([_event(), earlier])

    assert [finding.event_time for finding in findings] == [
        "2026-01-14T09:12:44Z",
        "2026-01-14T10:41:07Z",
    ]
    first = findings[0]
    assert first.identity_type == "IAMUser"
    assert first.principal_arn == "arn:aws:iam::123456789012:user/alice"
    assert first.event_name == "CreateBucket"
    assert first.region == "eu-west-1"


def test_cli_clickops_table_lists_findings_then_resource_summary(
    fixture_cloudtrail_path: Path,
) -> None:
    result = CliRunner().invoke(main, ["clickops", "--input", str(fixture_cloudtrail_path)])

    assert result.exit_code == 0, result.output
    rows = [line for line in result.output.splitlines() if line.startswith("| 20")]
    assert [row.split(" | ")[0].removeprefix("| ") for row in rows] == [
        "2025-11-03T09:14:02Z",
        "2026-01-14T08:55:31Z",
        "2026-01-14T09:12:44Z",
        "2026-01-14T10:41:07Z",
        "2026-01-14T11:02:19Z",
    ]
    assert "| Resource type | Findings |" in result.output
    assert "| `AWS::EC2::Instance` | 2 |" in result.output
    assert "| `AWS::EC2::SecurityGroup` | 1 |" in result.output
    assert "| `AWS::IAM::Role` | 1 |" in result.output
    assert "| `AWS::S3::Bucket` | 1 |" in result.output
    for filtered in (
        "DescribeInstances",
        "CreateKey",
        "ReplicateObject",
        "ConsoleLogin",
        "AWS::EC2::Volume",
        _VOLUME_ARN,
    ):
        assert filtered not in result.output


def test_cli_clickops_iac_principal_skips_automation_but_not_root(
    fixture_cloudtrail_path: Path,
) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["clickops", "--input", str(fixture_cloudtrail_path), "--iac-principal", "Terraform-CI"],
    )
    assert result.exit_code == 0, result.output
    assert "i-0be7c6d5a4f392810" not in result.output
    assert "i-0f1e2d3c4b5a69788" in result.output
    assert "| `AWS::EC2::Instance` | 1 |" in result.output

    account_wide = runner.invoke(
        main,
        ["clickops", "--input", str(fixture_cloudtrail_path), "--iac-principal", "123456789012"],
    )
    assert account_wide.exit_code == 0, account_wide.output
    assert "CreateRole" in account_wide.output
    assert "arn:aws:iam::123456789012:root" in account_wide.output
    assert "| `AWS::IAM::Role` | 1 |" in account_wide.output
    for skipped in ("RunInstances", "CreateBucket", "CreateSecurityGroup", "alice"):
        assert skipped not in account_wide.output


def test_cli_clickops_json_and_out_file_match_stdout(
    fixture_cloudtrail_path: Path,
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    base_args = ["clickops", "--input", str(fixture_cloudtrail_path)]
    json_res = runner.invoke(main, [*base_args, "--format", "json"])
    table_res = runner.invoke(main, base_args)
    assert json_res.exit_code == 0, json_res.output
    assert table_res.exit_code == 0, table_res.output

    findings = json.loads(json_res.output)
    assert [finding["eventName"] for finding in findings] == [
        "CreateSecurityGroup",
        "CreateBucket",
        "RunInstances",
        "RunInstances",
        "CreateRole",
    ]
    assert findings[1]["resourceTypes"] == ["AWS::S3::Bucket"]
    assert findings[1]["resourceArns"] == ["arn:aws:s3:::example-prod-logs"]
    assert findings[4]["identityType"] == "Root"

    json_path = tmp_path / "clickops.json"
    json_file_res = runner.invoke(main, [*base_args, "--format", "json", "--out", str(json_path)])
    table_path = tmp_path / "clickops.md"
    table_file_res = runner.invoke(main, [*base_args, "--out", str(table_path)])
    assert json_file_res.exit_code == 0, json_file_res.output
    assert table_file_res.exit_code == 0, table_file_res.output
    assert json_path.read_text(encoding="utf-8") == json_res.output
    assert table_path.read_text(encoding="utf-8") == table_res.output
    assert "Wrote ClickOps bypass report" in json_file_res.output


def test_cli_clickops_reports_no_bypass_for_empty_input(tmp_path: Path) -> None:
    empty = tmp_path / "empty.json"
    empty.write_text("[]", encoding="utf-8")
    runner = CliRunner()

    result = runner.invoke(main, ["clickops", "--input", str(empty)])
    assert result.exit_code == 0
    assert result.output == "No ClickOps bypass found\n"

    # Machine-readable and file output keep their format; the notice moves to stderr.
    json_result = runner.invoke(main, ["clickops", "--input", str(empty), "--format", "json"])
    assert json_result.exit_code == 0
    assert json.loads(json_result.stdout) == []
    assert "No ClickOps bypass found" in json_result.stderr

    out_path = tmp_path / "clickops.md"
    file_result = runner.invoke(main, ["clickops", "--input", str(empty), "--out", str(out_path)])
    assert file_result.exit_code == 0
    assert f"Wrote ClickOps bypass report -> {out_path}" in file_result.stdout
    assert "No ClickOps bypass found" in file_result.stderr
    assert out_path.read_text(encoding="utf-8") == "No ClickOps bypass found\n"


@pytest.mark.parametrize("text", ["{not valid json", '[{"eventType": "AwsApiCall"}, 7]'])
def test_cli_clickops_malformed_input_exits_2_without_writing_output(
    tmp_path: Path, text: str
) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(text, encoding="utf-8")
    out_path = tmp_path / "clickops.md"

    result = CliRunner().invoke(
        main, ["clickops", "--input", str(bad_file), "--out", str(out_path)]
    )

    assert result.exit_code == 2
    assert "Error:" in result.stderr
    assert not out_path.exists()


def test_cli_clickops_rejects_missing_input_and_unknown_format(
    fixture_cloudtrail_path: Path,
) -> None:
    runner = CliRunner()
    missing_input = runner.invoke(main, ["clickops"])
    bad_format = runner.invoke(
        main, ["clickops", "--input", str(fixture_cloudtrail_path), "--format", "yaml"]
    )
    assert missing_input.exit_code == 2
    assert bad_format.exit_code == 2


def test_clickops_never_imports_boto3(fixture_cloudtrail_path: Path, tmp_path: Path) -> None:
    out_path = tmp_path / "clickops.json"
    code = (
        "import sys; import ac2ot.clickops; from click.testing import CliRunner; "
        "from ac2ot.cli import main; "
        f"r = CliRunner().invoke(main, ['clickops', '--input', {str(fixture_cloudtrail_path)!r}, "
        f"'--format', 'json', '--out', {str(out_path)!r}]); "
        "assert r.exit_code == 0, r.output; "
        "assert 'boto3' not in sys.modules and 'botocore' not in sys.modules"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"Offline import check failed:\n{proc.stdout}\n{proc.stderr}"
