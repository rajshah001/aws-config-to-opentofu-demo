"""Offline ClickOps bypass detection: writes outside the IaC principal in CloudTrail exports."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from ac2ot.allowlist import lookup_spec

WRITE_EVENT_TYPES: tuple[str, ...] = ("AwsApiCall", "AwsConsoleAction", "AWSConsoleAction")
NO_BYPASS_MESSAGE = "No ClickOps bypass found"

# CloudTrail logs key the type in `resources[]` as "type"; `resourceType` is read as an alias.
_RESOURCE_TYPE_KEYS: tuple[str, ...] = ("resourceType", "type")
_IDENTITY_TEXT_KEYS: tuple[str, ...] = ("arn", "userName", "principalId")

# Resource type per write event, used when a record's `resources[]` carries no typed resource.
EVENT_TYPE_FALLBACK: Mapping[tuple[str, str], str] = MappingProxyType(
    {
        ("ec2.amazonaws.com", "RunInstances"): "AWS::EC2::Instance",
        ("ec2.amazonaws.com", "TerminateInstances"): "AWS::EC2::Instance",
        ("ec2.amazonaws.com", "ModifyInstanceAttribute"): "AWS::EC2::Instance",
        ("ec2.amazonaws.com", "CreateSecurityGroup"): "AWS::EC2::SecurityGroup",
        ("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress"): "AWS::EC2::SecurityGroup",
        ("ec2.amazonaws.com", "AuthorizeSecurityGroupEgress"): "AWS::EC2::SecurityGroup",
        ("ec2.amazonaws.com", "CreateVpc"): "AWS::EC2::VPC",
        ("ec2.amazonaws.com", "ModifyVpcAttribute"): "AWS::EC2::VPC",
        ("ec2.amazonaws.com", "CreateSubnet"): "AWS::EC2::Subnet",
        ("ec2.amazonaws.com", "ModifySubnetAttribute"): "AWS::EC2::Subnet",
        ("s3.amazonaws.com", "CreateBucket"): "AWS::S3::Bucket",
        ("s3.amazonaws.com", "PutBucketPolicy"): "AWS::S3::Bucket",
        ("s3.amazonaws.com", "DeleteBucket"): "AWS::S3::Bucket",
        ("iam.amazonaws.com", "CreateRole"): "AWS::IAM::Role",
        ("iam.amazonaws.com", "UpdateAssumeRolePolicy"): "AWS::IAM::Role",
        ("iam.amazonaws.com", "AttachRolePolicy"): "AWS::IAM::Role",
        ("dynamodb.amazonaws.com", "CreateTable"): "AWS::DynamoDB::Table",
        ("dynamodb.amazonaws.com", "UpdateTable"): "AWS::DynamoDB::Table",
        ("eks.amazonaws.com", "CreateCluster"): "AWS::EKS::Cluster",
        ("eks.amazonaws.com", "UpdateClusterConfig"): "AWS::EKS::Cluster",
        ("sqs.amazonaws.com", "CreateQueue"): "AWS::SQS::Queue",
        ("sqs.amazonaws.com", "SetQueueAttributes"): "AWS::SQS::Queue",
        ("sns.amazonaws.com", "CreateTopic"): "AWS::SNS::Topic",
        ("sns.amazonaws.com", "SetTopicAttributes"): "AWS::SNS::Topic",
        ("lambda.amazonaws.com", "CreateFunction20150331"): "AWS::Lambda::Function",
        ("lambda.amazonaws.com", "UpdateFunctionCode20150331v2"): "AWS::Lambda::Function",
        ("rds.amazonaws.com", "CreateDBInstance"): "AWS::RDS::DBInstance",
        ("rds.amazonaws.com", "ModifyDBInstance"): "AWS::RDS::DBInstance",
    }
)


@dataclass(frozen=True, slots=True)
class ClickOpsFinding:
    """One write event on an allowlisted resource type by an identity outside the IaC principal."""

    event_time: str | None
    identity_type: str | None
    principal_arn: str | None
    event_name: str | None
    region: str | None
    resource_types: tuple[str, ...]
    resource_arns: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dict."""
        return {
            "eventTime": self.event_time,
            "identityType": self.identity_type,
            "principalArn": self.principal_arn,
            "eventName": self.event_name,
            "region": self.region,
            "resourceTypes": list(self.resource_types),
            "resourceArns": list(self.resource_arns),
        }


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def load_events(path: Path) -> tuple[Mapping[str, Any], ...]:
    """Load CloudTrail records from ``path`` with no AWS calls.

    Accepts a JSON array of records, a CloudTrail log file envelope (``{"Records": [...]}``),
    a single record object, or JSON Lines.

    Raises:
        ValueError: If the file is unreadable, not JSON, blank, or holds a non-object record.
    """
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Cannot read CloudTrail export: {path}") from exc
    if not text.strip():
        raise ValueError(f"CloudTrail export contains no records: {path}")

    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        # Not one JSON document: fall back to JSON Lines, one record per non-blank line.
        try:
            records = [json.loads(line) for line in text.splitlines() if line.strip()]
        except json.JSONDecodeError as line_exc:
            raise ValueError(f"Invalid JSON in CloudTrail export: {path}") from line_exc
    else:
        if isinstance(document, Mapping) and isinstance(document.get("Records"), list):
            records = document["Records"]
        else:
            records = document if isinstance(document, list) else [document]

    for record in records:
        if not isinstance(record, Mapping):
            raise ValueError("Each CloudTrail record must be a JSON object")
    return tuple(records)


def _resolve_resources(record: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the allowlisted resource types and ARNs a record touched, or empty tuples."""
    typed: list[tuple[str | None, str | None]] = []
    resources = record.get("resources")
    for resource in resources if isinstance(resources, list) else []:
        if not isinstance(resource, Mapping):
            continue
        for key in _RESOURCE_TYPE_KEYS:
            if (resource_type := _text(resource.get(key))) is not None:
                break
        else:
            continue
        typed.append((resource_type, _text(resource.get("ARN"))))

    if not typed:
        event_key = (_text(record.get("eventSource")), _text(record.get("eventName")))
        typed = [(EVENT_TYPE_FALLBACK.get(event_key), None)]

    allowlisted = [
        (resource_type, arn)
        for resource_type, arn in typed
        if resource_type is not None and lookup_spec(resource_type) is not None
    ]
    resource_types = tuple(sorted({resource_type for resource_type, _ in allowlisted}))
    resource_arns = tuple(dict.fromkeys(arn for _, arn in allowlisted if arn))
    return resource_types, resource_arns


def _is_iac_identity(identity: Mapping[str, Any], principals: Sequence[str]) -> bool:
    if identity.get("type") == "Root":
        return False
    texts = [identity.get(key) for key in _IDENTITY_TEXT_KEYS]
    session_context = identity.get("sessionContext")
    if isinstance(session_context, Mapping):
        session_issuer = session_context.get("sessionIssuer")
        if isinstance(session_issuer, Mapping):
            texts.append(session_issuer.get("arn"))
    folded = (text.casefold() for text in texts if isinstance(text, str))
    return any(principal in text for text in folded for principal in principals)


def detect_clickops(
    records: Sequence[Mapping[str, Any]], iac_principals: Sequence[str] = ()
) -> tuple[ClickOpsFinding, ...]:
    """Return ClickOps bypass findings from CloudTrail ``records``, sorted by ``eventTime``.

    A record is flagged when it is a non-read-only API or console write that resolves to an
    allowlisted resource type and was not made by an identity matching any ``iac_principals``
    (case-insensitive substring). ``Root`` identities are always flagged.
    """
    principals = tuple(
        principal.strip().casefold() for principal in iac_principals if principal.strip()
    )
    findings: list[ClickOpsFinding] = []
    for record in records:
        if record.get("eventType") not in WRITE_EVENT_TYPES or record.get("readOnly") is True:
            continue
        resource_types, resource_arns = _resolve_resources(record)
        if not resource_types:
            continue
        identity = record.get("userIdentity")
        identity = identity if isinstance(identity, Mapping) else {}
        if _is_iac_identity(identity, principals):
            continue
        findings.append(
            ClickOpsFinding(
                event_time=_text(record.get("eventTime")),
                identity_type=_text(identity.get("type")),
                principal_arn=_text(identity.get("arn")),
                event_name=_text(record.get("eventName")),
                region=_text(record.get("awsRegion")),
                resource_types=resource_types,
                resource_arns=resource_arns,
            )
        )

    findings.sort(key=lambda finding: finding.event_time or "")
    return tuple(findings)


def _code(*values: str | None) -> str:
    return ", ".join(f"`{value}`" for value in values if value) or "-"


def render_clickops_markdown(findings: Sequence[ClickOpsFinding]) -> str:
    """Render findings as a Markdown table plus a per-resource-type summary."""
    if not findings:
        return f"{NO_BYPASS_MESSAGE}\n"
    counts = Counter(
        resource_type for finding in findings for resource_type in finding.resource_types
    )
    lines = [
        "# ClickOps Bypass Findings",
        "",
        "| Event time | Identity type | Principal ARN | Event name | Region | Resource types "
        "| Resource ARNs |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for finding in findings:
        lines.append(
            f"| {finding.event_time or '-'} | {finding.identity_type or '-'} "
            f"| {_code(finding.principal_arn)} | {_code(finding.event_name)} "
            f"| {finding.region or '-'} | {_code(*finding.resource_types)} "
            f"| {_code(*finding.resource_arns)} |"
        )
    lines.extend(
        [
            "",
            "| Resource type | Findings |",
            "| --- | ---: |",
            *(
                f"| `{resource_type}` | {count} |"
                for resource_type, count in sorted(counts.items())
            ),
            "",
        ]
    )
    return "\n".join(lines)


def render_clickops_json(findings: Sequence[ClickOpsFinding]) -> str:
    """Render findings as a JSON array."""
    return json.dumps([finding.to_dict() for finding in findings], indent=2) + "\n"
