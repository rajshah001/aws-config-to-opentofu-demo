"""Single allowlist table mapping AWS Config resource types to OpenTofu resources."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class ResourceSpec:
    """Allowlist mapping entry from an AWS Config resource type to OpenTofu.

    Attributes:
        config_type: AWS Config resource type (e.g. ``AWS::S3::Bucket``).
        tf_resource: OpenTofu AWS provider resource type (e.g. ``aws_s3_bucket``).
        id_attribute: Primary AWS provider identifier attribute name.
        import_id_sources: Ordered discovery field paths used to resolve the
            OpenTofu ``import { id = ... }`` value.
        identity_fields: Ordered ``(hcl_attribute, candidate_paths)`` pairs
            emitted inside the skeleton ``resource`` block.
    """

    config_type: str
    tf_resource: str
    id_attribute: str
    import_id_sources: tuple[str, ...]
    identity_fields: tuple[tuple[str, tuple[str, ...]], ...]


_ALLOWLIST_ENTRIES: tuple[ResourceSpec, ...] = (
    ResourceSpec(
        config_type="AWS::EC2::Instance",
        tf_resource="aws_instance",
        id_attribute="id",
        import_id_sources=("resourceId",),
        identity_fields=(
            ("ami", ("configuration.imageId",)),
            ("instance_type", ("configuration.instanceType",)),
            ("subnet_id", ("configuration.subnetId",)),
        ),
    ),
    ResourceSpec(
        config_type="AWS::EC2::SecurityGroup",
        tf_resource="aws_security_group",
        id_attribute="id",
        import_id_sources=("resourceId",),
        identity_fields=(
            ("name", ("resourceName", "configuration.groupName")),
            ("vpc_id", ("configuration.vpcId",)),
        ),
    ),
    ResourceSpec(
        config_type="AWS::EC2::VPC",
        tf_resource="aws_vpc",
        id_attribute="id",
        import_id_sources=("resourceId",),
        identity_fields=(("cidr_block", ("configuration.cidrBlock",)),),
    ),
    ResourceSpec(
        config_type="AWS::EC2::Subnet",
        tf_resource="aws_subnet",
        id_attribute="id",
        import_id_sources=("resourceId",),
        identity_fields=(
            ("vpc_id", ("configuration.vpcId",)),
            ("cidr_block", ("configuration.cidrBlock",)),
            ("availability_zone", ("configuration.availabilityZone", "availabilityZone")),
        ),
    ),
    ResourceSpec(
        config_type="AWS::S3::Bucket",
        tf_resource="aws_s3_bucket",
        id_attribute="bucket",
        import_id_sources=("resourceName", "resourceId"),
        identity_fields=(("bucket", ("resourceName", "resourceId")),),
    ),
    ResourceSpec(
        config_type="AWS::IAM::Role",
        tf_resource="aws_iam_role",
        id_attribute="name",
        import_id_sources=("resourceName", "configuration.roleName", "resourceId"),
        identity_fields=(("name", ("resourceName", "configuration.roleName", "resourceId")),),
    ),
    ResourceSpec(
        config_type="AWS::DynamoDB::Table",
        tf_resource="aws_dynamodb_table",
        id_attribute="name",
        import_id_sources=("resourceName", "configuration.tableName", "resourceId"),
        identity_fields=(("name", ("resourceName", "configuration.tableName", "resourceId")),),
    ),
    ResourceSpec(
        config_type="AWS::EKS::Cluster",
        tf_resource="aws_eks_cluster",
        id_attribute="name",
        import_id_sources=("resourceName", "configuration.name", "resourceId"),
        identity_fields=(("name", ("resourceName", "configuration.name", "resourceId")),),
    ),
    # SQS and SNS configuration keys are PascalCase in AWS Config (unlike the
    # lowerCamelCase keys above) and are matched case-sensitively. The AWS
    # provider computes `url` and `arn`, so they are only ever used as the import ID.
    ResourceSpec(
        config_type="AWS::SQS::Queue",
        tf_resource="aws_sqs_queue",
        id_attribute="url",
        import_id_sources=("configuration.QueueUrl", "resourceId"),
        identity_fields=(("name", ("resourceName", "configuration.QueueName")),),
    ),
    ResourceSpec(
        config_type="AWS::SNS::Topic",
        tf_resource="aws_sns_topic",
        id_attribute="arn",
        import_id_sources=("configuration.TopicArn", "resourceId"),
        identity_fields=(("name", ("resourceName",)),),
    ),
    ResourceSpec(
        config_type="AWS::Lambda::Function",
        tf_resource="aws_lambda_function",
        id_attribute="function_name",
        import_id_sources=("configuration.functionName", "resourceName", "resourceId"),
        identity_fields=(
            ("function_name", ("configuration.functionName", "resourceName")),
            ("runtime", ("configuration.runtime",)),
            ("handler", ("configuration.handler",)),
        ),
    ),
)

ALLOWLIST: Mapping[str, ResourceSpec] = MappingProxyType(
    {spec.config_type: spec for spec in _ALLOWLIST_ENTRIES}
)

SUPPORTED_CONFIG_TYPES: tuple[str, ...] = tuple(sorted(ALLOWLIST.keys()))


def _collect_safe_config_keys() -> frozenset[str]:
    prefix = "configuration."
    keys: set[str] = set()
    for spec in _ALLOWLIST_ENTRIES:
        for path in spec.import_id_sources:
            if path.startswith(prefix):
                keys.add(path.removeprefix(prefix))
        for _, candidate_paths in spec.identity_fields:
            for path in candidate_paths:
                if path.startswith(prefix):
                    keys.add(path.removeprefix(prefix))
    return frozenset(keys)


# Only these scalar configuration keys are retained from AWS Config items.
# Raw tags and arbitrary configuration blobs are intentionally discarded.
SAFE_CONFIG_KEYS: frozenset[str] = _collect_safe_config_keys()


def lookup_spec(config_type: str) -> ResourceSpec | None:
    """Return the allowlist ``ResourceSpec`` for ``config_type``, or ``None`` if unsupported."""
    return ALLOWLIST.get(config_type)
