# ac2ot — AWS Config to OpenTofu Import Generator

`ac2ot` is a small, read-only Python CLI that turns an AWS Config resource inventory into canonical OpenTofu `import {}` blocks, identity-only skeleton `resource` blocks, and a deterministic Markdown summary report (`report.md`) so teams can bring ClickOps AWS resources under OpenTofu management via `tofu plan -generate-config-out=generated/`.

## Safety & Design Guarantees

- **Minimal read-only AWS permissions:** `ac2ot discover` calls only two AWS Config APIs — `config:ListDiscoveredResources` and `config:BatchGetResourceConfig` — with pagination and 100-key batching behind a single thin client (`ConfigDiscoveryClient`).
- **Offline generation & reporting:** `ac2ot generate` and `ac2ot report` run 100% offline with no AWS credentials and do not even import `boto3`.
- **Single strict allowlist:** Only 9 allowlisted AWS Config resource types are rendered to HCL. Every other discovered type is counted and listed in `report.md` and never rendered to `.tf`.
- **Canonical, deterministic HCL:** Output is formatted to `tofu fmt` canonical alignment natively, sanitizes HCL resource labels safely with collision-resistant deterministic suffixes, and produces byte-identical files across reruns.
- **No raw tag leakage:** Tags are used strictly in memory for discovery filtering and missing-tag counts; raw tag keys and values are never written to `discovery.json`, `.tf` files, `report.md`, or CLI logs.
- **No state mutations:** `ac2ot` never runs `tofu apply` and never touches OpenTofu state.

## Allowlist Mapping Table

| AWS Config Type | OpenTofu Resource | ID Attribute | Import ID Source | Output File |
| --- | --- | --- | --- | --- |
| `AWS::EC2::Instance` | `aws_instance` | `id` | `resourceId` | `aws_instance.tf` |
| `AWS::EC2::SecurityGroup` | `aws_security_group` | `id` | `resourceId` | `aws_security_group.tf` |
| `AWS::EC2::VPC` | `aws_vpc` | `id` | `resourceId` | `aws_vpc.tf` |
| `AWS::EC2::Subnet` | `aws_subnet` | `id` | `resourceId` | `aws_subnet.tf` |
| `AWS::S3::Bucket` | `aws_s3_bucket` | `bucket` | `resourceName` (fallback `resourceId`) | `aws_s3_bucket.tf` |
| `AWS::IAM::Role` | `aws_iam_role` | `name` | `resourceName` (fallback `configuration.roleName`, `resourceId`) | `aws_iam_role.tf` |
| `AWS::DynamoDB::Table` | `aws_dynamodb_table` | `name` | `resourceName` (fallback `configuration.tableName`, `resourceId`) | `aws_dynamodb_table.tf` |
| `AWS::EKS::Cluster` | `aws_eks_cluster` | `name` | `resourceName` (fallback `configuration.name`, `resourceId`) | `aws_eks_cluster.tf` |
| `AWS::RDS::DBCluster` | `aws_rds_cluster` | `cluster_identifier` | `configuration.dbclusterIdentifier` (fallback `resourceName`, `resourceId`) | `aws_rds_cluster.tf` |

Any resource type outside this table (for example `AWS::RDS::DBInstance`, `AWS::Lambda::Function`, `AWS::SQS::Queue`) is reported under **Unsupported Resource Types** and never rendered.

`AWS::RDS::DBCluster` skeleton blocks never include master-login (`master_password`, `manage_master_user_password`, `master_user_secret_kms_key_id`), snapshot, or replica arguments. Their `publicly_accessible` argument requires `hashicorp/aws` 6.69.0 or newer.

## Installation

Requires Python 3.11+ (and optionally [OpenTofu](https://opentofu.org/) to format-check and plan imports).

```bash
# Using uv (recommended)
uv sync

# Or with pip in a virtual environment
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

## CLI Usage

```text
Usage: ac2ot [OPTIONS] COMMAND [ARGS]...

  Convert AWS Config discovery into OpenTofu import blocks and skeleton HCL.

Options:
  --version  Show the version and exit.
  --help     Show the message and exit.

Commands:
  discover  Discover AWS resources via read-only AWS Config APIs.
  generate  Generate OpenTofu import blocks, skeleton HCL, and report.md...
  report    Render a Markdown discovery report offline (counts and...
```

### 1. Discover resources from AWS Config (read-only)

```bash
uv run ac2ot discover \
  --profile readonly-audit \
  --region us-east-1 \
  --tags team=platform \
  --out discovery.json
```

Optional flags:

- `--profile`: AWS CLI profile name.
- `--region`: AWS region name.
- `--tags`: Filter resources by `key=value` tag (repeatable or comma-separated; AND semantics).
- `--types`: Specific AWS Config resource types to query (repeatable or comma-separated; defaults to all 9 allowlisted types).
- `--out`: Output JSON path (default: `discovery.json`).

#### Minimal Read-Only IAM Policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Ac2otReadOnlyDiscovery",
      "Effect": "Allow",
      "Action": [
        "config:ListDiscoveredResources",
        "config:BatchGetResourceConfig"
      ],
      "Resource": "*"
    }
  ]
}
```

### 2. Generate OpenTofu `import {}` blocks and skeleton HCL (offline)

Run against the bundled offline fixture with no AWS credentials:

```bash
uv run ac2ot generate --input tests/fixtures/discovery.json --out out/
tofu fmt -check -recursive out/
```

Observed output:

```text
Generated 9 .tf file(s) (10 supported, 3 unsupported) and out/report.md
```

Example generated `out/aws_security_group.tf`:

```hcl
# Generated by ac2ot from AWS Config discovery.
# AWS Config type: AWS::EC2::SecurityGroup -> aws_security_group

import {
  to = aws_security_group.app_web_sg
  id = "sg-0a1b2c3d4e5f00001"
}

resource "aws_security_group" "app_web_sg" {
  name   = "app-web-sg"
  vpc_id = "vpc-0a1b2c3d4e5f00001"
}

import {
  to = aws_security_group.db_internal_sg
  id = "sg-0a1b2c3d4e5f00002"
}

resource "aws_security_group" "db_internal_sg" {
  name   = "db-internal.sg"
  vpc_id = "vpc-0a1b2c3d4e5f00001"
}
```

Example generated `out/aws_iam_role.tf` (imports by role name, never the `AROA...` unique ID):

```hcl
# Generated by ac2ot from AWS Config discovery.
# AWS Config type: AWS::IAM::Role -> aws_iam_role

import {
  to = aws_iam_role.example_eks_node_role
  id = "example-eks-node-role"
}

resource "aws_iam_role" "example_eks_node_role" {
  name = "example-eks-node-role"
}
```

Example generated `out/aws_rds_cluster.tf` (imports by cluster identifier; booleans, numbers, and lists are native HCL literals):

```hcl
# Generated by ac2ot from AWS Config discovery.
# AWS Config type: AWS::RDS::DBCluster -> aws_rds_cluster

import {
  to = aws_rds_cluster.example_aurora_core
  id = "example-aurora-core"
}

resource "aws_rds_cluster" "example_aurora_core" {
  engine                  = "aurora-postgresql"
  engine_version          = "16.6"
  master_username         = "example_app_admin"
  db_subnet_group_name    = "example-db-subnets"
  vpc_security_group_ids  = ["sg-0a1b2c3d4e5f00002", "sg-0a1b2c3d4e5f00003"]
  storage_encrypted       = true
  kms_key_id              = "arn:aws:kms:us-east-1:111122223333:key/0a1b2c3d-4e5f-6071-8234-5a6b7c8d9e0f"
  backup_retention_period = 7
  deletion_protection     = true
  publicly_accessible     = false
}
```

### 3. Print or write the Markdown discovery report (offline)

```bash
uv run ac2ot report --input tests/fixtures/discovery.json
```

Observed output:

```markdown
# AWS Config to OpenTofu Import Report

## Summary

| Metric | Value |
| --- | ---: |
| Total discovered resources | 13 |
| Supported resources (rendered) | 10 |
| Unsupported resources (not rendered) | 3 |
| Resources missing tags | 4 |
| Tag filters applied | 1 |
| AWS region | `us-east-1` |

## Supported Resource Types

| AWS Config Type | OpenTofu Resource | ID Attribute | Output File | Count |
| --- | --- | --- | --- | ---: |
| `AWS::DynamoDB::Table` | `aws_dynamodb_table` | `name` | `aws_dynamodb_table.tf` | 1 |
| `AWS::EC2::Instance` | `aws_instance` | `id` | `aws_instance.tf` | 1 |
| `AWS::EC2::SecurityGroup` | `aws_security_group` | `id` | `aws_security_group.tf` | 2 |
| `AWS::EC2::Subnet` | `aws_subnet` | `id` | `aws_subnet.tf` | 1 |
| `AWS::EC2::VPC` | `aws_vpc` | `id` | `aws_vpc.tf` | 1 |
| `AWS::EKS::Cluster` | `aws_eks_cluster` | `name` | `aws_eks_cluster.tf` | 1 |
| `AWS::IAM::Role` | `aws_iam_role` | `name` | `aws_iam_role.tf` | 1 |
| `AWS::RDS::DBCluster` | `aws_rds_cluster` | `cluster_identifier` | `aws_rds_cluster.tf` | 1 |
| `AWS::S3::Bucket` | `aws_s3_bucket` | `bucket` | `aws_s3_bucket.tf` | 1 |

## Unsupported Resource Types

The following AWS Config resource types are outside the `ac2ot` allowlist and are never rendered to HCL:

| AWS Config Type | Count |
| --- | ---: |
| `AWS::Lambda::Function` | 1 |
| `AWS::RDS::DBInstance` | 1 |
| `AWS::SQS::Queue` | 1 |

## Next Steps

1. Verify formatting: `tofu fmt -check -recursive <out_dir>`
2. Configure your OpenTofu AWS provider block and run `tofu init`.
3. Inspect planned imports with `tofu plan` (or generate full resource bodies with `tofu plan -generate-config-out=generated/` against `import {}` blocks).
4. `ac2ot` never runs `tofu apply` and never touches OpenTofu state.
```

## Bringing Resources Under OpenTofu Management

1. Add a `providers.tf` configuring the `hashicorp/aws` provider for the target region/profile.
2. Run `tofu init` in the import directory.
3. Run `tofu plan` to inspect the diff between the skeleton `resource` blocks and live AWS state, or remove skeleton `resource` blocks for resources where you want OpenTofu to emit complete definitions via `tofu plan -generate-config-out=generated/`.
4. Review every planned change carefully before ever running an explicit apply in your standard IaC pipeline.

## Local Development & Verification

All verification runs offline without AWS credentials:

```bash
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run ac2ot generate --input tests/fixtures/discovery.json --out out/
tofu fmt -check -recursive out/
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
