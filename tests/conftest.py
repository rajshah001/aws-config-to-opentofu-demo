"""Shared pytest fixtures ensuring all tests run strictly offline without AWS credentials."""

from __future__ import annotations

from pathlib import Path

import pytest

_AWS_ENV_VARS = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
)


@pytest.fixture(autouse=True)
def _no_aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """Strip AWS credentials and disable EC2 IMDS so tests are strictly offline."""
    for var in _AWS_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


@pytest.fixture()
def fixture_discovery_path() -> Path:
    """Return path to the bundled offline discovery.json fixture."""
    return Path(__file__).parent / "fixtures" / "discovery.json"


@pytest.fixture()
def fixture_rds_dbinstance_path() -> Path:
    """Return path to the bundled offline AWS::RDS::DBInstance configuration item fixture."""
    return Path(__file__).parent / "fixtures" / "rds-dbinstance.json"
