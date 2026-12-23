"""Discovery data model, tag extraction/filtering, and JSON serialization."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ac2ot.allowlist import SAFE_CONFIG_KEYS

SCHEMA_VERSION = "1.0"

# A retained configuration value: a scalar, or a list of strings projected from
# a list of objects (for example security group IDs).
ConfigValue = str | bool | int | tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DiscoveredResource:
    """Normalized AWS Config resource record with raw tags stripped."""

    resource_type: str
    resource_id: str
    resource_name: str | None = None
    aws_region: str | None = None
    availability_zone: str | None = None
    has_tags: bool = False
    tag_count: int = 0
    configuration: Mapping[str, ConfigValue] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.configuration, dict):
            object.__setattr__(self, "configuration", dict(self.configuration))

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a deterministic JSON-compatible dict (no raw tags)."""
        return {
            "resourceType": self.resource_type,
            "resourceId": self.resource_id,
            "resourceName": self.resource_name,
            "awsRegion": self.aws_region,
            "availabilityZone": self.availability_zone,
            "hasTags": self.has_tags,
            "tagCount": self.tag_count,
            "configuration": dict(sorted(self.configuration.items())),
        }


@dataclass(frozen=True, slots=True)
class DiscoveryDocument:
    """Top-level discovery.json document."""

    resources: tuple[DiscoveredResource, ...]
    schema_version: str = SCHEMA_VERSION
    region: str | None = None
    requested_types: tuple[str, ...] = ()
    tag_filter_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a deterministic JSON-compatible dict."""
        sorted_resources = sorted(
            self.resources,
            key=lambda r: (r.resource_type, r.resource_id, r.resource_name or ""),
        )
        return {
            "schemaVersion": self.schema_version,
            "region": self.region,
            "requestedTypes": sorted(set(self.requested_types)),
            "tagFilterCount": self.tag_filter_count,
            "resources": [r.to_dict() for r in sorted_resources],
        }


def parse_tag_filters(raw_filters: Sequence[str]) -> dict[str, str]:
    """Parse ``key=value`` tag filters (repeatable or comma-separated).

    Raises:
        ValueError: If any entry is malformed. Error messages intentionally
            omit raw tag values so sensitive values are never printed.
    """
    parsed: dict[str, str] = {}
    for raw_entry in raw_filters:
        for token in raw_entry.split(","):
            entry = token.strip()
            if not entry:
                raise ValueError("Tag filter entry cannot be empty; expected key=value")
            key, sep, value = entry.partition("=")
            key = key.strip()
            value = value.strip()
            if not sep or not key or not value:
                raise ValueError("Tag filter must use non-empty key=value format")
            parsed[key] = value
    return parsed


def parse_resource_types(raw_types: Sequence[str]) -> tuple[str, ...]:
    """Parse AWS Config resource type names (repeatable or comma-separated)."""
    result: list[str] = []
    for raw_entry in raw_types:
        for token in raw_entry.split(","):
            entry = token.strip()
            if not entry:
                raise ValueError("Resource type cannot be empty")
            result.append(entry)
    return tuple(sorted(set(result)))


def _parse_json_maybe(value: Any) -> Any:
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            return None
    return value


def _collect_tags_from_container(container: Any, target: dict[str, str]) -> None:
    parsed = _parse_json_maybe(container)
    if isinstance(parsed, Mapping):
        for k, v in parsed.items():
            if k is not None and v is not None and not isinstance(v, (dict, list)):
                target[str(k)] = str(v)
    elif isinstance(parsed, list):
        for entry in parsed:
            if not isinstance(entry, Mapping):
                continue
            key = entry.get("key") if "key" in entry else entry.get("Key")
            value = entry.get("value") if "value" in entry else entry.get("Value")
            if key is not None and value is not None:
                target[str(key)] = str(value)


def extract_tags(raw_item: Mapping[str, Any]) -> dict[str, str]:
    """Extract tags from an AWS Config BaseConfigurationItem or fixture record.

    Tags are only used in memory for filtering and presence counting; they are
    never logged, printed, or written to generated HCL or reports.
    """
    tags: dict[str, str] = {}

    if "tags" in raw_item:
        _collect_tags_from_container(raw_item.get("tags"), tags)

    config_obj = _parse_json_maybe(raw_item.get("configuration"))
    if isinstance(config_obj, Mapping):
        if "tags" in config_obj:
            _collect_tags_from_container(config_obj.get("tags"), tags)
        if "tagList" in config_obj:
            _collect_tags_from_container(config_obj.get("tagList"), tags)

    supplementary = raw_item.get("supplementaryConfiguration")
    if isinstance(supplementary, Mapping):
        if "Tags" in supplementary:
            _collect_tags_from_container(supplementary.get("Tags"), tags)
        if "BucketTaggingConfiguration" in supplementary:
            tagging = _parse_json_maybe(supplementary.get("BucketTaggingConfiguration"))
            if isinstance(tagging, Mapping):
                tag_sets = tagging.get("tagSets")
                if isinstance(tag_sets, list):
                    for tag_set in tag_sets:
                        if isinstance(tag_set, Mapping) and "tags" in tag_set:
                            _collect_tags_from_container(tag_set.get("tags"), tags)

    return tags


def matches_tag_filters(tags: Mapping[str, str], filters: Mapping[str, str]) -> bool:
    """Return True if ``tags`` matches every ``key=value`` pair in ``filters``."""
    if not filters:
        return True
    return all(tags.get(key) == value for key, value in filters.items())


def _clean_optional_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else None
    return None


def _resolve_config_path(config_obj: Mapping[str, Any], path: str) -> Any:
    """Resolve a dotted configuration path; a ``key[]`` segment projects a list of objects."""
    if path in config_obj:
        # Already normalized: a reloaded discovery.json keeps projected paths as verbatim keys.
        return config_obj[path]
    nodes: list[Any] = [config_obj]
    projected = False
    for segment in path.split("."):
        key = segment.removesuffix("[]")
        # A malformed element becomes None so a projected list is never partially kept.
        nodes = [node.get(key) if isinstance(node, Mapping) else None for node in nodes]
        if key != segment:
            projected = True
            nodes = [item for node in nodes if isinstance(node, list) for item in node]
    return nodes if projected else (nodes[0] if nodes else None)


def _clean_config_value(value: Any) -> ConfigValue | None:
    """Keep a non-empty string, boolean, integer, or list of strings; drop everything else."""
    if isinstance(value, str):
        return _clean_optional_str(value)
    if isinstance(value, (bool, int)):
        return value
    if isinstance(value, list) and all(isinstance(item, str) and item.strip() for item in value):
        return tuple(item.strip() for item in value) or None
    return None


def normalize_config_item(
    raw_item: Mapping[str, Any],
) -> tuple[DiscoveredResource, dict[str, str]]:
    """Normalize a raw AWS Config item or JSON record and strip raw tags.

    Returns:
        Tuple of ``(DiscoveredResource, extracted_tags)``. Callers may use
        ``extracted_tags`` for in-memory filtering and must never persist or
        print them.
    """
    resource_type = _clean_optional_str(raw_item.get("resourceType"))
    resource_id = _clean_optional_str(raw_item.get("resourceId"))
    if not resource_type or not resource_id:
        raise ValueError("Discovery resource must include non-empty resourceType and resourceId")

    tags = extract_tags(raw_item)
    if tags:
        tag_count = len(tags)
        has_tags = True
    else:
        raw_tag_count = raw_item.get("tagCount")
        raw_has_tags = raw_item.get("hasTags")
        if isinstance(raw_tag_count, int) and not isinstance(raw_tag_count, bool):
            tag_count = max(0, raw_tag_count)
            has_tags = bool(raw_has_tags) if isinstance(raw_has_tags, bool) else tag_count > 0
        elif isinstance(raw_has_tags, bool):
            has_tags = raw_has_tags
            tag_count = 1 if has_tags else 0
        else:
            has_tags = False
            tag_count = 0

    safe_config: dict[str, ConfigValue] = {}
    config_obj = _parse_json_maybe(raw_item.get("configuration"))
    if isinstance(config_obj, Mapping):
        for path in sorted(SAFE_CONFIG_KEYS):
            val = _clean_config_value(_resolve_config_path(config_obj, path))
            if val is not None:
                safe_config[path] = val

    resource = DiscoveredResource(
        resource_type=resource_type,
        resource_id=resource_id,
        resource_name=_clean_optional_str(raw_item.get("resourceName")),
        aws_region=_clean_optional_str(raw_item.get("awsRegion")),
        availability_zone=_clean_optional_str(raw_item.get("availabilityZone")),
        has_tags=has_tags,
        tag_count=tag_count,
        configuration=safe_config,
    )
    return resource, tags


def dump_discovery(doc: DiscoveryDocument, path: Path) -> None:
    """Write a deterministic ``discovery.json`` file (UTF-8, LF)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc.to_dict(), indent=2) + "\n"
    path.write_text(payload, encoding="utf-8", newline="\n")


def load_discovery(path: Path) -> DiscoveryDocument:
    """Load and normalize a ``discovery.json`` file, stripping any raw tags."""
    try:
        raw_data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in discovery file: {path}") from exc

    if isinstance(raw_data, list):
        raw_resources = raw_data
        region = None
        requested_types: tuple[str, ...] = ()
        tag_filter_count = 0
        schema_version = SCHEMA_VERSION
    elif isinstance(raw_data, Mapping):
        raw_resources = raw_data.get("resources")
        if not isinstance(raw_resources, list):
            raise ValueError("Discovery JSON object must contain a 'resources' list")
        region = _clean_optional_str(raw_data.get("region"))
        raw_req_types = raw_data.get("requestedTypes", [])
        requested_types = (
            tuple(sorted({t for t in raw_req_types if isinstance(t, str) and t.strip()}))
            if isinstance(raw_req_types, list)
            else ()
        )
        raw_filter_count = raw_data.get("tagFilterCount", 0)
        tag_filter_count = (
            max(0, raw_filter_count)
            if isinstance(raw_filter_count, int) and not isinstance(raw_filter_count, bool)
            else 0
        )
        schema_version = _clean_optional_str(raw_data.get("schemaVersion")) or SCHEMA_VERSION
    else:
        raise ValueError("Discovery JSON must be an object with 'resources' or a list of resources")

    normalized: list[DiscoveredResource] = []
    for item in raw_resources:
        if not isinstance(item, Mapping):
            raise ValueError("Each discovery resource entry must be a JSON object")
        resource, _ = normalize_config_item(item)
        normalized.append(resource)

    normalized.sort(key=lambda r: (r.resource_type, r.resource_id, r.resource_name or ""))
    return DiscoveryDocument(
        resources=tuple(normalized),
        schema_version=schema_version,
        region=region,
        requested_types=requested_types,
        tag_filter_count=tag_filter_count,
    )
