"""Thin read-only AWS Config discovery client.

Uses exclusively ``config:ListDiscoveredResources`` and
``config:BatchGetResourceConfig`` with full pagination and batch chunking.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import boto3

from ac2ot.allowlist import SUPPORTED_CONFIG_TYPES
from ac2ot.discovery import (
    DiscoveredResource,
    DiscoveryDocument,
    matches_tag_filters,
    normalize_config_item,
)

LIST_PAGE_LIMIT = 100
BATCH_GET_LIMIT = 100
DEFAULT_MAX_UNPROCESSED_RETRIES = 3


class DiscoveryError(RuntimeError):
    """Raised when AWS Config discovery cannot complete cleanly."""


class ConfigDiscoveryClient:
    """Thin AWS Config client limited to two read-only discovery APIs."""

    def __init__(
        self,
        *,
        profile: str | None = None,
        region: str | None = None,
        client: Any | None = None,
        max_unprocessed_retries: int = DEFAULT_MAX_UNPROCESSED_RETRIES,
    ) -> None:
        if client is not None:
            self._client = client
            client_region = getattr(getattr(client, "meta", None), "region_name", None)
            self._region = region or (client_region if isinstance(client_region, str) else None)
        else:
            session = boto3.Session(profile_name=profile, region_name=region)
            self._client = session.client("config")
            self._region = region or session.region_name
        self._max_unprocessed_retries = max(0, max_unprocessed_retries)

    @property
    def region(self) -> str | None:
        """AWS region configured on the underlying Config client."""
        return self._region

    def list_discovered_resources(self, resource_type: str) -> list[dict[str, str]]:
        """Paginate ``config:ListDiscoveredResources`` for a single resource type."""
        keys: list[dict[str, str]] = []
        next_token: str | None = None
        seen_tokens: set[str] = set()

        while True:
            params: dict[str, Any] = {
                "resourceType": resource_type,
                "limit": LIST_PAGE_LIMIT,
            }
            if next_token is not None:
                params["nextToken"] = next_token

            response = self._client.list_discovered_resources(**params)
            for ident in response.get("resourceIdentifiers", []):
                rtype = ident.get("resourceType") or resource_type
                rid = ident.get("resourceId")
                if rtype and rid:
                    keys.append({"resourceType": str(rtype), "resourceId": str(rid)})

            next_token = response.get("nextToken")
            if not next_token:
                break
            if next_token in seen_tokens:
                raise DiscoveryError(
                    f"AWS Config pagination repeated nextToken for resourceType={resource_type}"
                )
            seen_tokens.add(next_token)

        return keys

    def batch_get_resource_config(
        self,
        resource_keys: Sequence[Mapping[str, str]],
    ) -> list[dict[str, Any]]:
        """Call ``config:BatchGetResourceConfig`` in batches of up to 100 keys."""
        if not resource_keys:
            return []

        items: list[dict[str, Any]] = []
        key_list = [
            {"resourceType": str(k["resourceType"]), "resourceId": str(k["resourceId"])}
            for k in resource_keys
        ]

        for start in range(0, len(key_list), BATCH_GET_LIMIT):
            pending = key_list[start : start + BATCH_GET_LIMIT]
            attempts = 0
            while pending:
                response = self._client.batch_get_resource_config(resourceKeys=pending)
                items.extend(response.get("baseConfigurationItems", []))
                unprocessed = response.get("unprocessedResourceKeys", [])
                if not unprocessed:
                    break
                attempts += 1
                if attempts > self._max_unprocessed_retries:
                    raise DiscoveryError(
                        f"AWS Config left {len(unprocessed)} resource key(s) unprocessed "
                        f"after {self._max_unprocessed_retries} retries"
                    )
                pending = [
                    {"resourceType": str(k["resourceType"]), "resourceId": str(k["resourceId"])}
                    for k in unprocessed
                ]

        return items

    def discover(
        self,
        *,
        resource_types: Sequence[str] | None = None,
        tag_filters: Mapping[str, str] | None = None,
    ) -> DiscoveryDocument:
        """Discover resources across ``resource_types`` and apply optional tag filters."""
        types_to_query = (
            tuple(sorted(set(resource_types))) if resource_types else SUPPORTED_CONFIG_TYPES
        )
        filters = dict(tag_filters or {})

        all_keys: list[dict[str, str]] = []
        for resource_type in types_to_query:
            all_keys.extend(self.list_discovered_resources(resource_type))

        raw_items = self.batch_get_resource_config(all_keys)

        matched: list[DiscoveredResource] = []
        for raw_item in raw_items:
            resource, tags = normalize_config_item(raw_item)
            if matches_tag_filters(tags, filters):
                matched.append(resource)

        matched.sort(key=lambda r: (r.resource_type, r.resource_id, r.resource_name or ""))
        return DiscoveryDocument(
            resources=tuple(matched),
            region=self._region,
            requested_types=types_to_query,
            tag_filter_count=len(filters),
        )
