"""Keyless PeeringDB network records for autonomous systems."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class PeeringDBProvider(BaseProvider):
    name: ClassVar[str] = "peeringdb"
    display_name: ClassVar[str] = "PeeringDB"
    description: ClassVar[str] = (
        "Free keyless network, organization, traffic, and interconnection metadata for an ASN."
    )
    documentation: ClassVar[str] = "https://www.peeringdb.com/apidocs/"
    homepage: ClassVar[str] = "https://www.peeringdb.com/"
    supported_targets: ClassVar[set[str]] = {"asn"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 1.0
    healthcheck_url: ClassVar[str | None] = "https://www.peeringdb.com/api/net?asn=15169"
    limitations: ClassVar[dict[str, bool]] = {
        "self_reported_by_network": True,
        "not_ownership_proof": True,
        "no_result_not_safety": True,
        "free_keyless_endpoint": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "asn":
            raise ProviderError("PeeringDB only supports ASN targets", provider=self.name)
        number = target.value.upper().removeprefix("AS")
        url = "https://www.peeringdb.com/api/net"
        data = await self.http.get_json(
            url,
            provider=self.name,
            params={"asn": number},
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=21600,
        )
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            raise ProviderError("PeeringDB returned an unexpected document", provider=self.name)
        return self.normalize(target, data, number)

    def normalize(self, target: Target, data: dict[str, Any], number: str) -> list[Evidence]:
        rows = data.get("data") or []
        if not rows:
            return [
                EvidenceFactory().external(
                    entity_type="asn",
                    entity_value=target.value,
                    data_type="peeringdb_lookup",
                    value={"status": "no_record_returned", "asn": number},
                    source="peeringdb_api",
                    provider=self.name,
                    source_url=f"https://www.peeringdb.com/asn/{number}",
                    metadata={"no_result_not_safety": True},
                )
            ]
        row = rows[0] if isinstance(rows[0], dict) else {}
        social = row.get("social_media")
        value = {
            "asn": row.get("asn"),
            "name": row.get("name"),
            "aka": row.get("aka"),
            "website": row.get("website"),
            "info_type": row.get("info_type"),
            "info_types": _string_list(row.get("info_types")),
            "info_prefixes4": row.get("info_prefixes4"),
            "info_prefixes6": row.get("info_prefixes6"),
            "info_traffic": row.get("info_traffic"),
            "info_ratio": row.get("info_ratio"),
            "info_scope": row.get("info_scope"),
            "info_unicast": row.get("info_unicast"),
            "info_multicast": row.get("info_multicast"),
            "info_ipv6": row.get("info_ipv6"),
            "ix_count": row.get("ix_count"),
            "fac_count": row.get("fac_count"),
            "looking_glass": row.get("looking_glass"),
            "route_server": row.get("route_server"),
            "irr_as_set": row.get("irr_as_set"),
            "social_media": _social_media(social),
            "updated": row.get("updated"),
        }
        return [
            EvidenceFactory().external(
                entity_type="asn",
                entity_value=target.value,
                data_type="peeringdb_network",
                value=value,
                source="peeringdb_api",
                provider=self.name,
                source_url=f"https://www.peeringdb.com/asn/{number}",
                metadata={
                    "keyless": True,
                    "self_reported_by_network": True,
                    "not_ownership_proof": True,
                    "interconnection_counts_change_over_time": True,
                },
            )
        ]


def _string_list(value: Any, limit: int = 20) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value[:limit] if isinstance(item, (str, int, float))]


def _social_media(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list):
        return []
    items = []
    for entry in value[:20]:
        if isinstance(entry, dict):
            items.append(
                {
                    "service": str(entry.get("service") or "")[:80],
                    "identifier": str(entry.get("identifier") or "")[:500],
                }
            )
    return items
