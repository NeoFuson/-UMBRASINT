"""Keyless ASN and IP routing observations from the public BGPView API."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class BGPViewProvider(BaseProvider):
    name: ClassVar[str] = "bgpview"
    display_name: ClassVar[str] = "BGPView"
    description: ClassVar[str] = (
        "Public ASN registration, announced prefixes, and IP-to-prefix routing observations."
    )
    documentation: ClassVar[str] = "https://bgpview.docs.apiary.io/"
    homepage: ClassVar[str] = "https://bgpview.io/"
    supported_targets: ClassVar[set[str]] = {"asn", "ip"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 1.0
    healthcheck_url: ClassVar[str | None] = "https://api.bgpview.io/asn/15169"
    limitations: ClassVar[dict[str, bool]] = {
        "no_result_not_safety": True,
        "routing_observation_not_ownership": True,
        "public_bgp_snapshot": True,
    }
    _api_root: ClassVar[str] = "https://api.bgpview.io"

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type == "asn":
            number = target.value.upper().removeprefix("AS")
            overview = await self._get(f"/asn/{quote(number)}")
            prefixes = await self._get(f"/asn/{quote(number)}/prefixes")
            return self.normalize_asn(target, overview, prefixes, context.max_items)
        if target.type == "ip":
            document = await self._get(f"/ip/{quote(target.value, safe=':.')}")
            return self.normalize_ip(target, document, context.max_items)
        raise ProviderError("BGPView only supports ASN and IP targets", provider=self.name)

    async def _get(self, path: str) -> dict[str, Any]:
        data = await self.http.get_json(
            f"{self._api_root}{path}",
            provider=self.name,
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if not isinstance(data, dict) or data.get("status") != "ok":
            raise ProviderError("BGPView returned an unsuccessful document", provider=self.name)
        payload = data.get("data")
        if not isinstance(payload, dict):
            raise ProviderError("BGPView data field is not an object", provider=self.name)
        return payload

    def normalize_asn(
        self,
        target: Target,
        overview: dict[str, Any],
        prefixes: dict[str, Any],
        limit: int,
    ) -> list[Evidence]:
        factory = EvidenceFactory()
        raw_rir = overview.get("rir_allocation")
        rir: dict[str, Any] = raw_rir if isinstance(raw_rir, dict) else {}
        value = {
            "asn": overview.get("asn"),
            "name": overview.get("name"),
            "description_short": overview.get("description_short"),
            "country_code": overview.get("country_code"),
            "website": overview.get("website"),
            "email_contacts": (overview.get("email_contacts") or [])[:10],
            "abuse_contacts": (overview.get("abuse_contacts") or [])[:10],
            "looking_glass": overview.get("looking_glass"),
            "traffic_estimation": overview.get("traffic_estimation"),
            "rir": rir.get("rir_name"),
            "date_allocated": rir.get("date_allocated"),
            "allocation_status": rir.get("allocation_status"),
        }
        results = [
            factory.external(
                entity_type="asn",
                entity_value=target.value,
                data_type="bgpview_asn",
                value=value,
                source="bgpview_api",
                provider=self.name,
                source_url=f"{self._api_root}/asn/{target.value.removeprefix('AS')}",
                metadata={**self.limitations, "contact_data_is_public": True},
            )
        ]
        seen: set[str] = set()
        for family in ("ipv4_prefixes", "ipv6_prefixes"):
            rows = prefixes.get(family)
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, dict) or not row.get("prefix"):
                    continue
                prefix = str(row["prefix"])
                if prefix in seen:
                    continue
                seen.add(prefix)
                results.append(
                    factory.external(
                        entity_type="asn",
                        entity_value=target.value,
                        data_type="bgpview_prefix",
                        value={
                            "prefix": prefix,
                            "ip": row.get("ip"),
                            "cidr": row.get("cidr"),
                            "family": "ipv4" if family == "ipv4_prefixes" else "ipv6",
                        },
                        source="bgpview_api",
                        provider=self.name,
                        source_url=f"{self._api_root}/asn/{target.value.removeprefix('AS')}/prefixes",
                        metadata={**self.limitations},
                    )
                )
                if len(results) > limit:
                    break
        return results

    def normalize_ip(self, target: Target, document: dict[str, Any], limit: int) -> list[Evidence]:
        factory = EvidenceFactory()
        raw_rir = document.get("rir_allocation")
        rir: dict[str, Any] = raw_rir if isinstance(raw_rir, dict) else {}
        rows = document.get("prefixes")
        prefixes = rows if isinstance(rows, list) else []
        results = [
            factory.external(
                entity_type="ip",
                entity_value=target.value,
                data_type="bgpview_ip",
                value={
                    "ip": target.value,
                    "rir": rir.get("rir_name"),
                    "country_code": rir.get("country_code"),
                    "date_allocated": rir.get("date_allocated"),
                    "allocation_status": rir.get("allocation_status"),
                    "prefix_count": len(prefixes),
                },
                source="bgpview_api",
                provider=self.name,
                source_url=f"{self._api_root}/ip/{target.value}",
                metadata={**self.limitations},
            )
        ]
        for row in prefixes[:limit]:
            if not isinstance(row, dict) or not row.get("prefix"):
                continue
            raw_asn = row.get("asn")
            asn: dict[str, Any] = raw_asn if isinstance(raw_asn, dict) else {}
            results.append(
                factory.external(
                    entity_type="ip",
                    entity_value=target.value,
                    data_type="bgpview_ip_prefix",
                    value={
                        "prefix": row.get("prefix"),
                        "ip": row.get("ip"),
                        "cidr": row.get("cidr"),
                        "asn": asn.get("asn"),
                        "asn_name": asn.get("name"),
                        "asn_description": asn.get("description_short"),
                        "asn_country_code": asn.get("country_code"),
                    },
                    source="bgpview_api",
                    provider=self.name,
                    source_url=f"{self._api_root}/ip/{target.value}",
                    metadata={**self.limitations},
                )
            )
        return results
