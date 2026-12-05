"""Keyless Mnemonic Passive DNS observations for domains and IP addresses."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class MnemonicPassiveDNSProvider(BaseProvider):
    name: ClassVar[str] = "mnemonic"
    display_name: ClassVar[str] = "Mnemonic Passive DNS"
    description: ClassVar[str] = (
        "Free keyless historical DNS observations from the Mnemonic passive DNS API."
    )
    documentation: ClassVar[str] = "https://passivedns.mnemonic.no/"
    homepage: ClassVar[str] = "https://www.mnemonic.no/"
    supported_targets: ClassVar[set[str]] = {"domain", "ip"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 1.0
    healthcheck_url: ClassVar[str | None] = "https://api.mnemonic.no/pdns/v3/example.com?limit=1"
    limitations: ClassVar[dict[str, bool]] = {
        "passive_dns_is_historical": True,
        "not_current_resolution": True,
        "no_result_not_safety": True,
        "free_keyless_endpoint": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type not in {"domain", "ip"}:
            raise ProviderError(
                "Mnemonic Passive DNS supports domain and IP targets", provider=self.name
            )
        url = f"https://api.mnemonic.no/pdns/v3/{quote(target.value, safe=':.')}"
        data = await self.http.get_json(
            url,
            provider=self.name,
            params={"limit": min(max(context.max_items, 1), 100)},
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if not isinstance(data, dict):
            raise ProviderError(
                "Mnemonic Passive DNS returned an unexpected document", provider=self.name
            )
        if data.get("responseCode") not in {200, "200"}:
            raise ProviderError(
                "Mnemonic Passive DNS returned an unsuccessful response", provider=self.name
            )
        records = data.get("data")
        if not isinstance(records, list):
            raise ProviderError(
                "Mnemonic Passive DNS response is missing its data list", provider=self.name
            )
        return self.normalize(target, data, url)

    def normalize(self, target: Target, data: dict[str, Any], source_url: str) -> list[Evidence]:
        records = data.get("data") if isinstance(data.get("data"), list) else []
        total = data.get("count")
        if not records:
            return [
                EvidenceFactory().external(
                    entity_type=target.type,
                    entity_value=target.value,
                    data_type="passive_dns_lookup",
                    value={"status": "no_record_returned", "total_count": total},
                    source="mnemonic_passive_dns",
                    provider=self.name,
                    source_url=source_url,
                    metadata={
                        "passive_dns_is_historical": True,
                        "no_result_not_safety": True,
                    },
                )
            ]
        evidence = []
        for record in records[:100]:
            if not isinstance(record, dict):
                continue
            evidence.append(
                EvidenceFactory().external(
                    entity_type=target.type,
                    entity_value=target.value,
                    data_type="passive_dns_record",
                    value={
                        "query": record.get("query"),
                        "answer": record.get("answer"),
                        "rrtype": record.get("rrtype"),
                        "rrclass": record.get("rrclass"),
                        "times": record.get("times"),
                        "first_seen": _timestamp(record.get("firstSeenTimestamp")),
                        "last_seen": _timestamp(record.get("lastSeenTimestamp")),
                        "min_ttl": record.get("minTtl"),
                        "max_ttl": record.get("maxTtl"),
                        "tlp": record.get("tlp"),
                        "flags": record.get("flags")
                        if isinstance(record.get("flags"), list)
                        else [],
                    },
                    source="mnemonic_passive_dns",
                    provider=self.name,
                    source_url=source_url,
                    historical=True,
                    metadata={
                        "keyless": True,
                        "total_count": total,
                        "returned_records": len(records[:100]),
                        "records_truncated": isinstance(total, int) and total > len(records[:100]),
                        "passive_dns_is_historical": True,
                        "not_current_resolution": True,
                    },
                )
            )
        return evidence


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, (int, float)) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value / 1000, UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return None
