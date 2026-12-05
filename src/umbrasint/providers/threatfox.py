"""Authenticated exact IOC searches against ThreatFox; never IOC submission."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class ThreatFoxProvider(BaseProvider):
    name = "threatfox"
    display_name = "ThreatFox (abuse.ch)"
    description = "Exact read-only IOC searches; no indicator submission or malware download."
    documentation = "https://threatfox.abuse.ch/api/"
    homepage = "https://threatfox.abuse.ch/"
    supported_targets: ClassVar[set[str]] = {"domain", "ip", "url", "hash"}
    requires_api_key = True
    min_interval = 1.0

    def auth_headers(self) -> dict[str, str]:
        return {"Auth-Key": self.api_key or "", "Accept": "application/json"}

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        url = "https://threatfox-api.abuse.ch/api/v1/"
        result = await self.http.request(
            "POST",
            url,
            provider=self.name,
            headers=self.auth_headers(),
            json_body={"query": "search_ioc", "search_term": target.value, "exact_match": True},
            min_interval=self.min_interval,
            concurrency=1,
        )
        try:
            data = result.json()
        except ValueError as exc:
            raise ProviderError("ThreatFox returned invalid JSON", provider=self.name) from exc
        if not isinstance(data, dict) or not data.get("query_status"):
            raise ProviderError("ThreatFox response is missing query_status", provider=self.name)
        return self.normalize(target, data, url, context.max_items)

    def normalize(
        self, target: Target, data: dict[str, Any], source_url: str, limit: int
    ) -> list[Evidence]:
        status = str(data["query_status"])
        if status not in {"ok", "no_result"}:
            raise ProviderError(
                f"ThreatFox rejected the lookup (query_status={status})", provider=self.name
            )
        raw_items = data.get("data", []) if status == "ok" else []
        if isinstance(raw_items, dict):
            raw_items = [raw_items]
        if not isinstance(raw_items, list):
            raise ProviderError("ThreatFox returned malformed IOC data", provider=self.name)
        fields = (
            "id",
            "ioc",
            "threat_type",
            "ioc_type",
            "malware",
            "malware_printable",
            "confidence_level",
            "first_seen",
            "last_seen",
            "reference",
            "reporter",
            "tags",
        )
        items = [
            {key: item.get(key) for key in fields if key in item}
            for item in raw_items[:limit]
            if isinstance(item, dict)
        ]
        return [
            EvidenceFactory().external(
                entity_type=target.type,
                entity_value=target.value,
                data_type="threatfox_ioc_report",
                value={"query_status": status, "matches": items},
                source="threatfox_community_api",
                provider=self.name,
                source_url=source_url,
                metadata={
                    "no_result_not_safety": True,
                    "submission_performed": False,
                    "coverage_limitation": "The community API excludes IOCs older than six months; no result does not prove an IOC was never listed.",
                },
            )
        ]
