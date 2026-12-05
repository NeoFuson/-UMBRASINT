"""Keyless HackerTarget host search with strict quota and scope handling."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class HackerTargetProvider(BaseProvider):
    name: ClassVar[str] = "hackertarget"
    display_name: ClassVar[str] = "HackerTarget"
    description: ClassVar[str] = (
        "Free keyless host search for a domain. The public API has a small daily quota and is disabled by default."
    )
    documentation: ClassVar[str] = "https://hackertarget.com/hostsearch-faq/"
    homepage: ClassVar[str] = "https://hackertarget.com/"
    supported_targets: ClassVar[set[str]] = {"domain"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 3.0
    healthcheck_url: ClassVar[str | None] = None
    limitations: ClassVar[dict[str, bool]] = {
        "free_api_daily_limit": True,
        "third_party_enumeration": True,
        "no_result_not_safety": True,
        "disabled_by_default": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "domain":
            raise ProviderError(
                "HackerTarget host search only supports domains", provider=self.name
            )
        url = "https://api.hackertarget.com/hostsearch/"
        result = await self.http.request(
            "GET",
            url,
            provider=self.name,
            params={"q": target.value},
            min_interval=self.min_interval,
            concurrency=1,
            attempts=1,
        )
        text = result.text.strip()
        if not text:
            return self._no_result(target, url)
        lowered = text.lower()
        if "api count exceeded" in lowered or lowered.startswith("error"):
            raise ProviderError(
                "HackerTarget free quota exhausted or query rejected", provider=self.name
            )
        return self.normalize(target, text, url, context.max_items)

    def normalize(
        self, target: Target, text: str, source_url: str, limit: int = 300
    ) -> list[Evidence]:
        domain = target.value.lower().rstrip(".")
        evidence: list[Evidence] = []
        seen: set[tuple[str, str]] = set()
        for line in text.splitlines():
            if len(evidence) >= max(0, limit):
                break
            host, separator, address = line.partition(",")
            host = host.strip().lower().rstrip(".")
            address = address.strip()
            if not separator or not host or not address:
                continue
            if host != domain and not host.endswith(f".{domain}"):
                continue
            key = (host, address)
            if key in seen:
                continue
            seen.add(key)
            evidence.append(
                EvidenceFactory().external(
                    entity_type="hostname",
                    entity_value=host,
                    data_type="hackertarget_host",
                    value={"hostname": host, "address": address},
                    source="hackertarget_hostsearch",
                    provider=self.name,
                    source_url=source_url,
                    metadata={
                        "keyless": True,
                        "queried_domain": domain,
                        "third_party_enumeration": True,
                        "host_may_be_historical_or_stale": True,
                        "no_result_not_safety": True,
                    },
                )
            )
        return evidence or self._no_result(target, source_url)

    def _no_result(self, target: Target, source_url: str) -> list[Evidence]:
        return [
            EvidenceFactory().external(
                entity_type="domain",
                entity_value=target.value,
                data_type="hackertarget_lookup",
                value={"status": "no_host_returned"},
                source="hackertarget_hostsearch",
                provider=self.name,
                source_url=source_url,
                metadata={"no_result_not_safety": True},
            )
        ]
