"""Internet Archive Wayback CDX historical capture lookups (never Save Page Now)."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class WaybackProvider(BaseProvider):
    name = "wayback"
    display_name = "Internet Archive Wayback CDX"
    description = "Historical public web captures; no Save Page Now or live-target archiving."
    documentation = "https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server"
    homepage = "https://web.archive.org/"
    supported_targets: ClassVar[set[str]] = {"domain", "url"}
    min_interval = 2.5

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        url = "https://web.archive.org/cdx/search/cdx"
        params = {
            "url": target.value if target.type == "url" else f"*.{target.value}",
            "output": "json",
            "fl": "timestamp,original,statuscode,mimetype,digest",
            "filter": "statuscode:200",
            "collapse": "urlkey",
            "limit": min(max(context.max_items, 1), 200),
        }
        if target.type == "url":
            params["matchType"] = "exact"
        else:
            params["matchType"] = "domain"
        data = await self.http.get_json(
            url,
            provider=self.name,
            params=params,
            min_interval=self.min_interval,
            timeout=45,
            concurrency=1,
            cache_ttl=86400,
        )
        if not isinstance(data, list):
            raise ProviderError("Wayback CDX returned an unexpected response", provider=self.name)
        return self.normalize(target, data, context.max_items)

    def normalize(self, target: Target, data: list[Any], limit: int) -> list[Evidence]:
        if not data:
            return []
        if not isinstance(data[0], list):
            raise ProviderError("Wayback CDX header row is missing", provider=self.name)
        header = [str(item) for item in data[0]]
        evidence: list[Evidence] = []
        for row in data[1:]:
            if len(evidence) >= limit:
                break
            if not isinstance(row, list):
                continue
            item = dict(zip(header, row, strict=False))
            original = item.get("original")
            if not original:
                continue
            evidence.append(
                EvidenceFactory().external(
                    entity_type="url",
                    entity_value=str(original),
                    data_type="wayback_capture",
                    value=item,
                    source="wayback_cdx",
                    provider=self.name,
                    source_url=f"https://web.archive.org/web/{item.get('timestamp', '')}/{original}",
                    historical=True,
                    metadata={
                        "queried_target": target.value,
                        "current_state_claim": False,
                        "save_page_now_used": False,
                    },
                )
            )
        return evidence
