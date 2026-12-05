"""Common Crawl CDXJ index lookups using the advertised current collection."""

from __future__ import annotations

import json
from typing import ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext
from umbrasint.utils.text import truncate


class CommonCrawlProvider(BaseProvider):
    name = "commoncrawl"
    display_name = "Common Crawl CDXJ"
    description = "Historical URL index records from one advertised Common Crawl collection."
    documentation = "https://commoncrawl.org/cdxj-index"
    homepage = "https://commoncrawl.org/"
    supported_targets: ClassVar[set[str]] = {"domain", "url"}
    healthcheck_url = "https://index.commoncrawl.org/collinfo.json"
    min_interval = 3.0

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        collections = await self.http.get_json(
            self.healthcheck_url,
            provider=self.name,
            cache_ttl=86400,
            min_interval=self.min_interval,
            concurrency=1,
        )
        if not isinstance(collections, list) or not collections:
            raise ProviderError("Common Crawl collection list is empty", provider=self.name)
        index_url = collections[0].get("cdx-api")
        if not isinstance(index_url, str) or not index_url.startswith(
            "https://index.commoncrawl.org/"
        ):
            raise ProviderError(
                "Common Crawl returned an invalid index endpoint", provider=self.name
            )
        params = {
            "url": target.value,
            "output": "json",
            "matchType": "exact" if target.type == "url" else "domain",
            "filter": "=status:200",
            "limit": min(max(context.max_items, 1), 200),
        }
        result = await self.http.request(
            "GET",
            index_url,
            provider=self.name,
            params=params,
            allowed_statuses={200, 404},
            min_interval=self.min_interval,
            timeout=45,
            concurrency=1,
        )
        if result.status_code == 404:
            return [
                EvidenceFactory().external(
                    entity_type=target.type,
                    entity_value=target.value,
                    data_type="commoncrawl_index_lookup",
                    value={
                        "status": "no_capture_response",
                        "provider_message": truncate(result.text, 300),
                    },
                    source="commoncrawl_cdxj",
                    provider=self.name,
                    source_url=index_url,
                    metadata={"collection": collections[0].get("id"), "no_result_not_safety": True},
                )
            ]
        return self.normalize(
            target, result.text, index_url, collections[0].get("id"), context.max_items
        )

    def normalize(
        self,
        target: Target,
        text: str,
        source_url: str,
        collection: str | None,
        limit: int,
    ) -> list[Evidence]:
        evidence: list[Evidence] = []
        for line in text.splitlines():
            if len(evidence) >= limit:
                break
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ProviderError(
                    "Common Crawl returned malformed NDJSON", provider=self.name
                ) from exc
            if not isinstance(item, dict) or not item.get("url"):
                continue
            evidence.append(
                EvidenceFactory().external(
                    entity_type="url",
                    entity_value=str(item["url"]),
                    data_type="commoncrawl_capture",
                    value={
                        key: item.get(key)
                        for key in (
                            "url",
                            "timestamp",
                            "status",
                            "mime",
                            "mime-detected",
                            "digest",
                            "length",
                            "filename",
                            "offset",
                        )
                        if key in item
                    },
                    source="commoncrawl_cdxj",
                    provider=self.name,
                    source_url=source_url,
                    historical=True,
                    metadata={
                        "collection": collection,
                        "queried_target": target.value,
                        "current_state_claim": False,
                        "warc_content_retrieved": False,
                    },
                )
            )
        return evidence
