"""Authenticated, read-only URLhaus community API queries."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class URLhausProvider(BaseProvider):
    name = "urlhaus"
    display_name = "URLhaus (abuse.ch)"
    description = (
        "Read-only malicious URL and host intelligence; no URL or payload submission/download."
    )
    documentation = "https://urlhaus-api.abuse.ch/"
    homepage = "https://urlhaus.abuse.ch/"
    supported_targets: ClassVar[set[str]] = {"domain", "ip", "url"}
    requires_api_key = True
    min_interval = 1.0

    def auth_headers(self) -> dict[str, str]:
        return {"Auth-Key": self.api_key or "", "Accept": "application/json"}

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        is_url = target.type == "url"
        url = f"https://urlhaus-api.abuse.ch/v1/{'url' if is_url else 'host'}/"
        result = await self.http.request(
            "POST",
            url,
            provider=self.name,
            headers=self.auth_headers(),
            data={"url" if is_url else "host": target.value},
            min_interval=self.min_interval,
            concurrency=1,
        )
        try:
            data = result.json()
        except ValueError as exc:
            raise ProviderError("URLhaus returned invalid JSON", provider=self.name) from exc
        if not isinstance(data, dict) or not data.get("query_status"):
            raise ProviderError("URLhaus response is missing query_status", provider=self.name)
        return self.normalize(target, data, url, context.max_items)

    def normalize(
        self, target: Target, data: dict[str, Any], source_url: str, limit: int
    ) -> list[Evidence]:
        status = str(data["query_status"])
        metadata = {
            "query_status": status,
            "no_result_not_safety": True,
            "submission_performed": False,
            "payload_download_performed": False,
        }
        if status == "no_results":
            value: dict[str, Any] = {"query_status": status}
        elif status == "ok":
            fields = (
                "id",
                "url",
                "url_status",
                "host",
                "date_added",
                "last_online",
                "threat",
                "blacklists",
                "tags",
                "firstseen",
                "url_count",
            )
            value = {key: data.get(key) for key in fields if key in data}
            related = data.get("urls") if target.type != "url" else data.get("payloads")
            if isinstance(related, list):
                # Indicators only: payload content is deliberately never downloaded.
                value["related_indicators"] = [
                    {
                        key: item.get(key)
                        for key in ("id", "url", "url_status", "date_added", "threat", "tags")
                        if key in item
                    }
                    for item in related[: min(limit, 100)]
                    if isinstance(item, dict)
                ]
        else:
            raise ProviderError(
                f"URLhaus rejected the lookup (query_status={status})", provider=self.name
            )
        return [
            EvidenceFactory().external(
                entity_type=target.type,
                entity_value=target.value,
                data_type="urlhaus_reputation",
                value=value,
                source="urlhaus_community_api",
                provider=self.name,
                source_url=source_url,
                metadata=metadata,
            )
        ]
