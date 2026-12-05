"""urlscan.io historical search and explicitly consented private submissions."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class URLScanProvider(BaseProvider):
    name = "urlscan"
    display_name = "urlscan.io"
    description = "Historical scan search or explicitly consented private URL submission."
    documentation = "https://docs.urlscan.io/"
    homepage = "https://urlscan.io/"
    supported_targets: ClassVar[set[str]] = {"domain", "url"}
    healthcheck_url = "https://urlscan.io/api/v1/quotas"
    # Historical search is public and keyless. Submitting a URL is optional, requires a key,
    # and is gated by explicit per-run consent.
    requires_api_key = False
    active_submission = False
    min_interval = 1.0
    limitations: ClassVar[dict[str, bool]] = {
        "search_is_public_historical": True,
        "submission_requires_api_key": True,
        "submission_requires_consent": True,
        "no_result_not_safety": True,
        "free_keyless_search": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    def auth_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if key := self.api_key:
            headers["API-Key"] = key
        return headers

    async def healthcheck(self) -> dict[str, Any]:
        if not self.api_key:
            return {
                "provider": self.name,
                "status": "skipped",
                "detail": "Keyless search is available; the quotas endpoint requires an API key",
            }
        return await super().healthcheck()

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if context.options.get("submit_urlscan"):
            if not self.api_key:
                raise ProviderError("urlscan submission requires an API key", provider=self.name)
            return await self._submit(target, context)
        query = f'page.url:"{target.value}"' if target.type == "url" else f"domain:{target.value}"
        url = "https://urlscan.io/api/v1/search/"
        data = await self.http.get_json(
            url,
            provider=self.name,
            params={"q": query, "size": min(max(context.max_items, 1), 100)},
            headers=self.auth_headers(),
            min_interval=self.min_interval,
            concurrency=1,
        )
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ProviderError("urlscan search response is invalid", provider=self.name)
        return self.normalize(target, data, context.max_items)

    def normalize(self, target: Target, data: dict[str, Any], limit: int) -> list[Evidence]:
        evidence = []
        for item in data["results"][: min(limit, 100)]:
            if not isinstance(item, dict):
                continue
            evidence.append(
                EvidenceFactory().external(
                    entity_type=target.type,
                    entity_value=target.value,
                    data_type="urlscan_historical_result",
                    value={
                        "id": item.get("_id"),
                        "task": item.get("task"),
                        "page": item.get("page"),
                        "stats": item.get("stats"),
                        "verdicts": item.get("verdicts"),
                        "result": item.get("result"),
                        "sort": item.get("sort"),
                    },
                    source="urlscan_search_api",
                    provider=self.name,
                    source_url=item.get("result"),
                    historical=True,
                    metadata={
                        "search_date_limit_days": data.get("search_date_limit_days"),
                        "new_scan_submitted": False,
                        "no_result_not_safety": True,
                    },
                )
            )
        return evidence

    async def _submit(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "url":
            raise ProviderError("Only full URLs can be submitted to urlscan", provider=self.name)
        if not context.active_submission_consent:
            raise ProviderError(
                "Explicit external submission consent is required", provider=self.name
            )
        visibility = context.options.get("urlscan_visibility", "private")
        if visibility not in {"private", "unlisted", "public"}:
            raise ProviderError("Invalid urlscan visibility", provider=self.name)
        result = await self.http.request(
            "POST",
            "https://urlscan.io/api/v1/scan/",
            provider=self.name,
            headers=self.auth_headers(),
            json_body={"url": target.value, "visibility": visibility},
            min_interval=self.min_interval,
            concurrency=1,
        )
        try:
            data = result.json()
        except ValueError as exc:
            raise ProviderError(
                "urlscan submission returned invalid JSON", provider=self.name
            ) from exc
        if not isinstance(data, dict) or not data.get("uuid"):
            raise ProviderError("urlscan submission did not return a UUID", provider=self.name)
        return [
            EvidenceFactory().external(
                entity_type="url",
                entity_value=target.value,
                data_type="urlscan_submission",
                value={
                    "uuid": data.get("uuid"),
                    "visibility": data.get("visibility", visibility),
                    "result_url": data.get("result"),
                    "api_url": data.get("api"),
                    "status": "submitted_results_not_polled",
                },
                source="urlscan_scan_api",
                provider=self.name,
                source_url=data.get("result"),
                metadata={
                    "external_visit_performed_by_provider": True,
                    "automatic_polling": False,
                    "limitation": "Submission acknowledges a queued scan; it is not a completed analysis or safety verdict.",
                },
            )
        ]
