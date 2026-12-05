"""Read-only AlienVault OTX general indicator lookups."""

from __future__ import annotations

import ipaddress
from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class OTXProvider(BaseProvider):
    name: ClassVar[str] = "otx"
    display_name: ClassVar[str] = "AlienVault OTX"
    description: ClassVar[str] = (
        "Read-only general indicator data. Anonymous access may work but is unreliable; "
        "configure an API key for dependable access."
    )
    documentation: ClassVar[str] = "https://otx.alienvault.com/assets/static/external_api.html"
    homepage: ClassVar[str] = "https://otx.alienvault.com/"
    supported_targets: ClassVar[set[str]] = {"domain", "ip", "url"}
    requires_api_key: ClassVar[bool] = False
    min_interval: ClassVar[float] = 1.0
    # The account endpoint needs authentication, while anonymous access is not dependable.
    healthcheck_url: ClassVar[str | None] = None
    limitations: ClassVar[dict[str, bool]] = {
        "no_result_not_safety": True,
        "anonymous_access_unreliable": True,
    }
    _api_root: ClassVar[str] = "https://otx.alienvault.com/api/v1/indicators"

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    def auth_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if key := self.api_key:
            headers["X-OTX-API-KEY"] = key
        return headers

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        url = self._general_url(target)
        data = await self.http.get_json(
            url,
            provider=self.name,
            headers=self.auth_headers(),
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if not isinstance(data, dict):
            raise ProviderError("OTX returned an unexpected JSON document", provider=self.name)
        return self.normalize(target, data, url, context.max_items)

    def _general_url(self, target: Target) -> str:
        if target.type == "domain":
            indicator_type = "domain"
            identifier = quote(target.value, safe="")
        elif target.type == "ip":
            try:
                address = ipaddress.ip_address(target.value)
            except ValueError as exc:
                raise ProviderError(
                    "OTX received an invalid IP indicator", provider=self.name
                ) from exc
            indicator_type = f"IPv{address.version}"
            identifier = quote(address.compressed, safe=":.")
        elif target.type == "url":
            indicator_type = "url"
            # The complete URL is one path segment, encoded exactly once by this adapter.
            identifier = quote(target.value, safe="")
        else:
            raise ProviderError("OTX does not support this target", provider=self.name)
        return f"{self._api_root}/{indicator_type}/{identifier}/general"

    def normalize(
        self,
        target: Target,
        data: dict[str, Any],
        source_url: str,
        limit: int = 300,
    ) -> list[Evidence]:
        if not data.get("indicator") and not isinstance(data.get("pulse_info"), dict):
            raise ProviderError(
                "OTX general response is missing indicator data", provider=self.name
            )
        pulse_info = data.get("pulse_info")
        if not isinstance(pulse_info, dict):
            pulse_info = {}
        raw_pulses = pulse_info.get("pulses")
        pulses = raw_pulses if isinstance(raw_pulses, list) else []
        bounded_limit = max(0, limit)
        summaries = [
            self._pulse_summary(pulse)
            for pulse in pulses[:bounded_limit]
            if isinstance(pulse, dict)
        ]
        value = {
            "indicator": data.get("indicator"),
            "indicator_type": data.get("type"),
            "reputation": data.get("reputation"),
            "pulse_count": pulse_info.get("count"),
            "pulses": summaries,
            "sections": data.get("sections", []),
            "validation": data.get("validation", []),
            "false_positive": data.get("false_positive"),
        }
        return [
            EvidenceFactory().external(
                entity_type=target.type,
                entity_value=target.value,
                data_type="otx_general",
                value=value,
                source="otx_general_api",
                provider=self.name,
                source_url=source_url,
                metadata={
                    **self.limitations,
                    "pulses_truncated": len(pulses) > bounded_limit,
                },
            )
        ]

    @staticmethod
    def _pulse_summary(pulse: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": pulse.get("id"),
            "name": pulse.get("name"),
            "description": pulse.get("description"),
            "author_name": pulse.get("author_name"),
            "created": pulse.get("created"),
            "modified": pulse.get("modified"),
            "tags": pulse.get("tags", []),
            "references": pulse.get("references", []),
            "adversary": pulse.get("adversary"),
            "targeted_countries": pulse.get("targeted_countries", []),
            "malware_families": pulse.get("malware_families", []),
            "attack_ids": pulse.get("attack_ids", []),
        }
