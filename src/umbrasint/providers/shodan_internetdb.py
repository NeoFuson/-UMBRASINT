"""Keyless Shodan InternetDB host summaries."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class ShodanInternetDBProvider(BaseProvider):
    name: ClassVar[str] = "shodan_internetdb"
    display_name: ClassVar[str] = "Shodan InternetDB"
    description: ClassVar[str] = (
        "Free keyless host summary with open ports, hostnames, CPEs, tags, and known vulnerabilities."
    )
    documentation: ClassVar[str] = "https://internetdb.shodan.io/"
    homepage: ClassVar[str] = "https://www.shodan.io/"
    supported_targets: ClassVar[set[str]] = {"ip"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 0.5
    healthcheck_url: ClassVar[str | None] = "https://internetdb.shodan.io/1.1.1.1"
    limitations: ClassVar[dict[str, bool]] = {
        "no_result_not_safety": True,
        "crawl_data_may_be_stale": True,
        "absence_not_current_host_state": True,
        "free_keyless_endpoint": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "ip":
            raise ProviderError("Shodan InternetDB only supports IP targets", provider=self.name)
        url = f"https://internetdb.shodan.io/{quote(target.value, safe=':.')}"
        result = await self.http.request(
            "GET",
            url,
            provider=self.name,
            allowed_statuses={200, 404},
            min_interval=self.min_interval,
            concurrency=1,
            attempts=1,
        )
        if result.status_code == 404:
            return [
                EvidenceFactory().external(
                    entity_type="ip",
                    entity_value=target.value,
                    data_type="shodan_internetdb_lookup",
                    value={"status": "no_record_returned", "http_status": 404},
                    source="shodan_internetdb",
                    provider=self.name,
                    source_url=url,
                    metadata={
                        "no_result_not_safety": True,
                        "absence_not_current_host_state": True,
                    },
                )
            ]
        try:
            data = result.json()
        except ValueError as exc:
            raise ProviderError(
                "Shodan InternetDB returned invalid JSON", provider=self.name
            ) from exc
        if not isinstance(data, dict):
            raise ProviderError(
                "Shodan InternetDB returned an unexpected document", provider=self.name
            )
        return self.normalize(target, data, url)

    def normalize(self, target: Target, data: dict[str, Any], source_url: str) -> list[Evidence]:
        value = {
            "ip": data.get("ip"),
            "ports": _bounded_list(data.get("ports")),
            "hostnames": _bounded_list(data.get("hostnames")),
            "cpes": _bounded_list(data.get("cpes")),
            "tags": _bounded_list(data.get("tags")),
            "vulns": _bounded_list(data.get("vulns")),
        }
        return [
            EvidenceFactory().external(
                entity_type="ip",
                entity_value=target.value,
                data_type="shodan_internetdb_host",
                value=value,
                source="shodan_internetdb",
                provider=self.name,
                source_url=source_url,
                metadata={
                    "keyless": True,
                    "crawl_data_may_be_stale": True,
                    "ports_and_vulns_are_observations_not_a_scan": True,
                    "no_result_not_safety": True,
                },
            )
        ]


def _bounded_list(value: Any, limit: int = 100) -> list[Any]:
    if not isinstance(value, list):
        return []
    return value[:limit]
