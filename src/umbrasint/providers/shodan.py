"""Read-only, minified Shodan host database lookups."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class ShodanProvider(BaseProvider):
    name: ClassVar[str] = "shodan"
    display_name: ClassVar[str] = "Shodan"
    description: ClassVar[str] = (
        "Existing minified host crawl data; lookups do not request a new crawl and data may be stale."
    )
    documentation: ClassVar[str] = "https://developer.shodan.io/api"
    homepage: ClassVar[str] = "https://www.shodan.io/"
    supported_targets: ClassVar[set[str]] = {"ip"}
    requires_api_key: ClassVar[bool] = True
    min_interval: ClassVar[float] = 1.0
    # The base healthcheck cannot add Shodan's required key query parameter.
    healthcheck_url: ClassVar[str | None] = None
    limitations: ClassVar[dict[str, bool]] = {
        "no_result_not_safety": True,
        "crawl_data_may_be_stale": True,
        "absence_not_current_host_state": True,
    }
    _api_root: ClassVar[str] = "https://api.shodan.io"

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        metadata["minify"] = True
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "ip":
            raise ProviderError("Shodan only supports IP targets", provider=self.name)
        url = f"{self._api_root}/shodan/host/{quote(target.value, safe=':.')}"
        data = await self.http.get_json(
            url,
            provider=self.name,
            # HttpService redacts sensitive query parameters when deriving cache keys.
            params={"key": self.api_key, "minify": "true"},
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if not isinstance(data, dict):
            raise ProviderError("Shodan returned an unexpected JSON document", provider=self.name)
        # Deliberately exclude the credential-bearing query string from evidence provenance.
        return self.normalize(target, data, url, context.max_items)

    def normalize(
        self,
        target: Target,
        data: dict[str, Any],
        source_url: str,
        limit: int = 300,
    ) -> list[Evidence]:
        if not data.get("ip_str"):
            raise ProviderError(
                "Shodan host response is missing its IP address", provider=self.name
            )
        raw_services = data.get("data")
        services = raw_services if isinstance(raw_services, list) else []
        bounded_limit = max(0, limit)
        normalized_services = [
            self._service_summary(service)
            for service in services[:bounded_limit]
            if isinstance(service, dict)
        ]
        value = {
            "ip_str": data.get("ip_str"),
            "org": data.get("org"),
            "isp": data.get("isp"),
            "asn": data.get("asn"),
            "hostnames": data.get("hostnames", []),
            "domains": data.get("domains", []),
            "ports": data.get("ports", []),
            "last_update": data.get("last_update"),
            "services": normalized_services,
        }
        return [
            EvidenceFactory().external(
                entity_type=target.type,
                entity_value=target.value,
                data_type="shodan_host",
                value=value,
                source="shodan_host_api",
                provider=self.name,
                source_url=source_url,
                metadata={
                    **self.limitations,
                    "minify": True,
                    "services_truncated": len(services) > bounded_limit,
                },
            )
        ]

    @staticmethod
    def _service_summary(service: dict[str, Any]) -> dict[str, Any]:
        return {
            "port": service.get("port"),
            "transport": service.get("transport"),
            "product": service.get("product"),
            "version": service.get("version"),
            "cpe": service.get("cpe", []),
            "timestamp": service.get("timestamp"),
            "banner": service.get("data"),
        }
