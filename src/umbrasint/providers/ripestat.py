"""RIPEstat public network and ASN intelligence."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class RIPEStatProvider(BaseProvider):
    name = "ripestat"
    display_name = "RIPEstat"
    description = "Public routing, prefix, and ASN observations from RIPEstat."
    documentation = "https://stat.ripe.net/docs/data-api"
    homepage = "https://stat.ripe.net/"
    supported_targets: ClassVar[set[str]] = {"ip", "asn"}
    healthcheck_url = "https://stat.ripe.net/data/network-info/meta"
    min_interval = 0.25

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        endpoint = "network-info" if target.type == "ip" else "as-overview"
        url = f"https://stat.ripe.net/data/{endpoint}/data.json"
        data = await self.http.get_json(
            url,
            provider=self.name,
            params={"resource": target.value, "sourceapp": "umbrasint"},
            min_interval=self.min_interval,
            concurrency=2,
        )
        if not isinstance(data, dict) or data.get("status") not in {"ok", "success"}:
            raise ProviderError("RIPEstat returned an unsuccessful response", provider=self.name)
        payload = data.get("data")
        if not isinstance(payload, dict):
            raise ProviderError("RIPEstat response has no data object", provider=self.name)
        return self.normalize(target, payload, url)

    def normalize(self, target: Target, data: dict[str, Any], url: str) -> list[Evidence]:
        factory = EvidenceFactory()
        if target.type == "ip":
            value = {"prefix": data.get("prefix"), "asns": data.get("asns", [])}
            data_type = "routing_network"
        else:
            value = {
                "holder": data.get("holder"),
                "announced": data.get("announced"),
                "block": data.get("block"),
                "resource": data.get("resource"),
                "type": data.get("type"),
            }
            data_type = "asn_overview"
        return [
            factory.external(
                entity_type=target.type,
                entity_value=target.value,
                data_type=data_type,
                value=value,
                source="ripestat_data_api",
                provider=self.name,
                source_url=url,
                metadata={"sourceapp": "umbrasint"},
            )
        ]
