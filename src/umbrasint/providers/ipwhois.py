"""Keyless IP geolocation and connection metadata from ipwho.is."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class IPWhoisProvider(BaseProvider):
    name: ClassVar[str] = "ipwhois"
    display_name: ClassVar[str] = "ipwho.is"
    description: ClassVar[str] = (
        "Free keyless IP geolocation, country, timezone, and connection/ASN metadata."
    )
    documentation: ClassVar[str] = "https://ipwhois.io/documentation"
    homepage: ClassVar[str] = "https://ipwho.is/"
    supported_targets: ClassVar[set[str]] = {"ip"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 0.5
    healthcheck_url: ClassVar[str | None] = "https://ipwho.is/1.1.1.1"
    limitations: ClassVar[dict[str, bool]] = {
        "geolocation_is_approximate": True,
        "coordinates_not_precise": True,
        "no_result_not_safety": True,
        "free_keyless_endpoint": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "ip":
            raise ProviderError("ipwho.is only supports IP targets", provider=self.name)
        url = f"https://ipwho.is/{quote(target.value, safe=':.')}"
        data = await self.http.get_json(
            url,
            provider=self.name,
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if not isinstance(data, dict):
            raise ProviderError("ipwho.is returned an unexpected document", provider=self.name)
        return self.normalize(target, data, url)

    def normalize(self, target: Target, data: dict[str, Any], source_url: str) -> list[Evidence]:
        if data.get("success") is False:
            return [
                EvidenceFactory().external(
                    entity_type="ip",
                    entity_value=target.value,
                    data_type="ipwhois_lookup",
                    value={
                        "status": "no_result_returned",
                        "message": str(data.get("message") or "")[:200],
                    },
                    source="ipwhois_api",
                    provider=self.name,
                    source_url=source_url,
                    metadata={"no_result_not_safety": True},
                )
            ]
        connection_raw = data.get("connection")
        connection: dict[str, Any] = connection_raw if isinstance(connection_raw, dict) else {}
        timezone_raw = data.get("timezone")
        timezone: dict[str, Any] = timezone_raw if isinstance(timezone_raw, dict) else {}
        value = {
            "ip": data.get("ip"),
            "type": data.get("type"),
            "continent": data.get("continent"),
            "continent_code": data.get("continent_code"),
            "country": data.get("country"),
            "country_code": data.get("country_code"),
            "region": data.get("region"),
            "region_code": data.get("region_code"),
            "city": data.get("city"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "is_eu": data.get("is_eu"),
            "postal": data.get("postal"),
            "calling_code": data.get("calling_code"),
            "connection": {
                "asn": connection.get("asn"),
                "org": connection.get("org"),
                "isp": connection.get("isp"),
                "domain": connection.get("domain"),
            },
            "timezone": {
                "id": timezone.get("id"),
                "abbr": timezone.get("abbr"),
                "is_dst": timezone.get("is_dst"),
                "offset": timezone.get("offset"),
                "utc": timezone.get("utc"),
            },
        }
        return [
            EvidenceFactory().external(
                entity_type="ip",
                entity_value=target.value,
                data_type="ip_geolocation",
                value=value,
                source="ipwhois_api",
                provider=self.name,
                source_url=source_url,
                metadata={
                    "keyless": True,
                    "geolocation_is_approximate": True,
                    "coordinates_not_precise": True,
                    "connection_data_is_provider_report": True,
                },
            )
        ]
