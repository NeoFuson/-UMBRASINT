"""Consented VirusTotal v3 lookups with explicit IoC-sharing caveats."""

from __future__ import annotations

from base64 import urlsafe_b64encode
from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class VirusTotalProvider(BaseProvider):
    name: ClassVar[str] = "virustotal"
    display_name: ClassVar[str] = "VirusTotal"
    description: ClassVar[str] = (
        "VirusTotal API lookups; queried IoCs may be scanned and shared with the community, "
        "so explicit consent is required."
    )
    documentation: ClassVar[str] = "https://docs.virustotal.com/reference/overview"
    homepage: ClassVar[str] = "https://www.virustotal.com/"
    supported_targets: ClassVar[set[str]] = {"domain", "ip", "url", "hash"}
    requires_api_key: ClassVar[bool] = True
    active_submission: ClassVar[bool] = True
    min_interval: ClassVar[float] = 15.0
    # No target-free endpoint is assumed without confirmed documentation and authentication support.
    healthcheck_url: ClassVar[str | None] = None
    limitations: ClassVar[dict[str, bool]] = {
        "no_result_not_safety": True,
        "queried_ioc_shared": True,
        "queried_ioc_may_be_scanned": True,
        "analysis_stats_not_verdict": True,
    }
    _api_root: ClassVar[str] = "https://www.virustotal.com/api/v3"
    _target_fields: ClassVar[dict[str, dict[str, str]]] = {
        "domain": {
            "creation_date": "creation_date",
            "last_update_date": "last_update_date",
            "registrar": "registrar",
            "whois_date": "whois_date",
            "categories": "categories",
            "popularity_ranks": "popularity_ranks",
        },
        "ip": {
            "asn": "asn",
            "as_owner": "as_owner",
            "country": "country",
            "network": "network",
            "regional_internet_registry": "regional_internet_registry",
            "whois_date": "whois_date",
        },
        "url": {
            "url": "url",
            "final_url": "final_url",
            "title": "title",
            "first_submission_date": "first_submission_date",
            "last_submission_date": "last_submission_date",
            "times_submitted": "times_submitted",
            "last_http_response_code": "last_http_response_code",
            "last_http_response_content_length": "last_http_response_content_length",
            "last_http_response_content_sha256": "last_http_response_content_sha256",
        },
        "hash": {
            "meaningful_name": "meaningful_name",
            "type_description": "type_description",
            "type_tag": "type_tag",
            "size": "size",
            "first_submission_date": "first_submission_date",
            "last_submission_date": "last_submission_date",
            "last_analysis_date": "last_analysis_date",
            "times_submitted": "times_submitted",
            "tags": "tags",
            "names": "names",
            "popular_threat_classification": "popular_threat_classification",
            "sandbox_verdicts": "sandbox_verdicts",
        },
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        metadata["public_api_min_interval_seconds"] = self.min_interval
        return metadata

    def auth_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if key := self.api_key:
            headers["x-apikey"] = key
        return headers

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        url = self._lookup_url(target)
        document = await self.http.get_json(
            url,
            provider=self.name,
            headers=self.auth_headers(),
            # Avoid spending public quota on automatic retries, including quota-related 429s.
            attempts=1,
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if not isinstance(document, dict) or not isinstance(document.get("data"), dict):
            raise ProviderError("VirusTotal response has no data object", provider=self.name)
        return self.normalize(target, document["data"], url)

    def _lookup_url(self, target: Target) -> str:
        if target.type == "url":
            return f"{self._api_root}/urls/{self._url_id(target.value)}"
        routes = {"domain": "domains", "ip": "ip_addresses", "hash": "files"}
        if target.type not in routes:
            raise ProviderError("VirusTotal does not support this target", provider=self.name)
        identifier = quote(target.value, safe=":.")
        return f"{self._api_root}/{routes[target.type]}/{identifier}"

    @staticmethod
    def _url_id(url: str) -> str:
        """Return the documented unpadded URL-safe base64 identifier, without fetching the URL."""
        return urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")

    def normalize(self, target: Target, data: dict[str, Any], source_url: str) -> list[Evidence]:
        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            raise ProviderError("VirusTotal data object has no attributes", provider=self.name)
        value = {
            "object_id": data.get("id"),
            "object_type": data.get("type"),
            "reputation": attributes.get("reputation"),
            "total_votes": attributes.get("total_votes", {}),
            "last_analysis_date": attributes.get("last_analysis_date"),
            "last_modification_date": attributes.get("last_modification_date"),
            "last_analysis_stats": attributes.get("last_analysis_stats", {}),
            "last_analysis_results": attributes.get("last_analysis_results", {}),
        }
        for api_name, normalized_name in self._target_fields.get(target.type, {}).items():
            value[normalized_name] = attributes.get(api_name)
        return [
            EvidenceFactory().external(
                entity_type=target.type,
                entity_value=target.value,
                data_type="virustotal_lookup",
                value=value,
                source="virustotal_api_v3",
                provider=self.name,
                source_url=source_url,
                metadata=dict(self.limitations),
            )
        ]
