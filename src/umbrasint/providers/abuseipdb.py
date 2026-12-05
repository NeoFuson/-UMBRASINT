"""Non-verbose AbuseIPDB IP check lookups."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class AbuseIPDBProvider(BaseProvider):
    name: ClassVar[str] = "abuseipdb"
    display_name: ClassVar[str] = "AbuseIPDB"
    description: ClassVar[str] = (
        "Non-verbose 90-day IP report summaries; scores and absent reports are not safety verdicts."
    )
    documentation: ClassVar[str] = "https://docs.abuseipdb.com/"
    homepage: ClassVar[str] = "https://www.abuseipdb.com/"
    supported_targets: ClassVar[set[str]] = {"ip"}
    requires_api_key: ClassVar[bool] = True
    # AbuseIPDB has no documented target-free check endpoint for this adapter.
    healthcheck_url: ClassVar[str | None] = None
    limitations: ClassVar[dict[str, bool]] = {
        "no_result_not_safety": True,
        "confidence_score_not_verdict": True,
        "whitelist_flag_may_be_null": True,
    }
    _check_url: ClassVar[str] = "https://api.abuseipdb.com/api/v2/check"
    _max_age_in_days: ClassVar[int] = 90

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        metadata.update({"max_age_in_days": self._max_age_in_days, "verbose": False})
        return metadata

    def auth_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if key := self.api_key:
            headers["Key"] = key
        return headers

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "ip":
            raise ProviderError("AbuseIPDB only supports IP targets", provider=self.name)
        data = await self.http.get_json(
            self._check_url,
            provider=self.name,
            params={"ipAddress": target.value, "maxAgeInDays": self._max_age_in_days},
            headers=self.auth_headers(),
            # A 429 normally represents the daily check quota, so do not retry it.
            attempts=1,
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
            raise ProviderError("AbuseIPDB response has no data object", provider=self.name)
        return self.normalize(target, data["data"], self._check_url)

    def normalize(self, target: Target, data: dict[str, Any], source_url: str) -> list[Evidence]:
        if not data.get("ipAddress"):
            raise ProviderError("AbuseIPDB response is missing its IP address", provider=self.name)
        value = {
            "ip_address": data.get("ipAddress"),
            "is_public": data.get("isPublic"),
            "ip_version": data.get("ipVersion"),
            "is_whitelisted": data.get("isWhitelisted"),
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "country_code": data.get("countryCode"),
            "usage_type": data.get("usageType"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "hostnames": data.get("hostnames", []),
            "is_tor": data.get("isTor"),
            "total_reports": data.get("totalReports"),
            "num_distinct_users": data.get("numDistinctUsers"),
            "last_reported_at": data.get("lastReportedAt"),
        }
        return [
            EvidenceFactory().external(
                entity_type=target.type,
                entity_value=target.value,
                data_type="abuseipdb_check",
                value=value,
                source="abuseipdb_check_api",
                provider=self.name,
                source_url=source_url,
                metadata={
                    **self.limitations,
                    "max_age_in_days": self._max_age_in_days,
                    "verbose": False,
                },
            )
        ]
