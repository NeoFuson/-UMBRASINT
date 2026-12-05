"""CISA Known Exploited Vulnerabilities full-catalog local matching."""

from __future__ import annotations

from typing import ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext

CATALOG_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class CisaKevProvider(BaseProvider):
    name = "cisa_kev"
    display_name = "CISA Known Exploited Vulnerabilities"
    description = "Cached full-catalog download with local CVE matching; no nomination or scanning."
    documentation = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    homepage = "https://www.cisa.gov/"
    supported_targets: ClassVar[set[str]] = {"cve"}
    healthcheck_url = CATALOG_URL
    min_interval = 1.0
    # The full catalog is a single known CISA feed that is currently larger than
    # the 1 MiB lite profile. Bound it explicitly instead of raising every
    # profile limit; the HTTP layer still applies an absolute ceiling.
    max_response_size: ClassVar[int] = 8 * 1024 * 1024

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        data = await self.http.get_json(
            CATALOG_URL,
            provider=self.name,
            cache_ttl=21600,
            min_interval=self.min_interval,
            concurrency=1,
            max_response_size=self.max_response_size,
        )
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            raise ProviderError("CISA KEV catalog has an unexpected schema", provider=self.name)
        cve = target.value.upper()
        matches = [
            item
            for item in data["vulnerabilities"]
            if isinstance(item, dict) and str(item.get("cveID", "")).upper() == cve
        ]
        catalog = {
            "catalogVersion": data.get("catalogVersion"),
            "dateReleased": data.get("dateReleased"),
        }
        return [
            EvidenceFactory().external(
                entity_type="cve",
                entity_value=cve,
                data_type="cisa_kev_match" if matches else "cisa_kev_lookup",
                value={"catalog": catalog, "matches": matches},
                source="cisa_kev_catalog",
                provider=self.name,
                source_url=CATALOG_URL,
                metadata={
                    "local_catalog_match": True,
                    "candidate_cve_sent_to_cisa": False,
                    "absence_not_proof_of_non_exploitation": True,
                },
            )
        ]
