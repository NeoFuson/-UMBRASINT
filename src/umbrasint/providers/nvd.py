"""Keyless NVD CVE API 2.0 records."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class NVDProvider(BaseProvider):
    name: ClassVar[str] = "nvd"
    display_name: ClassVar[str] = "NIST NVD"
    description: ClassVar[str] = (
        "Free keyless CVE records from the NIST National Vulnerability Database, including CVSS and CWE data."
    )
    documentation: ClassVar[str] = "https://nvd.nist.gov/developers/vulnerabilities"
    homepage: ClassVar[str] = "https://nvd.nist.gov/"
    supported_targets: ClassVar[set[str]] = {"cve"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 6.0
    healthcheck_url: ClassVar[str | None] = (
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3094"
    )
    limitations: ClassVar[dict[str, bool]] = {
        "cvss_is_provider_score": True,
        "not_a_vulnerability_scan": True,
        "no_result_not_safety": True,
        "free_keyless_endpoint": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        metadata["public_rate_limit_seconds"] = self.min_interval
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "cve":
            raise ProviderError("NVD only supports CVE targets", provider=self.name)
        cve = target.value.upper()
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        data = await self.http.get_json(
            url,
            provider=self.name,
            params={"cveId": cve},
            min_interval=self.min_interval,
            concurrency=1,
            attempts=1,
            timeout=max(20.0, float(self.settings.limits().timeout)),
            cache_ttl=21600,
        )
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            raise ProviderError("NVD returned an unexpected document", provider=self.name)
        return self.normalize(target, data, cve)

    def normalize(self, target: Target, data: dict[str, Any], cve: str) -> list[Evidence]:
        records = data.get("vulnerabilities") or []
        if not records:
            return [
                EvidenceFactory().external(
                    entity_type="cve",
                    entity_value=cve,
                    data_type="nvd_cve_lookup",
                    value={
                        "status": "no_record_returned",
                        "total_results": data.get("totalResults"),
                    },
                    source="nvd_cve_api",
                    provider=self.name,
                    source_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                    metadata={"no_result_not_safety": True},
                )
            ]
        record = records[0] if isinstance(records[0], dict) else {}
        payload_raw = record.get("cve")
        payload: dict[str, Any] = payload_raw if isinstance(payload_raw, dict) else {}
        value = {
            "id": payload.get("id") or cve,
            "source_identifier": payload.get("sourceIdentifier"),
            "published": payload.get("published"),
            "last_modified": payload.get("lastModified"),
            "vuln_status": payload.get("vulnStatus"),
            "description": _english_description(payload.get("descriptions")),
            "metrics": _metrics(payload.get("metrics")),
            "weaknesses": _weaknesses(payload.get("weaknesses")),
            "references": _references(payload.get("references")),
            "configurations": _configurations(payload.get("configurations")),
        }
        return [
            EvidenceFactory().external(
                entity_type="cve",
                entity_value=cve,
                data_type="nvd_cve_record",
                value=value,
                source="nvd_cve_api",
                provider=self.name,
                source_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                metadata={
                    "keyless": True,
                    "cvss_is_provider_score": True,
                    "not_a_vulnerability_scan": True,
                    "configurations_are_bounded": True,
                },
            )
        ]


def _english_description(descriptions: Any) -> str | None:
    if not isinstance(descriptions, list):
        return None
    for item in descriptions:
        if isinstance(item, dict) and item.get("lang") == "en" and item.get("value"):
            return str(item["value"])
    for item in descriptions:
        if isinstance(item, dict) and item.get("value"):
            return str(item["value"])
    return None


def _metrics(metrics: Any) -> list[dict[str, Any]]:
    if not isinstance(metrics, dict):
        return []
    normalized: list[dict[str, Any]] = []
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries[:5]:
            if not isinstance(entry, dict):
                continue
            cvss_raw = entry.get("cvssData")
            cvss: dict[str, Any] = cvss_raw if isinstance(cvss_raw, dict) else {}
            normalized.append(
                {
                    "family": key,
                    "source": entry.get("source"),
                    "type": entry.get("type"),
                    "version": cvss.get("version"),
                    "vector": cvss.get("vectorString"),
                    "base_score": cvss.get("baseScore"),
                    "base_severity": cvss.get("baseSeverity"),
                    "exploitability_score": entry.get("exploitabilityScore"),
                    "impact_score": entry.get("impactScore"),
                }
            )
    return normalized


def _weaknesses(weaknesses: Any) -> list[str]:
    if not isinstance(weaknesses, list):
        return []
    values: list[str] = []
    for entry in weaknesses[:20]:
        if not isinstance(entry, dict):
            continue
        descriptions = entry.get("description")
        if not isinstance(descriptions, list):
            continue
        for item in descriptions:
            if isinstance(item, dict) and item.get("value"):
                value = str(item["value"])
                if value not in values:
                    values.append(value)
    return values


def _references(references: Any) -> list[dict[str, Any]]:
    if not isinstance(references, list):
        return []
    normalized: list[dict[str, Any]] = []
    for item in references[:50]:
        if not isinstance(item, dict):
            continue
        normalized.append(
            {
                "url": item.get("url"),
                "source": item.get("source"),
                "tags": item.get("tags") if isinstance(item.get("tags"), list) else [],
            }
        )
    return normalized


def _configurations(configurations: Any) -> list[dict[str, Any]]:
    if not isinstance(configurations, list):
        return []
    matches: list[dict[str, Any]] = []
    for configuration in configurations[:10]:
        if not isinstance(configuration, dict):
            continue
        nodes = configuration.get("nodes")
        if not isinstance(nodes, list):
            continue
        for node in nodes[:20]:
            if not isinstance(node, dict):
                continue
            cpe_matches = node.get("cpeMatch")
            if not isinstance(cpe_matches, list):
                continue
            for match in cpe_matches[:20]:
                if not isinstance(match, dict):
                    continue
                matches.append(
                    {
                        "criteria": match.get("criteria"),
                        "vulnerable": match.get("vulnerable"),
                        "version_start_including": match.get("versionStartIncluding"),
                        "version_start_excluding": match.get("versionStartExcluding"),
                        "version_end_including": match.get("versionEndIncluding"),
                        "version_end_excluding": match.get("versionEndExcluding"),
                    }
                )
    return matches[:100]
