"""Keyless OSV vulnerability records and ecosystem advisories."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class OSVProvider(BaseProvider):
    name: ClassVar[str] = "osv"
    display_name: ClassVar[str] = "OSV.dev"
    description: ClassVar[str] = (
        "Free keyless open-source vulnerability records, aliases, references, and affected packages."
    )
    documentation: ClassVar[str] = "https://google.github.io/osv.dev/api/"
    homepage: ClassVar[str] = "https://osv.dev/"
    supported_targets: ClassVar[set[str]] = {"cve"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 0.5
    healthcheck_url: ClassVar[str | None] = "https://api.osv.dev/v1/vulns/CVE-2024-3094"
    limitations: ClassVar[dict[str, bool]] = {
        "not_a_vulnerability_scan": True,
        "ecosystem_advisories_may_differ": True,
        "no_result_not_safety": True,
        "free_keyless_endpoint": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "cve":
            raise ProviderError("OSV only supports CVE targets", provider=self.name)
        cve = target.value.upper()
        url = f"https://api.osv.dev/v1/vulns/{quote(cve, safe='')}"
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
                    entity_type="cve",
                    entity_value=cve,
                    data_type="osv_lookup",
                    value={"status": "no_record_returned", "http_status": 404},
                    source="osv_api",
                    provider=self.name,
                    source_url=f"https://osv.dev/vulnerability/{cve}",
                    metadata={"no_result_not_safety": True},
                )
            ]
        try:
            data = result.json()
        except ValueError as exc:
            raise ProviderError("OSV returned invalid JSON", provider=self.name) from exc
        if not isinstance(data, dict):
            raise ProviderError("OSV returned an unexpected document", provider=self.name)
        return self.normalize(target, data, cve)

    def normalize(self, target: Target, data: dict[str, Any], cve: str) -> list[Evidence]:
        database_specific_raw = data.get("database_specific")
        database_specific: dict[str, Any] = (
            database_specific_raw if isinstance(database_specific_raw, dict) else {}
        )
        value = {
            "id": data.get("id") or cve,
            "summary": data.get("summary"),
            "details": _truncate(data.get("details"), 4000),
            "aliases": _string_list(data.get("aliases"), 50),
            "related": _string_list(data.get("related"), 50),
            "published": data.get("published"),
            "modified": data.get("modified"),
            "cwe_ids": _string_list(database_specific.get("cwe_ids"), 50),
            "references": _references(data.get("references")),
            "affected": _affected(data.get("affected")),
        }
        return [
            EvidenceFactory().external(
                entity_type="cve",
                entity_value=cve,
                data_type="osv_record",
                value=value,
                source="osv_api",
                provider=self.name,
                source_url=f"https://osv.dev/vulnerability/{quote(str(value['id']), safe='')}",
                metadata={
                    "keyless": True,
                    "not_a_vulnerability_scan": True,
                    "ecosystem_advisories_may_differ": True,
                    "affected_packages_are_bounded": True,
                },
            )
        ]


def _truncate(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _string_list(value: Any, limit: int) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value[:limit] if isinstance(item, (str, int, float))]


def _references(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    references = []
    for item in value[:50]:
        if isinstance(item, dict):
            references.append({"type": item.get("type"), "url": item.get("url")})
    return references


def _affected(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    normalized = []
    for item in value[:50]:
        if not isinstance(item, dict):
            continue
        package_raw = item.get("package")
        package: dict[str, Any] = package_raw if isinstance(package_raw, dict) else {}
        ranges = []
        raw_ranges = item.get("ranges")
        if isinstance(raw_ranges, list):
            for entry in raw_ranges[:10]:
                if not isinstance(entry, dict):
                    continue
                events = []
                raw_events = entry.get("events")
                if isinstance(raw_events, list):
                    for event in raw_events[:20]:
                        if isinstance(event, dict):
                            events.append(
                                {
                                    "introduced": event.get("introduced"),
                                    "fixed": event.get("fixed"),
                                    "last_affected": event.get("last_affected"),
                                    "limit": event.get("limit"),
                                }
                            )
                ranges.append({"type": entry.get("type"), "events": events})
        normalized.append(
            {
                "package": {
                    "ecosystem": package.get("ecosystem"),
                    "name": package.get("name"),
                    "purl": package.get("purl"),
                },
                "ranges": ranges,
                "versions": _string_list(item.get("versions"), 50),
            }
        )
    return normalized
