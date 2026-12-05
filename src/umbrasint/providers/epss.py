"""Keyless FIRST EPSS exploit-prediction scores."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class EPSSProvider(BaseProvider):
    name: ClassVar[str] = "epss"
    display_name: ClassVar[str] = "FIRST EPSS"
    description: ClassVar[str] = (
        "Free keyless Exploit Prediction Scoring System probability and percentile for a CVE."
    )
    documentation: ClassVar[str] = "https://www.first.org/epss/api"
    homepage: ClassVar[str] = "https://www.first.org/epss/"
    supported_targets: ClassVar[set[str]] = {"cve"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 0.5
    healthcheck_url: ClassVar[str | None] = "https://api.first.org/data/v1/epss?cve=CVE-2024-3094"
    limitations: ClassVar[dict[str, bool]] = {
        "probability_not_verdict": True,
        "score_changes_over_time": True,
        "no_result_not_safety": True,
        "free_keyless_endpoint": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "cve":
            raise ProviderError("EPSS only supports CVE targets", provider=self.name)
        cve = target.value.upper()
        url = "https://api.first.org/data/v1/epss"
        data = await self.http.get_json(
            url,
            provider=self.name,
            params={"cve": cve},
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=21600,
        )
        if not isinstance(data, dict):
            raise ProviderError("EPSS returned an unexpected document", provider=self.name)
        return self.normalize(target, data, cve)

    def normalize(self, target: Target, data: dict[str, Any], cve: str) -> list[Evidence]:
        rows = data.get("data") if isinstance(data.get("data"), list) else []
        if not rows:
            return [
                EvidenceFactory().external(
                    entity_type="cve",
                    entity_value=cve,
                    data_type="epss_lookup",
                    value={"status": "no_score_returned", "total": data.get("total")},
                    source="first_epss_api",
                    provider=self.name,
                    source_url="https://api.first.org/data/v1/epss",
                    metadata={"no_result_not_safety": True},
                )
            ]
        row = rows[0] if isinstance(rows[0], dict) else {}
        return [
            EvidenceFactory().external(
                entity_type="cve",
                entity_value=cve,
                data_type="epss_score",
                value={
                    "cve": row.get("cve") or cve,
                    "epss": _number(row.get("epss")),
                    "percentile": _number(row.get("percentile")),
                    "date": row.get("date"),
                    "model_version": data.get("version"),
                    "access": data.get("access"),
                },
                source="first_epss_api",
                provider=self.name,
                source_url="https://api.first.org/data/v1/epss",
                metadata={
                    "keyless": True,
                    "probability_not_verdict": True,
                    "score_changes_over_time": True,
                    "epss_is_not_exploitation_evidence": True,
                },
            )
        ]


def _number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
