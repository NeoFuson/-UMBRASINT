"""Certificate Transparency identities returned by crt.sh."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError, ValidationError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext
from umbrasint.utils.validation import normalize_domain


class CrtShProvider(BaseProvider):
    name = "crtsh"
    display_name = "crt.sh Certificate Transparency"
    description = "Public certificate identities; this is not an exhaustive subdomain enumeration."
    documentation = "https://crt.sh/"
    homepage = "https://crt.sh/"
    supported_targets: ClassVar[set[str]] = {"domain"}
    healthcheck_url = "https://crt.sh/"
    min_interval = 2.5

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        url = "https://crt.sh/"
        data = await self.http.get_json(
            url,
            provider=self.name,
            params={"q": f"%.{target.value}", "output": "json"},
            min_interval=self.min_interval,
            timeout=30,
            concurrency=1,
            cache_ttl=21600,
        )
        if not isinstance(data, list):
            raise ProviderError("crt.sh returned an unexpected JSON document", provider=self.name)
        return self.normalize(target, data, context.max_items)

    def normalize(self, target: Target, rows: list[Any], limit: int) -> list[Evidence]:
        identities: dict[str, dict[str, Any]] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            for raw_name in str(row.get("name_value", "")).splitlines():
                candidate = raw_name.strip().lower().removeprefix("*.").rstrip(".")
                try:
                    name = normalize_domain(candidate)
                except ValidationError:
                    continue
                if name != target.value and not name.endswith(f".{target.value}"):
                    continue
                current = identities.get(name)
                if current is None or str(row.get("not_before", "")) > str(
                    current.get("not_before", "")
                ):
                    identities[name] = row
                if len(identities) >= limit:
                    break
            if len(identities) >= limit:
                break
        factory = EvidenceFactory()
        results = []
        for name, row in identities.items():
            results.append(
                factory.external(
                    entity_type="domain" if name == target.value else "subdomain",
                    entity_value=name,
                    data_type="certificate_identity",
                    value={
                        "crtsh_id": row.get("id"),
                        "issuer_ca_id": row.get("issuer_ca_id"),
                        "issuer_name": row.get("issuer_name"),
                        "common_name": row.get("common_name"),
                        "not_before": row.get("not_before"),
                        "not_after": row.get("not_after"),
                    },
                    source="certificate_transparency",
                    provider=self.name,
                    source_url=f"https://crt.sh/?id={row.get('id')}"
                    if row.get("id")
                    else "https://crt.sh/",
                    metadata={"parent_domain": target.value, "observed_current_dns": False},
                )
            )
        return results
