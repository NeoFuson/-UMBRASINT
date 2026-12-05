"""Bounded subdomain discovery from public sources, then live DNS confirmation."""

from __future__ import annotations

import asyncio
from typing import ClassVar

from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.utils.validation import normalize_domain


class SubdomainModule(BaseModule):
    """Discover candidate hostnames and confirm only those that resolve now.

    Sources are deliberately limited to public, documented observations
    (Certificate Transparency and optional HackerTarget). No brute force,
    permutation, or zone-transfer technique is used.
    """

    name = "subdomain"
    target_type = "domain"
    default_providers: ClassVar[list[str]] = ["crtsh", "hackertarget"]

    def normalize(self, target: str) -> str:
        return normalize_domain(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.limitations.extend(
            [
                "Certificate Transparency and third-party host search are incomplete and may be stale.",
                "Only candidate hostnames that resolve at collection time receive a DNS observation.",
                "No brute force, permutation, AXFR, or exhaustive enumeration is performed.",
                "A non-resolving candidate is not proof that the hostname never existed.",
            ]
        )
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="Subdomain discovery is disabled in local-only mode",
                    code="local_only",
                )
            )
            return result

        providers = context.providers.for_target(target.type, self.selected(context))
        context.notify(
            "providers",
            "Subdomain source queries: "
            + (", ".join(item.name for item in providers) or "none enabled"),
        )
        batch = await context.providers.collect_many(providers, target, context.collection)
        result.evidence.extend(batch.evidence)
        result.issues.extend(batch.issues)
        result.provider_runs.extend(batch.runs)

        candidates = self._candidates(target.value, batch.evidence)
        limit = min(context.settings.limits().max_subdomains, 150)
        candidates = candidates[:limit]
        if not candidates:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="No candidate hostnames were returned by enabled sources",
                    code="no_subdomains_found",
                )
            )
            return result

        context.notify("dns", f"Confirming {len(candidates)} candidate hostnames with DNS")
        semaphore = asyncio.Semaphore(context.settings.limits().max_concurrency)

        async def confirm(hostname: str) -> tuple[str, list[str], str]:
            async with semaphore:
                lookups = await context.dns.domain_lookups(hostname, ("A", "AAAA"))
            addresses = [
                str(record.get("value"))
                for lookup in lookups
                if lookup.status == "ok"
                for record in lookup.records
                if record.get("value")
            ]
            status = "resolved" if addresses else "unresolved"
            return hostname, addresses, status

        confirmed = await asyncio.gather(*(confirm(host) for host in candidates))
        factory = EvidenceFactory()
        resolved_count = 0
        for hostname, addresses, status in confirmed:
            if not addresses:
                continue
            resolved_count += 1
            result.evidence.append(
                factory.observed(
                    entity_type="subdomain",
                    entity_value=hostname,
                    data_type="dns_resolution",
                    value={"hostname": hostname, "addresses": addresses},
                    source="configured_dns_resolver",
                    provider="system_dns",
                    metadata={
                        "queried_domain": target.value,
                        "resolution_status": status,
                        "candidate_source": "public_subdomain_sources",
                    },
                )
            )
        result.limitations.append(
            f"{resolved_count} of {len(candidates)} candidate hostnames resolved at collection time."
        )
        return result

    @staticmethod
    def _candidates(domain: str, evidence: list) -> list[str]:
        found: dict[str, None] = {}
        suffix = f".{domain}"
        for item in evidence:
            names: list[str] = []
            if item.entity_type == "subdomain":
                names.append(item.entity_value)
            value = item.value if isinstance(item.value, dict) else {}
            if item.data_type == "hackertarget_host" and value.get("hostname"):
                names.append(str(value["hostname"]))
            for raw in names:
                candidate = raw.strip().lower().rstrip(".")
                if candidate and candidate != domain and candidate.endswith(suffix):
                    found[candidate] = None
        return list(found)
