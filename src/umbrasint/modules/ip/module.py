from __future__ import annotations

from typing import ClassVar

from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.utils.validation import normalize_ip


class IPModule(BaseModule):
    name = "ip"
    target_type = "ip"
    default_providers: ClassVar[list[str]] = [
        "rdap",
        "ripestat",
        "bgpview",
        "shodan_internetdb",
        "ipwhois",
        "mnemonic",
        "abuseipdb",
        "otx",
        "shodan",
        "virustotal",
    ]

    def normalize(self, target: str) -> str:
        return normalize_ip(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="Network collection is disabled in local-only mode",
                    code="local_only",
                )
            )
            return result
        context.notify("dns", f"Reverse DNS lookup for {target.value}")
        reverse = await context.dns.reverse(target.value)
        for record in reverse.records[:20]:
            result.evidence.append(
                EvidenceFactory().observed(
                    entity_type="ip",
                    entity_value=target.value,
                    data_type="reverse_dns",
                    value={"pointer": reverse.name, **record},
                    source="configured_dns_resolver",
                    provider="system_dns",
                )
            )
        if reverse.status == "error":
            result.issues.append(
                Issue(
                    source="system_dns",
                    message=reverse.error or "Reverse DNS failed",
                    code="dns_error",
                    retryable=True,
                )
            )
        providers = context.providers.for_target(target.type, self.selected(context))
        context.notify(
            "providers",
            "External queries: " + (", ".join(item.name for item in providers) or "none enabled"),
        )
        batch = await context.providers.collect_many(providers, target, context.collection)
        result.evidence.extend(batch.evidence)
        result.issues.extend(batch.issues)
        result.provider_runs.extend(batch.runs)
        result.limitations.extend(
            [
                "Reverse DNS is controlled by the network operator and does not establish ownership of a domain.",
                "No approximate location is treated as an exact physical address.",
            ]
        )
        return result
