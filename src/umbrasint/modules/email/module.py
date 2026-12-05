from __future__ import annotations

from typing import ClassVar

from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.modules.dns.module import DNSModule
from umbrasint.utils.validation import normalize_email


class EmailModule(BaseModule):
    name = "email"
    target_type = "email"
    default_providers: ClassVar[list[str]] = ["hibp", "urlhaus", "threatfox", "otx", "virustotal"]

    def normalize(self, target: str) -> str:
        return normalize_email(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.limitations.extend(
            [
                "No email is sent, no login is attempted, and no SMTP mailbox enumeration is performed.",
                "Syntax and domain configuration do not establish mailbox existence or ownership.",
            ]
        )
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="DNS and reputation queries are disabled in local-only mode",
                    code="local_only",
                )
            )
            return result
        domain = target.value.rsplit("@", 1)[1]
        dns_result = await DNSModule().investigate(Target(type="domain", value=domain), context)
        for item in dns_result.evidence:
            item.metadata["queried_email"] = target.value
        result.evidence.extend(dns_result.evidence)
        result.issues.extend(dns_result.issues)
        result.limitations.extend(dns_result.limitations)
        records = [item.value for item in dns_result.evidence if item.data_type == "dns_record"]
        mx = [item for item in records if isinstance(item, dict) and item.get("type") == "MX"]
        spf = [item.value for item in dns_result.evidence if item.data_type == "spf_record"]
        dmarc = [item.value for item in dns_result.evidence if item.data_type == "dmarc_record"]
        policy = None
        if dmarc:
            tags = dict(part.split("=", 1) for part in str(dmarc[0]).split(";") if "=" in part)
            policy = tags.get("p", "").strip().lower() or None
        result.evidence.append(
            EvidenceFactory().observed(
                entity_type="email",
                entity_value=target.value,
                data_type="email_domain_configuration",
                value={
                    "domain": domain,
                    "mx_present": bool(mx),
                    "null_mx": any(
                        item.get("exchange") == "" for item in mx if isinstance(item, dict)
                    ),
                    "spf_present": bool(spf),
                    "dmarc_present": bool(dmarc),
                    "dmarc_policy": policy,
                    "mailbox_existence_tested": False,
                },
                source="derived_from_direct_dns_observations",
                provider="system_dns",
                metadata={"mailbox_ownership_claim": False},
            )
        )
        selected = self.selected(context)
        email_providers = context.providers.for_target("email", selected)
        if email_providers:
            context.notify(
                "providers",
                "Email exposure queries: " + ", ".join(item.name for item in email_providers),
            )
            email_batch = await context.providers.collect_many(
                email_providers, target, context.collection
            )
            result.evidence.extend(email_batch.evidence)
            result.issues.extend(email_batch.issues)
            result.provider_runs.extend(email_batch.runs)
        domain_target = Target(type="domain", value=domain)
        providers = context.providers.for_target("domain", selected)
        context.notify(
            "providers",
            "External domain-reputation queries: "
            + (", ".join(item.name for item in providers) or "none enabled"),
        )
        batch = await context.providers.collect_many(providers, domain_target, context.collection)
        result.evidence.extend(batch.evidence)
        result.issues.extend(batch.issues)
        result.provider_runs.extend(batch.runs)
        result.limitations.append(
            "Breach records describe public dataset exposure; they do not prove that the mailbox is currently compromised or owned by the queried person."
        )
        return result
