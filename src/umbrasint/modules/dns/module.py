from __future__ import annotations

from typing import ClassVar

from umbrasint.core.models import ModuleResult, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.modules.dns.collector import RECORD_TYPES, dns_evidence
from umbrasint.utils.validation import normalize_domain


class DNSModule(BaseModule):
    name = "dns"
    target_type = "domain"
    default_providers: ClassVar[list[str]] = []

    def normalize(self, target: str) -> str:
        return normalize_domain(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.limitations.append(
            "Records reflect the configured resolver at collection time; no zone transfer or exhaustive enumeration is attempted."
        )
        if context.settings.privacy.local_only:
            from umbrasint.core.models import Issue

            result.issues.append(
                Issue(
                    source="system_dns",
                    message="DNS queries are disabled in local-only mode",
                    code="local_only",
                )
            )
            return result
        context.notify("dns", f"Querying DNS records for {target.value}")
        lookups = await context.dns.domain_lookups(target.value)
        records, issues = dns_evidence(
            target.value, lookups, max_records=context.settings.limits().max_dns_records
        )
        result.evidence.extend(records)
        result.issues.extend(issues)
        dmarc = await context.dns.resolve(f"_dmarc.{target.value}", "TXT")
        for record in dmarc.records[:20]:
            text = str(record.get("value", ""))
            if text.lower().startswith("v=dmarc1"):
                result.evidence.append(
                    EvidenceFactory().observed(
                        entity_type="domain",
                        entity_value=target.value,
                        data_type="dmarc_record",
                        value=text,
                        source="configured_dns_resolver",
                        provider="system_dns",
                        metadata={"query_name": dmarc.name, "ttl": record.get("ttl")},
                    )
                )
        dnssec_lookups = await context.dns.domain_lookups(target.value, ("DNSKEY", "DS"))
        result.evidence.append(
            EvidenceFactory().observed(
                entity_type="domain",
                entity_value=target.value,
                data_type="dnssec_observation",
                value={
                    "dnskey_present": any(
                        item.records for item in dnssec_lookups if item.record_type == "DNSKEY"
                    ),
                    "ds_present": any(
                        item.records for item in dnssec_lookups if item.record_type == "DS"
                    ),
                    "resolver_authenticated_data": {
                        item.record_type: item.authenticated_data for item in dnssec_lookups
                    },
                    "cryptographic_validation_performed": False,
                },
                source="configured_dns_resolver",
                provider="system_dns",
            )
        )
        result.limitations.append(
            "The resolver AD flag and presence of DNSKEY/DS are observations, not proof of a locally validated DNSSEC chain."
        )
        return result


__all__ = ["RECORD_TYPES", "DNSModule"]
