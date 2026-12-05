"""Asynchronous DNS observation with explicit status and bounded record counts."""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass, field
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.resolver
import dns.reversename

from umbrasint.core.models import Evidence, Issue
from umbrasint.core.settings import Settings
from umbrasint.evidence import EvidenceFactory

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")


@dataclass(slots=True)
class DNSLookup:
    name: str
    record_type: str
    records: list[dict[str, Any]] = field(default_factory=list)
    status: str = "ok"
    authenticated_data: bool = False
    error: str | None = None


class DNSCollector:
    def __init__(
        self, settings: Settings, resolver: dns.asyncresolver.Resolver | None = None
    ) -> None:
        self.settings = settings
        self.resolver = resolver or dns.asyncresolver.Resolver(configure=True)
        self.resolver.lifetime = settings.limits().timeout
        if settings.network.nameservers:
            self.resolver.nameservers = settings.network.nameservers

    async def resolve(self, name: str, record_type: str) -> DNSLookup:
        lookup = DNSLookup(name=name, record_type=record_type)
        try:
            answer = await self.resolver.resolve(
                name,
                record_type,
                lifetime=self.settings.limits().timeout,
                raise_on_no_answer=False,
                search=False,
            )
            lookup.authenticated_data = bool(answer.response.flags & dns.flags.AD)
            if answer.rrset is None:
                lookup.status = "no_data"
                return lookup
            lookup.records = [
                self._normalize_record(record_type, rdata, answer.rrset.ttl)
                for rdata in answer.rrset
            ]
            return lookup
        except dns.resolver.NXDOMAIN:
            lookup.status = "nxdomain"
            return lookup
        except dns.resolver.NoAnswer:
            lookup.status = "no_data"
            return lookup
        except dns.resolver.NoNameservers as exc:
            lookup.status = "error"
            lookup.error = f"No resolver could answer: {type(exc).__name__}"
            return lookup
        except dns.exception.Timeout:
            lookup.status = "error"
            lookup.error = "DNS query timed out"
            return lookup
        except (dns.exception.DNSException, ValueError) as exc:
            lookup.status = "error"
            lookup.error = f"DNS query failed: {type(exc).__name__}"
            return lookup

    async def domain_lookups(
        self, domain: str, record_types: tuple[str, ...] = RECORD_TYPES
    ) -> list[DNSLookup]:
        semaphore = asyncio.Semaphore(self.settings.limits().max_concurrency)

        async def limited(record_type: str) -> DNSLookup:
            async with semaphore:
                return await self.resolve(domain, record_type)

        return list(await asyncio.gather(*(limited(item) for item in record_types)))

    async def reverse(self, ip: str) -> DNSLookup:
        pointer = dns.reversename.from_address(ip)
        return await self.resolve(str(pointer), "PTR")

    @staticmethod
    def _normalize_record(record_type: str, rdata: Any, ttl: int) -> dict[str, Any]:
        base: dict[str, Any] = {"type": record_type, "ttl": ttl}
        if record_type in {"A", "AAAA"}:
            base["value"] = ipaddress.ip_address(rdata.address).compressed
        elif record_type == "MX":
            base.update(
                {
                    "preference": rdata.preference,
                    "exchange": str(rdata.exchange).rstrip(".").lower(),
                    "value": f"{rdata.preference} {str(rdata.exchange).rstrip('.').lower()}",
                }
            )
        elif record_type in {"NS", "CNAME", "PTR"}:
            target = str(rdata.target).rstrip(".").lower()
            base.update({"target": target, "value": target})
        elif record_type == "TXT":
            strings = getattr(rdata, "strings", None)
            if strings is not None:
                text = b"".join(strings).decode("utf-8", errors="replace")
            else:
                text = rdata.to_text().strip('"')
            base["value"] = text
        elif record_type == "SOA":
            base.update(
                {
                    "mname": str(rdata.mname).rstrip(".").lower(),
                    "rname": str(rdata.rname).rstrip(".").lower(),
                    "serial": rdata.serial,
                    "refresh": rdata.refresh,
                    "retry": rdata.retry,
                    "expire": rdata.expire,
                    "minimum": rdata.minimum,
                    "value": rdata.to_text(),
                }
            )
        elif record_type == "CAA":
            base.update(
                {
                    "flags": rdata.flags,
                    "tag": rdata.tag.decode("ascii", errors="replace")
                    if isinstance(rdata.tag, bytes)
                    else str(rdata.tag),
                    "value": rdata.to_text(),
                }
            )
        else:
            base["value"] = rdata.to_text()
        return base


def dns_evidence(
    domain: str, lookups: list[DNSLookup], *, max_records: int
) -> tuple[list[Evidence], list[Issue]]:
    factory = EvidenceFactory()
    evidence: list[Evidence] = []
    issues: list[Issue] = []
    truncated = 0
    for lookup in lookups:
        if lookup.status == "error":
            issues.append(
                Issue(
                    source="system_dns",
                    message=f"{lookup.record_type}: {lookup.error or 'query failed'}",
                    code="dns_error",
                    retryable=True,
                )
            )
        for record in lookup.records:
            if len(evidence) >= max_records:
                truncated += 1
                continue
            evidence.append(
                factory.observed(
                    entity_type="domain",
                    entity_value=domain,
                    data_type="dns_record",
                    value={"name": lookup.name, **record},
                    source="configured_dns_resolver",
                    provider="system_dns",
                    metadata={
                        "query_status": lookup.status,
                        "resolver_authenticated_data": lookup.authenticated_data,
                        "dnssec_validated": False,
                    },
                )
            )
        if lookup.record_type == "TXT":
            for record in lookup.records:
                text = str(record.get("value", ""))
                if text.lower().startswith("v=spf1"):
                    evidence.append(
                        factory.observed(
                            entity_type="domain",
                            entity_value=domain,
                            data_type="spf_record",
                            value=text,
                            source="configured_dns_resolver",
                            provider="system_dns",
                            metadata={"syntax_analysis_only": True},
                        )
                    )
    if truncated:
        issues.append(
            Issue(
                source="system_dns",
                message=f"Record limit reached; {truncated} records omitted",
                code="response_truncated",
            )
        )
    return evidence, issues
