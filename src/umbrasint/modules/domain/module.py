from __future__ import annotations

from typing import ClassVar

from umbrasint.core.exceptions import SafetyError
from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.modules.dns.module import DNSModule
from umbrasint.modules.url.inspector import SafeWebInspector
from umbrasint.utils.validation import normalize_domain


class DomainModule(BaseModule):
    name = "domain"
    target_type = "domain"
    default_providers: ClassVar[list[str]] = [
        "rdap",
        "crtsh",
        "mnemonic",
        "urlscan",
        "hackertarget",
        "otx",
        "virustotal",
        "urlhaus",
        "threatfox",
    ]

    def normalize(self, target: str) -> str:
        return normalize_domain(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        dns_result = await DNSModule().investigate(target, context)
        result.evidence.extend(dns_result.evidence)
        result.issues.extend(dns_result.issues)
        result.limitations.extend(dns_result.limitations)
        if context.settings.privacy.local_only:
            return result
        if context.collection.options.get("inspect_http", True):
            context.notify("http", f"Safe public HTTPS observation for {target.value}")
            try:
                async with SafeWebInspector(context.settings) as inspector:
                    inspection = await inspector.inspect(
                        f"https://{target.value}/", queried_domain=target.value
                    )
                result.evidence.extend(inspection.evidence)
                result.issues.extend(inspection.issues)
            except SafetyError as exc:
                result.issues.append(
                    Issue(source="safe_http", message=exc.message, code="ssrf_blocked")
                )
            except Exception as exc:
                result.issues.append(
                    Issue(
                        source="safe_http",
                        message=f"HTTP observation failed: {type(exc).__name__}",
                        code="http_error",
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
        result.limitations.append(
            "Certificate Transparency identities are historical/public observations, not proof of current DNS resolution or an exhaustive subdomain list."
        )
        return result
