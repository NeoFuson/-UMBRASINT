from __future__ import annotations

from typing import ClassVar

from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.modules.url.inspector import SafeWebInspector
from umbrasint.utils.validation import normalize_url


class URLModule(BaseModule):
    name = "url"
    target_type = "url"
    default_providers: ClassVar[list[str]] = [
        "urlhaus",
        "threatfox",
        "otx",
        "virustotal",
        "urlscan",
    ]

    def normalize(self, target: str) -> str:
        return normalize_url(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.limitations.extend(
            [
                "Direct HTTP/TLS collection is limited to public destinations, safe GET requests, bounded responses, and validated redirects.",
                "Security-header presence and third-party reputation are not a complete safety assessment. No result is not proof of safety.",
            ]
        )
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="URL network collection is disabled in local-only mode",
                    code="local_only",
                )
            )
            return result
        if context.collection.options.get("inspect_http", True):
            context.notify("http", f"Safe public HTTP/TLS observation for {target.value}")
            async with SafeWebInspector(context.settings) as inspector:
                inspection = await inspector.inspect(target.value)
            result.evidence.extend(inspection.evidence)
            result.issues.extend(inspection.issues)
        providers = context.providers.for_target(target.type, self.selected(context))
        context.notify(
            "providers",
            "External queries: " + (", ".join(item.name for item in providers) or "none enabled"),
        )
        batch = await context.providers.collect_many(providers, target, context.collection)
        result.evidence.extend(batch.evidence)
        result.issues.extend(batch.issues)
        result.provider_runs.extend(batch.runs)
        return result
