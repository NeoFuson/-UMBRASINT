from __future__ import annotations

from typing import ClassVar

from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.utils.validation import normalize_url


class WebModule(BaseModule):
    name = "web"
    target_type = "url"
    default_providers: ClassVar[list[str]] = ["wayback", "commoncrawl", "urlscan"]

    def normalize(self, target: str) -> str:
        return normalize_url(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.limitations.append(
            "Archive coverage is incomplete and historical captures do not establish current content. No Save Page Now or WARC content retrieval is performed."
        )
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="Archive queries are disabled in local-only mode",
                    code="local_only",
                )
            )
            return result
        providers = context.providers.for_target(target.type, self.selected(context))
        context.notify(
            "providers",
            "External archive queries: "
            + (", ".join(item.name for item in providers) or "none enabled"),
        )
        batch = await context.providers.collect_many(providers, target, context.collection)
        result.evidence.extend(batch.evidence)
        result.issues.extend(batch.issues)
        result.provider_runs.extend(batch.runs)
        return result
