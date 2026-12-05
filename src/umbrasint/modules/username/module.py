from __future__ import annotations

from typing import ClassVar

from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.utils.validation import normalize_username


class UsernameModule(BaseModule):
    name = "username"
    target_type = "username"
    default_providers: ClassVar[list[str]] = ["github", "gitlab", "hackernews"]

    def normalize(self, target: str) -> str:
        return normalize_username(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.limitations.append(
            "A matching username is never proof that accounts belong to the same person. Only exact public API responses are reported."
        )
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="Public profile queries are disabled in local-only mode",
                    code="local_only",
                )
            )
            return result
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
