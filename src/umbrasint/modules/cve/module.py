from __future__ import annotations

import re
from typing import ClassVar

from umbrasint.core.exceptions import ValidationError
from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.modules.base import BaseModule, ModuleContext


class CVEModule(BaseModule):
    name = "cve"
    target_type = "cve"
    default_providers: ClassVar[list[str]] = ["cisa_kev", "nvd", "epss", "osv"]

    def normalize(self, target: str) -> str:
        candidate = target.strip().upper()
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", candidate):
            raise ValidationError("CVE identifier must look like CVE-2024-12345")
        return candidate

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.limitations.append(
            "KEV inclusion is a CISA catalog observation, not a vulnerability scan of any user system."
        )
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="Catalog refresh is disabled in local-only mode",
                    code="local_only",
                )
            )
            return result
        providers = context.providers.for_target(target.type, self.selected(context))
        batch = await context.providers.collect_many(providers, target, context.collection)
        result.evidence.extend(batch.evidence)
        result.issues.extend(batch.issues)
        result.provider_runs.extend(batch.runs)
        return result
