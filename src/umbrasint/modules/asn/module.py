from __future__ import annotations

import re
from typing import ClassVar

from umbrasint.core.exceptions import ValidationError
from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.modules.base import BaseModule, ModuleContext


class ASNModule(BaseModule):
    name = "asn"
    target_type = "asn"
    default_providers: ClassVar[list[str]] = ["rdap", "ripestat", "bgpview", "peeringdb"]

    def normalize(self, target: str) -> str:
        candidate = target.strip().upper()
        if not re.fullmatch(r"(?:AS)?[0-9]{1,10}", candidate):
            raise ValidationError("ASN must be an autonomous-system number such as AS13335")
        number = int(candidate.removeprefix("AS"))
        if not 0 <= number <= 4_294_967_295:
            raise ValidationError("ASN is outside the 32-bit autonomous-system range")
        return f"AS{number}"

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="ASN network collection is disabled in local-only mode",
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
