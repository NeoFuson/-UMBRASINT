from __future__ import annotations

from typing import ClassVar

from umbrasint.core.models import DataOrigin, ModuleResult, Target, VerificationStatus
from umbrasint.evidence import EvidenceFactory
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.utils.validation import hash_algorithm, normalize_hash


class HashModule(BaseModule):
    name = "hash"
    target_type = "hash"
    default_providers: ClassVar[list[str]] = ["malwarebazaar", "virustotal"]

    def normalize(self, target: str) -> str:
        return normalize_hash(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        algorithm = hash_algorithm(target.value)
        if algorithm is None:
            return result
        result.evidence.append(
            EvidenceFactory().create(
                entity_type="hash",
                entity_value=target.value,
                data_type="hash_identifier",
                value={"algorithm": algorithm, "digest": target.value, "length": len(target.value)},
                source="local_normalization",
                provider="local",
                confidence_rule="local_file",
                verification_status=VerificationStatus.USER_PROVIDED,
                data_origin=DataOrigin.USER_PROVIDED,
                metadata={"computed_locally": True},
            )
        )
        result.limitations.extend(
            [
                "A hash identifies bytes, not a file, author, campaign, or intent by itself.",
                "Absence from a public malware corpus is not proof that a sample is benign.",
                "No sample is downloaded, executed, or uploaded by this module.",
            ]
        )
        if context.settings.privacy.local_only:
            result.limitations.append(
                "External hash reputation lookups were skipped because local-only mode is active."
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
