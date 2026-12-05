from __future__ import annotations

import asyncio
from pathlib import Path

from umbrasint.core.models import ModuleResult, Target
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.modules.metadata.extractor import analyze_file, validate_file


class MetadataModule(BaseModule):
    name = "metadata"
    target_type = "file"

    def normalize(self, target: str) -> str:
        return validate_file(target).name

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        supplied = context.collection.options.get("file_path")
        if not supplied:
            from umbrasint.core.exceptions import ValidationError

            raise ValidationError(
                "Resubmit the local file; original filesystem paths are not persisted"
            )
        path = Path(str(supplied))
        evidence, issues, limitations = await asyncio.to_thread(
            analyze_file, path, context.settings.general.profile.value
        )
        result.evidence.extend(evidence)
        result.issues.extend(issues)
        result.limitations.extend(limitations)
        return result
