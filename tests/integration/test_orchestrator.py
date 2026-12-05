from pathlib import Path

import pytest

from umbrasint.core.exceptions import ModuleError
from umbrasint.core.models import InvestigationStatus, Issue, ModuleResult, Target
from umbrasint.core.orchestrator import MODULE_CLASSES, Orchestrator
from umbrasint.core.settings import Settings
from umbrasint.evidence import EvidenceFactory
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.storage import Database
from umbrasint.utils.validation import normalize_domain


class LocalTestModule(BaseModule):
    name = "test"
    target_type = "domain"

    def normalize(self, target: str) -> str:
        return normalize_domain(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.evidence.append(
            EvidenceFactory().observed(
                entity_type="domain",
                entity_value=target.value,
                data_type="dns_record",
                value={"type": "A", "value": "93.184.216.34"},
                source="unit_test_fixture",
                provider="test_fixture",
            )
        )
        result.issues.append(
            Issue(source="fixture", message="Intentional partial test", code="test")
        )
        return result


class BrokenModule(LocalTestModule):
    name = "broken"

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        raise RuntimeError("sensitive details must not be exposed")


@pytest.mark.asyncio
async def test_shared_orchestrator_persists_and_correlates(tmp_path: Path) -> None:
    MODULE_CLASSES["test"] = (__name__, "LocalTestModule")
    settings = Settings()
    settings.storage.database = str(tmp_path / "orchestrator.db")
    with Database(settings.database_path) as database:
        outcome = await Orchestrator(settings, database).run("test", "EXAMPLE.COM.")
        assert outcome.investigation.status is InvestigationStatus.PARTIAL
        assert outcome.counts["entities"] == 2
        assert outcome.counts["relationships"] == 1
        relationship = database.list_relationships(outcome.investigation.id)[0]
        evidence = database.list_evidence(outcome.investigation.id)
        assert relationship.evidence_id in {item.id for item in evidence}


@pytest.mark.asyncio
async def test_failed_module_is_recorded_without_internal_details(tmp_path: Path) -> None:
    MODULE_CLASSES["broken"] = (__name__, "BrokenModule")
    settings = Settings()
    settings.storage.database = str(tmp_path / "failed.db")
    with Database(settings.database_path) as database:
        with pytest.raises(ModuleError) as error:
            await Orchestrator(settings, database).run("broken", "example.com")
        assert "sensitive details" not in str(error.value)
        stored = database.get_investigation("latest")
        assert stored.status is InvestigationStatus.FAILED
        assert "RuntimeError" in (stored.error or "")
