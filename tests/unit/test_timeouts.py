"""Bounded execution: per-provider and global investigation timeouts."""

from __future__ import annotations

import asyncio
import math
from pathlib import Path
from typing import ClassVar

import pytest

from umbrasint.core.exceptions import ValidationError
from umbrasint.core.http import HttpService
from umbrasint.core.models import Evidence, InvestigationStatus, ModuleResult, Target
from umbrasint.core.orchestrator import Orchestrator
from umbrasint.core.settings import Profile, Settings
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.providers.base import BaseProvider, CollectionContext
from umbrasint.providers.registry import ProviderRegistry
from umbrasint.security.credentials import CredentialStore
from umbrasint.storage.database import Database


class SlowProvider(BaseProvider):
    name = "slow"
    display_name = "Slow fixture"
    description = "Deterministic provider used to test bounded execution."
    documentation = "https://example.test/slow"
    homepage = "https://example.test"
    supported_targets: ClassVar[set[str]] = {"domain"}

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        await asyncio.sleep(5)
        return []


class SlowModule(BaseModule):
    name = "domain"
    target_type = "domain"
    default_providers: ClassVar[list[str]] = []

    def normalize(self, target: str) -> str:
        return target

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        await asyncio.sleep(5)
        return ModuleResult(module=self.name, target=target)


class PartialTimeoutModule(BaseModule):
    name = "domain"
    target_type = "domain"
    default_providers: ClassVar[list[str]] = []

    def normalize(self, target: str) -> str:
        return target

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        provider = SlowProvider(
            context.settings,
            context.providers.http,
            context.providers.credentials,
        )
        batch = await context.providers.collect_many([provider], target, context.collection)
        return ModuleResult(
            module=self.name,
            target=target,
            issues=batch.issues,
            provider_runs=batch.runs,
        )


class InstantModule(BaseModule):
    name = "domain"
    target_type = "domain"
    default_providers: ClassVar[list[str]] = []

    def normalize(self, target: str) -> str:
        return target

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        return ModuleResult(module=self.name, target=target)


@pytest.mark.parametrize("value", [0.0, -1.0, math.nan, math.inf, -math.inf])
@pytest.mark.asyncio
async def test_invalid_timeout_is_rejected_before_investigation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: float
) -> None:
    settings = Settings()
    settings.storage.database = str(tmp_path / "invalid.db")
    investigated: list[str] = []

    class TrackedModule(InstantModule):
        async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
            investigated.append(target.value)
            return await super().investigate(target, context)

    monkeypatch.setattr(
        Orchestrator,
        "module_class",
        staticmethod(lambda _name: TrackedModule),
    )

    with pytest.raises(ValidationError, match="finite number greater than zero"):
        await Orchestrator(settings).run("domain", "example.com", timeout=value)

    assert investigated == []
    assert not settings.database_path.exists()


@pytest.mark.asyncio
async def test_finite_positive_timeout_still_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings()
    settings.storage.database = str(tmp_path / "valid.db")
    monkeypatch.setattr(
        Orchestrator,
        "module_class",
        staticmethod(lambda _name: InstantModule),
    )

    outcome = await Orchestrator(settings).run("domain", "example.com", timeout=5)

    assert outcome.investigation.status is InvestigationStatus.COMPLETED


@pytest.mark.asyncio
async def test_provider_timeout_is_bounded_and_observable() -> None:
    settings = Settings()
    settings.providers["slow"] = True
    async with HttpService(settings.limits(Profile.LITE)) as http:
        registry = ProviderRegistry(settings, http)
        provider = SlowProvider(settings, http, CredentialStore())
        batch = await registry.collect_many(
            [provider],
            Target(type="domain", value="example.com"),
            CollectionContext(provider_timeout=0.05),
        )

    assert len(batch.runs) == 1
    run = batch.runs[0]
    assert run.status == "timed_out"
    assert run.duration_ms is not None
    assert run.duration_ms >= 0
    assert run.retry_count == 0
    assert run.metadata["cause"] == "provider_timeout"
    assert batch.issues[0].code == "timeout"


@pytest.mark.asyncio
async def test_global_timeout_marks_investigation_timed_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings()
    settings.storage.database = str(tmp_path / "timeout.db")
    monkeypatch.setattr(
        Orchestrator,
        "module_class",
        staticmethod(lambda _name: SlowModule),
    )

    outcome = await Orchestrator(settings).run("domain", "example.com", timeout=0.05)

    assert outcome.investigation.status is InvestigationStatus.TIMED_OUT
    assert outcome.investigation.completed_at is not None
    assert outcome.investigation.error
    assert outcome.investigation.metadata["cause"] == "investigation_timeout"
    assert outcome.investigation.metadata["duration_ms"] >= 0
    assert outcome.result.issues[0].code == "investigation_timeout"


@pytest.mark.asyncio
async def test_partial_timeout_persists_provider_duration_and_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings()
    settings.storage.database = str(tmp_path / "partial.db")
    settings.network.provider_timeout = 0.05
    settings.providers["slow"] = True
    monkeypatch.setattr(
        Orchestrator,
        "module_class",
        staticmethod(lambda _name: PartialTimeoutModule),
    )

    outcome = await Orchestrator(settings).run("domain", "example.com", timeout=5)

    assert outcome.investigation.status is InvestigationStatus.PARTIAL_TIMEOUT
    assert outcome.investigation.metadata["cause"] == "provider_timeout"
    assert outcome.investigation.metadata["timed_out_providers"] == ["slow"]
    assert outcome.result.provider_runs[0].status == "timed_out"

    with Database(settings.database_path) as database:
        stored = database.list_provider_runs(outcome.investigation.id)
    assert stored[0]["status"] == "timed_out"
    assert stored[0]["metadata"]["duration_ms"] is not None
    assert stored[0]["metadata"]["retry_count"] == 0
