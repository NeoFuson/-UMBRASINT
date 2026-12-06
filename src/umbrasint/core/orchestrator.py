"""Shared investigation orchestration used identically by CLI and web."""

from __future__ import annotations

import asyncio
import importlib
import math
import time
from dataclasses import dataclass
from typing import Any

from umbrasint.core.exceptions import ModuleError, ValidationError
from umbrasint.core.http import HttpService
from umbrasint.core.models import (
    DataOrigin,
    Investigation,
    InvestigationStatus,
    Issue,
    ModuleResult,
    Target,
    VerificationStatus,
)
from umbrasint.core.settings import Profile, Settings
from umbrasint.correlation.engine import CorrelationEngine
from umbrasint.evidence import EvidenceFactory
from umbrasint.modules.base import BaseModule, ModuleContext, ProgressCallback
from umbrasint.modules.dns.collector import DNSCollector
from umbrasint.plugins import PluginManager, plugin_registry
from umbrasint.providers.base import CollectionContext
from umbrasint.providers.registry import ProviderRegistry
from umbrasint.security.credentials import CredentialStore
from umbrasint.storage.database import Database
from umbrasint.utils.time import utcnow

MODULE_CLASSES: dict[str, tuple[str, str]] = {
    "domain": ("umbrasint.modules.domain.module", "DomainModule"),
    "dns": ("umbrasint.modules.dns.module", "DNSModule"),
    "ip": ("umbrasint.modules.ip.module", "IPModule"),
    "username": ("umbrasint.modules.username.module", "UsernameModule"),
    "email": ("umbrasint.modules.email.module", "EmailModule"),
    "url": ("umbrasint.modules.url.module", "URLModule"),
    "metadata": ("umbrasint.modules.metadata.module", "MetadataModule"),
    "organization": ("umbrasint.modules.organization.module", "OrganizationModule"),
    "web": ("umbrasint.modules.web.module", "WebModule"),
    "asn": ("umbrasint.modules.asn.module", "ASNModule"),
    "cve": ("umbrasint.modules.cve.module", "CVEModule"),
    "phone": ("umbrasint.modules.phone.module", "PhoneModule"),
    "hash": ("umbrasint.modules.hash.module", "HashModule"),
    "certificate": ("umbrasint.modules.certificate.module", "CertificateModule"),
    "subdomain": ("umbrasint.modules.subdomain.module", "SubdomainModule"),
}


@dataclass(slots=True)
class OrchestrationResult:
    investigation: Investigation
    result: ModuleResult
    counts: dict[str, int]

    def as_dict(self) -> dict[str, Any]:
        return {
            "investigation": self.investigation.model_dump(mode="json"),
            "module": self.result.module,
            "evidence": [item.model_dump(mode="json") for item in self.result.evidence],
            "issues": [item.model_dump(mode="json") for item in self.result.issues],
            "provider_runs": [item.model_dump(mode="json") for item in self.result.provider_runs],
            "limitations": self.result.limitations,
            "counts": self.counts,
        }


class Orchestrator:
    def __init__(
        self,
        settings: Settings,
        database: Database | None = None,
        *,
        credentials: CredentialStore | None = None,
    ) -> None:
        self.settings = settings
        self.database = database or Database(settings.database_path)
        self.credentials = credentials or CredentialStore()
        self.plugins = PluginManager(settings)
        self.plugins.load_enabled()

    @staticmethod
    def module_class(name: str) -> type[BaseModule]:
        if name not in MODULE_CLASSES:
            if name in plugin_registry.modules:
                return plugin_registry.modules[name]
            raise ValidationError(
                f"Unknown investigation module: {name}",
                hint=f"Available modules: {', '.join(sorted(MODULE_CLASSES))}",
            )
        module_name, class_name = MODULE_CLASSES[name]
        return getattr(importlib.import_module(module_name), class_name)

    @staticmethod
    def available_modules() -> list[str]:
        return sorted({*MODULE_CLASSES, *plugin_registry.modules})

    async def run(
        self,
        module_name: str,
        target_value: str,
        *,
        name: str | None = None,
        profile: Profile | str | None = None,
        providers: list[str] | None = None,
        resume_id: str | None = None,
        active_submission_consent: bool = False,
        options: dict[str, Any] | None = None,
        progress: ProgressCallback | None = None,
        timeout: float | None = None,
    ) -> OrchestrationResult:
        module = self.module_class(module_name)()
        normalized = module.normalize(target_value)
        settings = self.settings.model_copy(deep=True)
        if profile:
            settings.general.profile = Profile(profile)
        limits = settings.limits()
        if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
            raise ValidationError("Investigation timeout must be a finite number greater than zero")
        investigation_timeout = (
            float(timeout) if timeout is not None else float(limits.investigation_timeout)
        )
        started_monotonic = time.monotonic()
        # Reserve a short grace period so providers can return their timed-out
        # outcomes before the hard outer deadline cancels the module itself.
        deadline = started_monotonic + max(investigation_timeout - 2.0, 0.0)
        target = Target(type=module.target_type, value=normalized)
        self.database.connect()
        if resume_id:
            investigation = self.database.get_investigation(resume_id)
            if (
                investigation.target_type != target.type
                or investigation.target_value != target.value
            ):
                raise ValidationError("Resume target does not match the stored investigation")
        else:
            investigation = self.database.create_investigation(
                name or f"{module_name}: {normalized}",
                target.type,
                target.value,
                settings.general.profile.value,
            )
        self.database.update_investigation(investigation.id, InvestigationStatus.RUNNING)
        async with HttpService(limits, database=self.database) as http:
            registry = ProviderRegistry(settings, http, self.credentials)
            context = ModuleContext(
                settings=settings,
                providers=registry,
                dns=DNSCollector(settings),
                collection=CollectionContext(
                    investigation_id=investigation.id,
                    max_items=limits.max_subdomains,
                    active_submission_consent=active_submission_consent,
                    options=options or {},
                    progress=progress,
                    provider_timeout=limits.provider_timeout,
                    deadline=deadline,
                ),
                selected_providers=providers,
                progress=progress,
            )
            try:
                if progress:
                    progress("started", f"Starting {module_name} investigation")
                try:
                    module_result = await asyncio.wait_for(
                        module.investigate(target, context),
                        timeout=investigation_timeout,
                    )
                except TimeoutError:
                    module_result = ModuleResult(
                        module=module_name,
                        target=target,
                        issues=[
                            Issue(
                                source=module_name,
                                message=(
                                    "Investigation exceeded the "
                                    f"{investigation_timeout:g}s time budget"
                                ),
                                code="investigation_timeout",
                                retryable=True,
                            )
                        ],
                        limitations=[
                            "Global investigation deadline reached; providers still running "
                            "were cancelled."
                        ],
                    )
                module_result.completed_at = utcnow()
                target_evidence = EvidenceFactory().create(
                    investigation_id=investigation.id,
                    entity_type=target.type,
                    entity_value=target.value,
                    data_type="investigation_target",
                    value={"module": module_name, "supplied_target": target.value},
                    source="user_input",
                    provider="local",
                    confidence_rule="local_file",
                    verification_status=VerificationStatus.USER_PROVIDED,
                    data_origin=DataOrigin.USER_PROVIDED,
                )
                stored = [self.database.add_evidence(target_evidence, investigation.id)]
                stored.extend(
                    self.database.add_evidence(item, investigation.id)
                    for item in module_result.evidence
                )
                for run in module_result.provider_runs:
                    self.database.add_provider_run(investigation.id, run)
                relationships = CorrelationEngine(self.database).correlate(investigation.id, stored)
                timed_out_providers = [
                    run.provider for run in module_result.provider_runs if run.status == "timed_out"
                ]
                global_timeout = any(
                    issue.code == "investigation_timeout" for issue in module_result.issues
                )
                if global_timeout:
                    status = InvestigationStatus.TIMED_OUT
                elif timed_out_providers:
                    status = InvestigationStatus.PARTIAL_TIMEOUT
                elif module_result.issues:
                    status = InvestigationStatus.PARTIAL
                else:
                    status = InvestigationStatus.COMPLETED
                metadata: dict[str, Any] = {
                    "module": module_name,
                    "issues": [item.model_dump(mode="json") for item in module_result.issues],
                    "limitations": module_result.limitations,
                    "relationships_created": relationships,
                    "duration_ms": round((time.monotonic() - started_monotonic) * 1000, 1),
                    "investigation_timeout_seconds": investigation_timeout,
                    "provider_timeout_seconds": limits.provider_timeout,
                    "timed_out_providers": timed_out_providers,
                }
                if global_timeout:
                    metadata["cause"] = "investigation_timeout"
                elif timed_out_providers:
                    metadata["cause"] = "provider_timeout"
                self.database.update_investigation(
                    investigation.id,
                    status,
                    error=(
                        module_result.issues[0].message
                        if global_timeout and module_result.issues
                        else None
                    ),
                    metadata=metadata,
                )
                if progress:
                    progress(
                        status.value, f"Investigation {status.value}: {len(stored)} evidence items"
                    )
                investigation = self.database.get_investigation(investigation.id)
                return OrchestrationResult(
                    investigation=investigation,
                    result=module_result,
                    counts=self.database.counts(investigation.id),
                )
            except asyncio.CancelledError:
                self.database.update_investigation(
                    investigation.id,
                    InvestigationStatus.CANCELLED,
                    error="Cancelled by user or requesting client",
                    metadata={
                        "duration_ms": round((time.monotonic() - started_monotonic) * 1000, 1),
                        "cause": "cancelled",
                    },
                )
                if progress:
                    progress("cancelled", "Investigation cancelled")
                raise
            except Exception as exc:
                self.database.update_investigation(
                    investigation.id,
                    InvestigationStatus.FAILED,
                    error=f"{type(exc).__name__}: collection did not complete",
                    metadata={
                        "duration_ms": round((time.monotonic() - started_monotonic) * 1000, 1),
                        "cause": "exception",
                    },
                )
                if isinstance(exc, (ValidationError, ModuleError)):
                    raise
                raise ModuleError(
                    f"Investigation failed in {module_name}: {type(exc).__name__}",
                    hint="Check 'umbra investigations show latest' and provider status.",
                ) from exc
