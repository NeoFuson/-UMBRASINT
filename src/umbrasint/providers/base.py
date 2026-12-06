"""Provider contract and normalized outcome wrapper."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar, Literal

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.http import HttpService
from umbrasint.core.models import Evidence, Issue, ProviderRun, Target
from umbrasint.core.settings import Settings
from umbrasint.security.credentials import CredentialStore
from umbrasint.utils.time import utcnow


@dataclass(slots=True)
class CollectionContext:
    investigation_id: str = ""
    max_items: int = 300
    active_submission_consent: bool = False
    options: dict[str, Any] = field(default_factory=dict)
    progress: Callable[[str, str], None] | None = None
    provider_timeout: float | None = None
    # Monotonic deadline shared by every provider in this investigation.
    deadline: float | None = None


@dataclass(slots=True)
class ProviderOutcome:
    evidence: list[Evidence] = field(default_factory=list)
    run: ProviderRun | None = None
    issue: Issue | None = None


class BaseProvider(ABC):
    name: ClassVar[str]
    display_name: ClassVar[str]
    description: ClassVar[str]
    documentation: ClassVar[str]
    homepage: ClassVar[str]
    supported_targets: ClassVar[set[str]]
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 0.15
    healthcheck_url: ClassVar[str | None] = None
    # Optional per-provider response cap for known large, fixed catalogs. The
    # HTTP layer still enforces an absolute ceiling for every request.
    max_response_size: ClassVar[int | None] = None

    def __init__(self, settings: Settings, http: HttpService, credentials: CredentialStore) -> None:
        self.settings = settings
        self.http = http
        self.credentials = credentials

    @property
    def api_key(self) -> str | None:
        return self.credentials.get(self.name)

    @property
    def enabled(self) -> bool:
        return self.settings.provider_enabled(self.name)

    def get_metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "description": self.description,
            "documentation": self.documentation,
            "homepage": self.homepage,
            "supported_targets": sorted(self.supported_targets),
            "requires_api_key": self.requires_api_key,
            "key_present": self.api_key is not None,
            "enabled": self.enabled,
            "active_submission": self.active_submission,
            "external": True,
        }

    @abstractmethod
    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        """Collect and normalize real provider data into attributed evidence."""

    async def healthcheck(self) -> dict[str, Any]:
        if not self.healthcheck_url:
            return {
                "provider": self.name,
                "status": "skipped",
                "detail": "No target-free health endpoint",
            }
        if not self.enabled:
            detail = (
                "Local-only mode is active"
                if self.settings.privacy.local_only
                else "Provider is disabled"
            )
            return {"provider": self.name, "status": "skipped", "detail": detail}
        if self.requires_api_key and not self.api_key:
            return {"provider": self.name, "status": "skipped", "detail": "API key not configured"}
        started = time.monotonic()
        try:
            result = await self.http.request(
                "GET",
                self.healthcheck_url,
                provider=self.name,
                headers=self.auth_headers(),
                attempts=1,
                min_interval=self.min_interval,
                max_response_size=self.max_response_size,
            )
            return {
                "provider": self.name,
                "status": "ok" if result.status_code < 400 else "failed",
                "http_status": result.status_code,
                "latency_ms": round((time.monotonic() - started) * 1000, 1),
            }
        except ProviderError as exc:
            return {
                "provider": self.name,
                "status": "failed",
                "detail": exc.message,
                "http_status": exc.status_code,
                "latency_ms": round((time.monotonic() - started) * 1000, 1),
            }

    def auth_headers(self) -> dict[str, str]:
        return {}

    async def run(self, target: Target, context: CollectionContext) -> ProviderOutcome:
        started = utcnow()

        def elapsed_ms() -> float:
            return round((utcnow() - started).total_seconds() * 1000, 1)

        base_run = ProviderRun(
            provider=self.name,
            target=f"{target.type}:{target.value}",
            status="skipped",
            started_at=started,
            retry_count=self.http.retry_count(self.name),
            duration_ms=elapsed_ms(),
        )
        if not self.enabled:
            return ProviderOutcome(
                run=base_run,
                issue=Issue(source=self.name, message="Provider is disabled", code="disabled"),
            )
        if self.requires_api_key and not self.api_key:
            return ProviderOutcome(
                run=base_run,
                issue=Issue(
                    source=self.name, message="API key is not configured", code="missing_api_key"
                ),
            )
        if self.active_submission and not context.active_submission_consent:
            return ProviderOutcome(
                run=base_run,
                issue=Issue(
                    source=self.name,
                    message="Active external submission requires explicit consent",
                    code="consent_required",
                ),
            )
        try:
            evidence = await self.collect(target, context)
            run = ProviderRun(
                provider=self.name,
                target=f"{target.type}:{target.value}",
                status="completed",
                started_at=started,
                completed_at=utcnow(),
                request_count=self.http.request_count(self.name),
                retry_count=self.http.retry_count(self.name),
                duration_ms=elapsed_ms(),
                metadata={"evidence_count": len(evidence)},
            )
            return ProviderOutcome(evidence=evidence, run=run)
        except ProviderError as exc:
            status: Literal["rate_limited", "failed"] = (
                "rate_limited" if exc.status_code == 429 else "failed"
            )
            return ProviderOutcome(
                run=ProviderRun(
                    provider=self.name,
                    target=f"{target.type}:{target.value}",
                    status=status,
                    started_at=started,
                    completed_at=utcnow(),
                    error=exc.message,
                    request_count=self.http.request_count(self.name),
                    retry_count=self.http.retry_count(self.name),
                    duration_ms=elapsed_ms(),
                ),
                issue=Issue(
                    source=self.name,
                    message=exc.message,
                    code="rate_limited" if exc.status_code == 429 else "provider_error",
                    retryable=exc.retryable,
                ),
            )
        except Exception as exc:
            # Isolate unexpected adapter bugs without leaking response bodies or credentials.
            message = f"Unexpected {type(exc).__name__} while normalizing provider data"
            return ProviderOutcome(
                run=ProviderRun(
                    provider=self.name,
                    target=f"{target.type}:{target.value}",
                    status="failed",
                    started_at=started,
                    completed_at=utcnow(),
                    error=message,
                    request_count=self.http.request_count(self.name),
                    retry_count=self.http.retry_count(self.name),
                    duration_ms=elapsed_ms(),
                ),
                issue=Issue(source=self.name, message=message, code="adapter_error"),
            )
