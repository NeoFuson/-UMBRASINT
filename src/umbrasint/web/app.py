"""Optional FastAPI application; it is created only by the explicit 'umbra web' command."""

from __future__ import annotations

import asyncio
import logging
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from umbrasint import __version__
from umbrasint.core.exceptions import (
    ConfigurationError,
    ModuleError,
    SafetyError,
    StorageError,
    UmbraError,
    ValidationError,
)
from umbrasint.core.http import HttpService
from umbrasint.core.orchestrator import Orchestrator
from umbrasint.core.settings import Profile, Settings, load_settings
from umbrasint.correlation.engine import CorrelationEngine
from umbrasint.intelligence.cross_search import CrossSearchService
from umbrasint.intelligence.entity_resolution import EntityResolutionService
from umbrasint.modules.graph.service import GraphService
from umbrasint.providers.registry import ProviderRegistry
from umbrasint.reports import ReportGenerator
from umbrasint.storage import Database
from umbrasint.utils.time import isoformat
from umbrasint.web.ratelimit import AuthFailureGuard, RateLimiter
from umbrasint.web.security import WebGuard, origin_is_same

logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"
MAX_BODY_BYTES = 65_536
MAX_TARGET_LENGTH = 2_048
MAX_NAME_LENGTH = 160
MAX_NOTE_LENGTH = 10_000
API_RATE_LIMIT = 240
API_RATE_WINDOW = 60.0
API_RATE_BURST = 120


class NoteRequest(BaseModel):
    body: str = Field(min_length=1, max_length=MAX_NOTE_LENGTH)
    author: str = Field(default="local", min_length=1, max_length=80)


class RunRequest(BaseModel):
    module: str = Field(min_length=1, max_length=40)
    target: str = Field(min_length=1, max_length=MAX_TARGET_LENGTH)
    name: str | None = Field(default=None, max_length=MAX_NAME_LENGTH)
    profile: Profile | None = None
    providers: list[str] | None = None
    local_only: bool = False
    consent_external: bool = False
    options: dict[str, Any] = Field(default_factory=dict)
    timeout: float | None = Field(default=None, gt=0, le=600)


@dataclass
class RunJob:
    """In-memory progress for one browser-initiated run; never persisted as evidence."""

    id: str
    module: str
    target: str
    status: str = "running"
    started_at: str = field(default_factory=isoformat)
    completed_at: str | None = None
    investigation_id: str | None = None
    error: str | None = None
    providers_planned: int = 0
    providers_completed: int = 0
    current_provider: str | None = None
    events: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "module": self.module,
            "target": self.target,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "investigation_id": self.investigation_id,
            "error": self.error,
            "providers_planned": self.providers_planned,
            "providers_completed": self.providers_completed,
            "current_provider": self.current_provider,
            "events": self.events[-120:],
        }


def create_app(
    settings: Settings | None = None,
    *,
    host: str = "127.0.0.1",
    allow_remote: bool = False,
    token: str | None = None,
    allowed_hosts: set[str] | None = None,
) -> Any:
    """Build the ASGI app. Importing this module never starts a server."""
    try:
        from fastapi import FastAPI, Request
        from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
        from fastapi.staticfiles import StaticFiles
    except ImportError as exc:  # pragma: no cover - optional dependency path
        raise ConfigurationError(
            "The optional web interface dependencies are not installed",
            hint="Install them with: pip install 'umbrasint[web]'",
        ) from exc

    resolved = settings or load_settings()
    guard = WebGuard(host=host, allow_remote=allow_remote, token=token)
    if allowed_hosts:
        guard.allowed_hosts.update(allowed_hosts)
    run_lock = asyncio.Lock()
    admission: dict[str, str | None] = {"token": None}
    jobs: dict[str, RunJob] = {}
    tasks: set[asyncio.Task[Any]] = set()

    def admit_run() -> str | None:
        """Atomically reserve the single per-process run slot.

        The check and assignment happen without an ``await`` between them, so
        two concurrent requests cannot both be admitted. The token makes the
        release idempotent and prevents a late callback from clearing a newer
        admission.
        """
        if admission["token"] is not None:
            return None
        token = uuid4().hex
        admission["token"] = token
        return token

    def release_run(token: str) -> None:
        if admission["token"] == token:
            admission["token"] = None

    rate_limiter = RateLimiter(API_RATE_LIMIT, API_RATE_WINDOW, burst=API_RATE_BURST)
    auth_guard = AuthFailureGuard()

    def database() -> Database:
        return Database(resolved.database_path)

    def record_audit(
        action: str,
        *,
        target: str = "",
        outcome: str = "ok",
        actor: str = "local",
        detail: dict[str, Any] | None = None,
    ) -> None:
        """Best-effort audit trail; never let logging failures break a request."""
        try:
            with database() as db:
                db.add_audit_event(
                    action, actor=actor, target=target, outcome=outcome, detail=detail
                )
        except Exception as exc:  # pragma: no cover - defensive path
            # Surface the failure without writing targets, bodies, or credentials.
            logger.warning(
                "audit log write failed for action=%s (%s)",
                action,
                type(exc).__name__,
            )

    def client_key(request: Any) -> str:
        # Direct peer only: X-Forwarded-For and similar headers are never trusted
        # (see docs/security.md for the reverse-proxy behavior).
        client = getattr(request, "client", None)
        return str(getattr(client, "host", None) or "unknown")

    app = FastAPI(
        title="UMBRASINT local API",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.guard = guard
    app.state.settings = resolved

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Any) -> Any:
        path = request.url.path
        if not guard.host_allowed(request.headers.get("host")):
            return JSONResponse(
                {"error": "Host header is not allowed", "code": "invalid_host"}, status_code=400
            )
        origin = request.headers.get("origin")
        # Restrictive CORS: same-origin browser calls only, and never emit a
        # wildcard Access-Control-Allow-Origin header.
        if (
            path.startswith("/api")
            and origin
            and not origin_is_same(origin, request.headers.get("host"), request.url.scheme)
        ):
            record_audit(
                "cors_rejected",
                target=path,
                outcome="blocked",
                detail={"origin": origin, "client": client_key(request)},
            )
            return JSONResponse(
                {"error": "Cross-origin request rejected", "code": "invalid_origin"},
                status_code=403,
                headers={"Vary": "Origin"},
            )
        if path.startswith("/api"):
            allowed, retry_after = rate_limiter.allow(client_key(request))
            if not allowed:
                record_audit(
                    "rate_limited",
                    target=path,
                    outcome="blocked",
                    detail={"client": client_key(request), "retry_after": retry_after},
                )
                return JSONResponse(
                    {"error": "Too many requests", "code": "rate_limited"},
                    status_code=429,
                    headers={"Retry-After": str(max(1, int(retry_after))), "Vary": "Origin"},
                )
            if path != "/api/health" and guard.token:
                locked = auth_guard.locked_for(client_key(request))
                if locked:
                    return JSONResponse(
                        {"error": "Too many authentication failures", "code": "auth_locked"},
                        status_code=429,
                        headers={"Retry-After": str(max(1, int(locked)))},
                    )
                if not guard.authorized(request.headers.get("authorization")):
                    lock_seconds = auth_guard.record_failure(client_key(request))
                    record_audit(
                        "auth_failure",
                        target=path,
                        outcome="denied",
                        detail={"client": client_key(request)},
                    )
                    headers = {"WWW-Authenticate": "Bearer"}
                    if lock_seconds:
                        headers["Retry-After"] = str(max(1, int(lock_seconds)))
                    return JSONResponse(
                        {
                            "error": "Authentication required",
                            "code": "unauthorized" if not lock_seconds else "auth_locked",
                        },
                        status_code=401 if not lock_seconds else 429,
                        headers=headers,
                    )
                auth_guard.reset(client_key(request))
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            body = await request.body()
            if len(body) > MAX_BODY_BYTES:
                return JSONResponse(
                    {"error": "Request body is too large", "code": "body_too_large"},
                    status_code=413,
                )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Vary"] = "Origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        return response

    @app.exception_handler(UmbraError)
    async def umbra_error_handler(_request: Request, exc: UmbraError) -> Any:
        status = 400
        if isinstance(exc, SafetyError):
            status = 403
        elif isinstance(exc, StorageError):
            status = 404
        elif isinstance(exc, ConfigurationError):
            status = 500
        elif isinstance(exc, ModuleError):
            status = 502
        return JSONResponse(
            {"error": exc.message, "hint": exc.hint, "code": type(exc).__name__},
            status_code=status,
        )

    def record_job_event(job: RunJob, event: str, message: str) -> None:
        job.events.append({"at": isoformat(), "event": event, "message": message})
        if len(job.events) > 200:
            del job.events[:-200]
        if event == "providers_planned":
            with suppress(ValueError, IndexError):
                job.providers_planned += int(message.split(" ", 1)[0])
        elif event == "provider_started":
            job.current_provider = message
        elif event == "provider_completed":
            job.providers_completed += 1
            if job.current_provider == message:
                job.current_provider = None

    async def execute_job(job: RunJob, payload: RunRequest, admission_token: str) -> None:
        settings = resolved.model_copy(deep=True)
        if payload.local_only:
            settings.privacy.local_only = True
        try:
            async with run_lock:
                with database() as db:
                    outcome = await Orchestrator(settings, db).run(
                        payload.module,
                        payload.target,
                        name=payload.name,
                        profile=payload.profile,
                        providers=payload.providers,
                        active_submission_consent=payload.consent_external,
                        options=payload.options,
                        progress=lambda event, message: record_job_event(job, event, message),
                        timeout=payload.timeout,
                    )
            job.investigation_id = outcome.investigation.id
            job.status = outcome.investigation.status.value
            record_audit(
                "run_completed",
                target=f"{payload.module}:{payload.target}",
                detail={"job": job.id, "investigation": job.investigation_id},
            )
        except asyncio.CancelledError:
            job.status = "cancelled"
            job.error = "Run cancelled"
            record_audit(
                "run_cancelled",
                target=f"{payload.module}:{payload.target}",
                outcome="cancelled",
                detail={"job": job.id},
            )
            raise
        except UmbraError as exc:
            job.status = "failed"
            job.error = exc.message
            record_audit(
                "run_failed",
                target=f"{payload.module}:{payload.target}",
                outcome="error",
                detail={"job": job.id, "error": exc.message},
            )
        except Exception as exc:
            job.status = "failed"
            job.error = f"{type(exc).__name__}: investigation did not complete"
            record_audit(
                "run_failed",
                target=f"{payload.module}:{payload.target}",
                outcome="error",
                detail={"job": job.id, "error": type(exc).__name__},
            )
        finally:
            job.current_provider = None
            job.completed_at = isoformat()
            completed = [key for key, item in jobs.items() if item.completed_at]
            for key in completed[:-20]:
                jobs.pop(key, None)
            release_run(admission_token)

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "remote": guard.remote,
            "authentication_required": guard.token is not None,
        }

    @app.get("/api/detect")
    async def detect(value: str) -> dict[str, Any]:
        from umbrasint.utils.validation import detect_indicator

        return detect_indicator(value).as_dict()

    @app.get("/api/modules")
    async def modules() -> dict[str, Any]:
        available = [item for item in Orchestrator.available_modules() if item != "metadata"]
        return {
            "modules": available,
            "note": "Local file metadata is CLI-only; the web API never reads arbitrary paths.",
        }

    @app.get("/api/providers")
    async def providers() -> dict[str, Any]:
        http = HttpService(resolved.limits())
        metadata = ProviderRegistry(resolved, http).metadata()
        return {"providers": metadata}

    @app.get("/api/providers/health")
    async def providers_health() -> dict[str, Any]:
        with database() as db:
            health = db.list_provider_health()
        http = HttpService(resolved.limits())
        metadata = ProviderRegistry(resolved, http).metadata()
        return {
            "providers": [{**item, "health": health.get(item["name"])} for item in metadata],
            "note": "Health reflects the most recent local provider run, not a live probe.",
        }

    @app.get("/api/audit")
    async def audit_log(limit: int = 100, offset: int = 0) -> dict[str, Any]:
        limit = min(max(limit, 1), 500)
        offset = max(offset, 0)
        with database() as db:
            items = db.list_audit_events(limit=limit, offset=offset)
        return {"items": items, "limit": limit, "offset": offset}

    @app.get("/api/investigations")
    async def investigations(limit: int = 50, offset: int = 0) -> dict[str, Any]:
        limit = min(max(limit, 1), 200)
        offset = max(offset, 0)
        with database() as db:
            items = db.list_investigations(limit=limit, offset=offset)
        return {
            "items": [item.model_dump(mode="json") for item in items],
            "limit": limit,
            "offset": offset,
        }

    @app.get("/api/investigations/compare")
    async def investigations_compare(first: str, second: str) -> dict[str, Any]:
        with database() as db:
            first_item = db.get_investigation(first)
            second_item = db.get_investigation(second)
            result = CorrelationEngine(db).compare(first_item.id, second_item.id)
        result["first"] = first_item.model_dump(mode="json")
        result["second"] = second_item.model_dump(mode="json")
        return result

    @app.get("/api/investigations/{investigation_id}")
    async def investigation_detail(investigation_id: str) -> dict[str, Any]:
        with database() as db:
            item = db.get_investigation(investigation_id)
            counts = db.counts(item.id)
            runs = db.list_provider_runs(item.id)
            provider_counts = db.provider_evidence_counts(item.id)
        return {
            "investigation": item.model_dump(mode="json"),
            "counts": counts,
            "provider_runs": runs,
            "provider_counts": provider_counts,
            "module": item.metadata.get("module"),
        }

    @app.get("/api/investigations/{investigation_id}/summary")
    async def investigation_summary(investigation_id: str) -> dict[str, Any]:
        with database() as db:
            item = db.get_investigation(investigation_id)
            counts = db.counts(item.id)
            runs = db.list_provider_runs(item.id)
            aggregates = db.summary_aggregates(item.id)
            top_evidence = db.list_evidence(item.id, limit=6, sort="confidence")
        statuses: dict[str, int] = {}
        for run in runs:
            status = str(run.get("status") or "unknown")
            statuses[status] = statuses.get(status, 0) + 1
        completed = statuses.get("completed", 0)
        failed = [
            run for run in runs if run.get("status") in {"failed", "rate_limited", "timed_out"}
        ]
        skipped = [run for run in runs if run.get("status") == "skipped"]
        return {
            "investigation": item.model_dump(mode="json"),
            "module": item.metadata.get("module"),
            "counts": counts,
            "provider_status": statuses,
            "coverage": {
                "completed": completed,
                "total": len(runs),
                "ratio": round(completed / len(runs), 3) if runs else None,
            },
            "failed_providers": [
                {
                    "provider": run.get("provider"),
                    "status": run.get("status"),
                    "error": run.get("error"),
                }
                for run in failed
            ],
            "skipped_providers": [
                {
                    "provider": run.get("provider"),
                    "status": run.get("status"),
                    "error": run.get("error"),
                }
                for run in skipped
            ],
            "sources": aggregates["sources"],
            "entity_types": aggregates["entity_types"],
            "provider_counts": aggregates["provider_counts"],
            "issues": item.metadata.get("issues") or [],
            "limitations": item.metadata.get("limitations") or [],
            "top_evidence": [entry.model_dump(mode="json") for entry in top_evidence],
        }

    @app.get("/api/investigations/{investigation_id}/evidence")
    async def investigation_evidence(
        investigation_id: str,
        limit: int = 100,
        offset: int = 0,
        entity_type: str | None = None,
        provider: str | None = None,
        entity_id: str | None = None,
        source: str | None = None,
        verification: str | None = None,
        min_confidence: float | None = None,
        query: str | None = None,
        sort: str = "oldest",
    ) -> dict[str, Any]:
        limit = min(max(limit, 1), 500)
        offset = max(offset, 0)
        if query and len(query) > 200:
            raise ValidationError("Search query is too long")
        if sort not in {"oldest", "newest", "confidence", "type"}:
            raise ValidationError("Sort must be oldest, newest, confidence, or type")
        if min_confidence is not None and not 0.0 <= min_confidence <= 1.0:
            raise ValidationError("min_confidence must be between 0 and 1")
        with database() as db:
            item = db.get_investigation(investigation_id)
            evidence = db.list_evidence(
                item.id,
                limit=limit,
                offset=offset,
                entity_type=entity_type,
                provider=provider,
                entity_id=entity_id,
                source=source,
                verification=verification,
                min_confidence=min_confidence,
                query=query,
                sort=sort,
            )
            total = db.count_evidence(
                item.id,
                entity_type=entity_type,
                provider=provider,
                entity_id=entity_id,
                source=source,
                verification=verification,
                min_confidence=min_confidence,
                query=query,
            )
        return {
            "items": [entry.model_dump(mode="json") for entry in evidence],
            "limit": limit,
            "offset": offset,
            "total": total,
            "sort": sort,
        }

    @app.get("/api/investigations/{investigation_id}/evidence/{evidence_id}")
    async def investigation_evidence_detail(
        investigation_id: str, evidence_id: str
    ) -> dict[str, Any]:
        with database() as db:
            item = db.get_investigation(investigation_id)
            evidence = db.get_evidence(item.id, evidence_id)
        return {"item": evidence.model_dump(mode="json")}

    @app.get("/api/investigations/{investigation_id}/entities")
    async def investigation_entities(investigation_id: str, limit: int = 1000) -> dict[str, Any]:
        limit = min(max(limit, 1), 5000)
        with database() as db:
            item = db.get_investigation(investigation_id)
            entities = db.list_entities(item.id, limit=limit)
            metrics = db.entity_metrics(item.id)
        items = []
        for entry in entities:
            payload = entry.model_dump(mode="json")
            payload["evidence_count"] = metrics.get(entry.id, {}).get("evidence", 0)
            payload["relationship_count"] = metrics.get(entry.id, {}).get("relationships", 0)
            items.append(payload)
        return {"items": items}

    @app.get("/api/investigations/{investigation_id}/timeline")
    async def investigation_timeline(
        investigation_id: str,
        kind: str | None = None,
        source: str | None = None,
        provider: str | None = None,
        entity_type: str | None = None,
        query: str | None = None,
        limit: int = 2000,
    ) -> dict[str, Any]:
        limit = min(max(limit, 1), 5000)
        with database() as db:
            item = db.get_investigation(investigation_id)
            events = db.timeline(item.id, limit=limit)
        if query and len(query) > 200:
            raise ValidationError("Search query is too long")
        needle = query.casefold() if query else None
        filtered = []
        for event in events:
            detail = event.get("detail") or {}
            if kind and event["kind"] != kind:
                continue
            if source and detail.get("source") != source:
                continue
            if provider and detail.get("provider") != provider:
                continue
            if entity_type and detail.get("entity_type") != entity_type:
                continue
            if needle:
                haystack = " ".join(
                    str(value)
                    for value in (
                        event.get("title"),
                        detail.get("entity_value"),
                        detail.get("provider"),
                        detail.get("source"),
                        detail.get("body"),
                    )
                    if value
                ).casefold()
                if needle not in haystack:
                    continue
            filtered.append(event)
        return {"items": filtered, "total": len(filtered), "limit": limit}

    @app.get("/api/investigations/{investigation_id}/cross-search")
    async def investigation_cross_search(investigation_id: str) -> dict[str, Any]:
        with database() as db:
            item = db.get_investigation(investigation_id)
            return CrossSearchService(db).suggest(item.id)

    @app.get("/api/investigations/{investigation_id}/resolve")
    async def investigation_resolve(investigation_id: str, type: str, value: str) -> dict[str, Any]:
        with database() as db:
            item = db.get_investigation(investigation_id)
            return EntityResolutionService(db).resolve(item.id, type, value)

    @app.get("/api/investigations/{investigation_id}/notes")
    async def investigation_notes(investigation_id: str) -> dict[str, Any]:
        with database() as db:
            item = db.get_investigation(investigation_id)
            notes = db.list_notes(item.id)
        return {"items": notes}

    @app.post("/api/investigations/{investigation_id}/notes", status_code=201)
    async def add_investigation_note(investigation_id: str, payload: NoteRequest) -> dict[str, Any]:
        body = payload.body.strip()
        if not body:
            raise ValidationError("Note body must not be empty")
        with database() as db:
            item = db.get_investigation(investigation_id)
            note = db.add_note(item.id, body, author=payload.author)
        record_audit(
            "note_created",
            target=investigation_id,
            detail={"note_id": note["id"], "length": len(note["body"])},
        )
        return {"item": note}

    @app.delete("/api/investigations/{investigation_id}/notes/{note_id}")
    async def delete_investigation_note(investigation_id: str, note_id: str) -> dict[str, Any]:
        with database() as db:
            item = db.get_investigation(investigation_id)
            removed = db.delete_note(item.id, note_id)
        if not removed:
            raise StorageError("Note not found")
        record_audit("note_deleted", target=investigation_id, detail={"note_id": note_id})
        return {"deleted": True, "id": note_id}

    @app.get("/api/investigations/{investigation_id}/graph")
    async def investigation_graph(investigation_id: str, max_nodes: int = 2000) -> dict[str, Any]:
        max_nodes = min(max(max_nodes, 1), 10_000)
        with database() as db:
            return GraphService(db).export(investigation_id, max_nodes=max_nodes)

    @app.get("/api/investigations/{investigation_id}/report")
    async def investigation_report(investigation_id: str, format: str = "html") -> Any:
        if format not in {"json", "csv", "html", "md", "pdf"}:
            raise ValidationError("Report format must be json, csv, html, md, or pdf")
        with database() as db:
            result = ReportGenerator(db, resolved).generate(investigation_id, format)
        media = {
            "json": "application/json",
            "csv": "text/csv",
            "html": "text/html",
            "md": "text/markdown",
            "pdf": "application/pdf",
        }
        return FileResponse(
            result["path"],
            media_type=media[format],
            filename=Path(result["path"]).name,
        )

    @app.post("/api/runs", status_code=202)
    async def create_run(payload: RunRequest) -> Any:
        if payload.module == "metadata":
            raise SafetyError(
                "The web API does not read local files",
                hint="Use the CLI metadata command on a file you explicitly choose.",
            )
        token = admit_run()
        if token is None:
            return JSONResponse(
                {"error": "Another investigation is running", "code": "busy"},
                status_code=409,
            )
        job = RunJob(
            id=f"run_{uuid4().hex}",
            module=payload.module,
            target=payload.target,
        )
        jobs[job.id] = job
        try:
            task = asyncio.create_task(execute_job(job, payload, token))
        except Exception:
            jobs.pop(job.id, None)
            release_run(token)
            raise
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        task.add_done_callback(lambda _task: release_run(token))
        return JSONResponse(job.as_dict(), status_code=202)

    @app.get("/api/runs/{run_id}")
    async def run_status(run_id: str) -> Any:
        job = jobs.get(run_id)
        if job is None:
            raise StorageError("Run not found")
        return job.as_dict()

    @app.post("/api/investigations", status_code=201)
    async def run_investigation(payload: RunRequest) -> Any:
        if payload.module == "metadata":
            raise SafetyError(
                "The web API does not read local files",
                hint="Use the CLI metadata command on a file you explicitly choose.",
            )
        token = admit_run()
        if token is None:
            return JSONResponse(
                {"error": "Another investigation is running", "code": "busy"},
                status_code=409,
            )
        try:
            settings = resolved.model_copy(deep=True)
            if payload.local_only:
                settings.privacy.local_only = True
            async with run_lock:
                with database() as db:
                    outcome = await Orchestrator(settings, db).run(
                        payload.module,
                        payload.target,
                        name=payload.name,
                        profile=payload.profile,
                        providers=payload.providers,
                        active_submission_consent=payload.consent_external,
                        options=payload.options,
                        timeout=payload.timeout,
                    )
            return outcome.as_dict()
        finally:
            release_run(token)

    @app.get("/", response_class=HTMLResponse)
    async def index() -> Any:
        page = STATIC_DIR / "index.html"
        return HTMLResponse(page.read_text(encoding="utf-8"))

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app
