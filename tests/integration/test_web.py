import asyncio
import logging
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from umbrasint.core.exceptions import SafetyError
from umbrasint.core.models import (
    InvestigationStatus,
    ProviderRun,
    Relationship,
)
from umbrasint.core.settings import Settings
from umbrasint.evidence import EvidenceFactory
from umbrasint.storage import Database
from umbrasint.utils.time import utcnow
from umbrasint.web.app import create_app
from umbrasint.web.security import WebGuard, normalize_host, validate_binding


def build_settings(tmp_path: Path) -> Settings:
    settings = Settings()
    settings.storage.database = str(tmp_path / "web.db")
    settings.privacy.local_only = True
    return settings


def seed(settings: Settings) -> str:
    with Database(settings.database_path) as database:
        investigation = database.create_investigation(
            "Web fixture", "domain", "example.com", "lite"
        )
        database.update_investigation(
            investigation.id,
            InvestigationStatus.COMPLETED,
            metadata={
                "module": "domain",
                "issues": [],
                "limitations": ["fixture limitation"],
                "relationships_created": 1,
            },
        )
        primary = database.add_evidence(
            EvidenceFactory().observed(
                entity_type="domain",
                entity_value="example.com",
                data_type="web_fixture",
                value={"safe": "<script>alert(1)</script>"},
                source="fixture",
                provider="test",
            ),
            investigation.id,
        )
        secondary = database.add_evidence(
            EvidenceFactory().external(
                entity_type="ip",
                entity_value="192.0.2.10",
                data_type="fixture_resolution",
                value={"address": "192.0.2.10"},
                source="fixture-external",
                provider="fixture-provider",
            ),
            investigation.id,
        )
        assert primary.entity_id and secondary.entity_id
        database.add_relationship(
            Relationship(
                investigation_id=investigation.id,
                source_entity_id=primary.entity_id,
                target_entity_id=secondary.entity_id,
                relationship_type="fixture_edge",
                evidence_id=primary.id,
                confidence=0.7,
            ),
            investigation.id,
        )
        database.add_provider_run(
            investigation.id,
            ProviderRun(
                provider="test",
                target="example.com",
                status="completed",
                completed_at=utcnow(),
                request_count=1,
            ),
        )
        return investigation.id


def test_binding_defaults_to_loopback_and_rejects_public(monkeypatch: pytest.MonkeyPatch) -> None:
    assert validate_binding("localhost", allow_remote=False) == "localhost"
    assert normalize_host("[::1]:8787") == "::1"
    with pytest.raises(SafetyError):
        validate_binding("0.0.0.0", allow_remote=False)
    guard = WebGuard(host="0.0.0.0", allow_remote=True)
    assert guard.remote is True
    assert guard.token
    assert guard.authorized(f"Bearer {guard.token}")
    assert not guard.authorized("Bearer wrong")
    assert guard.host_allowed("192.168.1.20:8787")
    assert WebGuard(host="::1").public_base(8787) == "http://[::1]:8787/"


def test_api_requires_token_when_configured(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    seed(settings)
    app = create_app(
        settings, host="127.0.0.1", token="correct-token", allowed_hosts={"testserver"}
    )
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/investigations").status_code == 401
        authorized = client.get(
            "/api/investigations", headers={"Authorization": "Bearer correct-token"}
        )
        assert authorized.status_code == 200
        assert authorized.json()["items"][0]["target_value"] == "example.com"


def test_host_and_origin_guards(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    app = create_app(settings, allowed_hosts={"testserver"})
    with TestClient(app) as client:
        assert (
            client.get("/api/investigations", headers={"host": "evil.example"}).status_code == 400
        )
        response = client.post(
            "/api/investigations",
            json={"module": "domain", "target": "example.com"},
            headers={"origin": "https://evil.example"},
        )
        assert response.status_code == 403
        different_port = client.post(
            "/api/investigations",
            json={"module": "domain", "target": "example.com"},
            headers={"origin": "http://testserver:9999"},
        )
        assert different_port.status_code == 403
        assert different_port.json()["code"] == "invalid_origin"


def test_origin_comparison_uses_scheme_host_and_effective_port() -> None:
    from umbrasint.web.security import origin_is_same

    assert origin_is_same("http://example.com", "example.com", "http") is True
    assert origin_is_same("http://example.com:80", "example.com", "http") is True
    assert origin_is_same("https://example.com", "example.com", "https") is True
    assert origin_is_same("https://example.com:443", "example.com:443", "https") is True
    assert origin_is_same("http://example.com:8080", "example.com", "http") is False
    assert origin_is_same("https://example.com", "example.com", "http") is False
    assert origin_is_same("http://evil.example", "example.com", "http") is False
    assert origin_is_same("null", "example.com", "http") is False
    assert origin_is_same(None, "example.com", "http") is True


def test_local_file_module_is_not_available_over_web(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    app = create_app(settings, allowed_hosts={"testserver"})
    with TestClient(app) as client:
        response = client.post(
            "/api/investigations",
            json={"module": "metadata", "target": "/etc/passwd"},
        )
        assert response.status_code == 403
        assert "does not read local files" in response.json()["error"]


def test_oversized_request_body_is_rejected(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    app = create_app(settings, allowed_hosts={"testserver"})
    with TestClient(app) as client:
        response = client.post(
            "/api/investigations",
            json={"module": "domain", "target": "example.com", "options": {"x": "a" * 70_000}},
        )
        assert response.status_code == 413
        assert response.json()["code"] == "body_too_large"


def test_evidence_graph_report_and_security_headers(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    investigation_id = seed(settings)
    app = create_app(settings, allowed_hosts={"testserver"})
    with TestClient(app) as client:
        evidence = client.get(f"/api/investigations/{investigation_id}/evidence").json()
        stored_values = [item["value"] for item in evidence["items"]]
        assert any(value.get("safe", "").startswith("<script>") for value in stored_values)
        graph = client.get(f"/api/investigations/{investigation_id}/graph").json()
        assert graph["schema"] == "umbrasint.graph.v1"
        assert all(edge["evidence_id"] for edge in graph["edges"])

        report = client.get(f"/api/investigations/{investigation_id}/report?format=html")
        assert report.status_code == 200
        assert "&lt;script&gt;" in report.text
        assert "Content-Security-Policy" in report.headers
        assert report.headers["X-Frame-Options"] == "DENY"

        index = client.get("/")
        assert index.status_code == 200
        assert "/static/app.js" in index.text
        assert "/static/logo.svg" in index.text
        assert 'type="module"' in index.text
        assert 'id="run-modules"' in index.text
        assert 'data-tab="timeline"' in index.text
        assert 'data-tab="notes"' in index.text
        assert 'data-tab="pivots"' in index.text
        assert 'id="notes-list"' in index.text
        assert 'id="timeline-list"' in index.text
        assert 'id="pivots-list"' in index.text
        assert "onclick=" not in index.text
        assert "style=" not in index.text
        for asset in (
            "core.js",
            "investigations.js",
            "detail.js",
            "graph.js",
            "tabs.js",
            "app.css",
        ):
            response = client.get(f"/static/{asset}")
            assert response.status_code == 200
            assert response.content
        css = client.get("/static/app.css").text
        assert ".timeline-row" in css
        assert ".note-item" in css
        logo = client.get("/static/logo.svg")
        assert logo.status_code == 200
        assert "svg" in logo.headers["content-type"]


def test_summary_evidence_filters_and_entity_metrics(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    investigation_id = seed(settings)
    app = create_app(settings, allowed_hosts={"testserver"})
    with TestClient(app) as client:
        detail = client.get(f"/api/investigations/{investigation_id}").json()
        assert detail["module"] == "domain"
        assert detail["provider_counts"]["fixture-provider"] == 1

        summary = client.get(f"/api/investigations/{investigation_id}/summary").json()
        assert summary["module"] == "domain"
        assert summary["coverage"]["completed"] == 1
        assert summary["coverage"]["total"] == 1
        assert summary["limitations"] == ["fixture limitation"]
        assert summary["provider_counts"]["test"] == 1
        assert summary["top_evidence"][0]["confidence"] >= summary["top_evidence"][-1]["confidence"]

        filtered = client.get(
            f"/api/investigations/{investigation_id}/evidence",
            params={"provider": "fixture-provider", "sort": "confidence"},
        ).json()
        assert filtered["total"] == 1
        assert filtered["items"][0]["provider"] == "fixture-provider"

        evidence_id = filtered["items"][0]["id"]
        one = client.get(f"/api/investigations/{investigation_id}/evidence/{evidence_id}").json()
        assert one["item"]["id"] == evidence_id

        entities = client.get(f"/api/investigations/{investigation_id}/entities").json()
        by_value = {item["value"]: item for item in entities["items"]}
        assert by_value["example.com"]["relationship_count"] == 1
        assert by_value["example.com"]["evidence_count"] == 1

        graph = client.get(f"/api/investigations/{investigation_id}/graph").json()
        assert graph["edges"][0]["relationship"] == "fixture_edge"
        assert graph["edges"][0]["evidence_id"]


def test_run_endpoint_uses_shared_orchestrator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = build_settings(tmp_path)
    app = create_app(settings, allowed_hosts={"testserver"})

    class FakeResult:
        def as_dict(self):
            return {
                "investigation": {
                    "id": "00000000-0000-0000-0000-000000000000",
                    "status": "completed",
                },
                "module": "domain",
                "evidence": [],
                "issues": [],
                "provider_runs": [],
                "limitations": [],
                "counts": {"evidence": 0, "entities": 0, "relationships": 0},
            }

    captured = {}

    async def fake_run(self, module, target, **kwargs):
        captured.update({"module": module, "target": target, **kwargs})
        return FakeResult()

    monkeypatch.setattr("umbrasint.web.app.Orchestrator.run", fake_run)
    with TestClient(app) as client:
        response = client.post(
            "/api/investigations",
            json={
                "module": "domain",
                "target": "example.com",
                "local_only": True,
                "consent_external": True,
            },
        )
        assert response.status_code == 201
        assert captured["module"] == "domain"
        assert captured["target"] == "example.com"
        assert captured["active_submission_consent"] is True


async def test_concurrent_run_admission_allows_exactly_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = build_settings(tmp_path)
    app = create_app(settings, allowed_hosts={"testserver"})
    started = asyncio.Event()
    release = asyncio.Event()

    class FakeResult:
        def as_dict(self):
            return {
                "investigation": {
                    "id": "00000000-0000-0000-0000-000000000000",
                    "status": "completed",
                },
                "module": "domain",
                "evidence": [],
                "issues": [],
                "provider_runs": [],
                "limitations": [],
                "counts": {"evidence": 0, "entities": 0, "relationships": 0},
            }

    async def slow_run(self, module, target, **kwargs):
        started.set()
        await release.wait()
        return FakeResult()

    monkeypatch.setattr("umbrasint.web.app.Orchestrator.run", slow_run)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        first = asyncio.create_task(
            client.post("/api/runs", json={"module": "domain", "target": "example.com"})
        )
        await asyncio.wait_for(started.wait(), timeout=5)
        second = await client.post("/api/runs", json={"module": "domain", "target": "example.com"})
        assert second.status_code == 409
        assert second.json()["code"] == "busy"
        release.set()
        first_response = await asyncio.wait_for(first, timeout=5)
        assert first_response.status_code == 202
        # The slot is released once the background task finishes, so a later
        # request is admitted again.
        deadline = asyncio.get_running_loop().time() + 5
        while True:
            third = await client.post(
                "/api/runs", json={"module": "domain", "target": "example.com"}
            )
            if third.status_code == 202:
                break
            assert third.status_code == 409
            if asyncio.get_running_loop().time() > deadline:
                raise AssertionError("run slot was never released")
            await asyncio.sleep(0.01)


async def test_run_slot_is_released_after_a_failed_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = build_settings(tmp_path)
    app = create_app(settings, allowed_hosts={"testserver"})

    async def failing_run(self, module, target, **kwargs):
        raise RuntimeError("fixture failure")

    monkeypatch.setattr("umbrasint.web.app.Orchestrator.run", failing_run)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        first = await client.post("/api/runs", json={"module": "domain", "target": "example.com"})
        assert first.status_code == 202
        run_id = first.json()["id"]
        deadline = asyncio.get_running_loop().time() + 5
        while True:
            status = (await client.get(f"/api/runs/{run_id}")).json()
            if status["status"] != "running":
                break
            if asyncio.get_running_loop().time() > deadline:
                raise AssertionError("failed run never completed")
            await asyncio.sleep(0.01)
        assert status["status"] == "failed"
        second = await client.post("/api/runs", json={"module": "domain", "target": "example.com"})
        assert second.status_code == 202


def test_detect_endpoint_and_report_markdown_pdf(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    investigation_id = seed(settings)
    app = create_app(settings, allowed_hosts={"testserver"})
    with TestClient(app) as client:
        detection = client.get("/api/detect", params={"value": "Analyst@Example.COM"})
        assert detection.status_code == 200
        assert detection.json()["module"] == "email"
        assert detection.json()["value"] == "Analyst@example.com"

        phone = client.get("/api/detect", params={"value": "+1 (415) 555-0100"})
        assert phone.status_code == 200
        assert phone.json()["module"] == "phone"

        invalid = client.get("/api/detect", params={"value": "!!!"})
        assert invalid.status_code == 400

        markdown = client.get(f"/api/investigations/{investigation_id}/report?format=md")
        assert markdown.status_code == 200
        assert markdown.headers["content-type"].startswith("text/markdown")
        assert markdown.text.startswith("# UMBRASINT investigation report")

        pdf = client.get(f"/api/investigations/{investigation_id}/report?format=pdf")
        assert pdf.status_code == 200
        assert pdf.headers["content-type"].startswith("application/pdf")
        assert pdf.content.startswith(b"%PDF-1.4")

        unsupported = client.get(f"/api/investigations/{investigation_id}/report?format=exe")
        assert unsupported.status_code == 400


def test_run_job_endpoint_reports_provider_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    settings = build_settings(tmp_path)
    app = create_app(settings, allowed_hosts={"testserver"})

    class FakeInvestigation:
        id = "00000000-0000-0000-0000-000000000001"
        status = InvestigationStatus.COMPLETED

    class FakeResult:
        investigation = FakeInvestigation()

    async def fake_run(self, module, target, **kwargs):
        progress = kwargs["progress"]
        progress("providers_planned", "2 providers queued")
        progress("provider_started", "alpha")
        progress("provider_completed", "alpha")
        progress("provider_started", "beta")
        progress("provider_completed", "beta")
        return FakeResult()

    monkeypatch.setattr("umbrasint.web.app.Orchestrator.run", fake_run)
    with TestClient(app) as client:
        created = client.post(
            "/api/runs",
            json={"module": "domain", "target": "example.com", "local_only": True},
        )
        assert created.status_code == 202
        job = created.json()
        assert job["status"] == "running"
        assert job["id"].startswith("run_")

        payload = job
        for _ in range(100):
            payload = client.get(f"/api/runs/{job['id']}").json()
            if payload["status"] != "running":
                break
            time.sleep(0.01)
        assert payload["status"] == "completed"
        assert payload["investigation_id"] == FakeInvestigation.id
        assert payload["providers_planned"] == 2
        assert payload["providers_completed"] == 2
        assert payload["current_provider"] is None
        assert any(item["event"] == "provider_started" for item in payload["events"])

        missing = client.get("/api/runs/run_missing")
        assert missing.status_code == 404


def test_notes_timeline_cross_search_resolve_and_compare(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    investigation_id = seed(settings)
    with Database(settings.database_path) as database:
        other = database.create_investigation("Second", "domain", "example.org", "lite")
        database.update_investigation(
            other.id, InvestigationStatus.COMPLETED, metadata={"module": "domain"}
        )
    app = create_app(settings, allowed_hosts={"testserver"})
    with TestClient(app) as client:
        created = client.post(
            f"/api/investigations/{investigation_id}/notes",
            json={"body": "Follow the registrar trail.", "author": "analyst"},
        )
        assert created.status_code == 201
        note = created.json()["item"]
        assert note["body"] == "Follow the registrar trail."
        assert note["author"] == "analyst"

        blank = client.post(
            f"/api/investigations/{investigation_id}/notes",
            json={"body": "   ", "author": "analyst"},
        )
        assert blank.status_code == 400
        assert "must not be empty" in blank.json()["error"]

        notes = client.get(f"/api/investigations/{investigation_id}/notes").json()
        assert [item["id"] for item in notes["items"]] == [note["id"]]

        timeline = client.get(f"/api/investigations/{investigation_id}/timeline").json()
        assert timeline["total"] >= 1
        assert {event["kind"] for event in timeline["items"]} >= {"case", "evidence"}
        assert all(event["at"] for event in timeline["items"])

        evidence_only = client.get(
            f"/api/investigations/{investigation_id}/timeline", params={"kind": "evidence"}
        ).json()
        assert evidence_only["items"]
        assert {event["kind"] for event in evidence_only["items"]} == {"evidence"}

        search = client.get(
            f"/api/investigations/{investigation_id}/timeline", params={"query": "192.0.2.10"}
        ).json()
        assert search["total"] >= 1

        cross = client.get(f"/api/investigations/{investigation_id}/cross-search").json()
        assert cross["suggestions"]
        assert all(item["module"] and item["reason"] for item in cross["suggestions"])

        resolution = client.get(
            f"/api/investigations/{investigation_id}/resolve",
            params={"type": "domain", "value": "EXAMPLE.COM"},
        ).json()
        assert resolution["counts"]["exact"] == 1
        assert resolution["query"]["normalized"] == "example.com"

        comparison = client.get(
            "/api/investigations/compare",
            params={"first": investigation_id, "second": other.id},
        ).json()
        assert comparison["first"]["id"] == investigation_id
        assert comparison["second"]["id"] == other.id
        assert comparison["common_count"] == 0
        assert comparison["only_first"]

        removed = client.delete(f"/api/investigations/{investigation_id}/notes/{note['id']}")
        assert removed.status_code == 200
        assert removed.json()["deleted"] is True
        assert client.get(f"/api/investigations/{investigation_id}/notes").json()["items"] == []
        missing = client.delete(f"/api/investigations/{investigation_id}/notes/missing")
        assert missing.status_code == 404

        audit = client.get("/api/audit").json()
        actions = {item["action"] for item in audit["items"]}
        assert {"note_created", "note_deleted"} <= actions


def test_audit_write_failure_is_logged_without_sensitive_detail(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = build_settings(tmp_path)
    investigation_id = seed(settings)
    app = create_app(settings, allowed_hosts={"testserver"})

    def fail_audit(self: Database, action: str, **kwargs: object) -> None:
        raise RuntimeError("simulated disk failure")

    monkeypatch.setattr(Database, "add_audit_event", fail_audit)
    with caplog.at_level(logging.WARNING, logger="umbrasint.web.app"), TestClient(app) as client:
        created = client.post(
            f"/api/investigations/{investigation_id}/notes",
            json={"body": "sensitive analyst note", "author": "analyst"},
        )
        assert created.status_code == 201

    messages = [record.getMessage() for record in caplog.records]
    assert any("audit log write failed" in message for message in messages)
    assert all("sensitive analyst note" not in message for message in messages)
    assert all("analyst" not in message for message in messages)


def test_provider_health_reports_last_local_run(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    investigation_id = seed(settings)
    with Database(settings.database_path) as database:
        database.add_provider_run(
            investigation_id,
            ProviderRun(
                provider="crtsh",
                target="example.com",
                status="completed",
                completed_at=utcnow(),
                request_count=1,
            ),
        )
    app = create_app(settings, allowed_hosts={"testserver"})
    with TestClient(app) as client:
        payload = client.get("/api/providers/health").json()
        assert "not a live probe" in payload["note"]
        by_name = {item["name"]: item for item in payload["providers"]}
        assert by_name["crtsh"]["health"]["last_status"] == "completed"
        assert by_name["crtsh"]["health"]["consecutive_failures"] == 0
        assert by_name["nvd"]["health"] is None


def test_same_origin_cors_is_allowed_without_wildcard(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    seed(settings)
    app = create_app(settings, allowed_hosts={"testserver"})
    with TestClient(app) as client:
        response = client.get("/api/investigations", headers={"origin": "http://testserver"})
        assert response.status_code == 200
        assert response.headers["vary"] == "Origin"
        assert "access-control-allow-origin" not in response.headers


def test_repeated_auth_failures_lock_the_client(tmp_path: Path) -> None:
    settings = build_settings(tmp_path)
    app = create_app(settings, token="correct-token", allowed_hosts={"testserver"})
    with TestClient(app) as client:
        statuses = [
            client.get("/api/investigations", headers={"Authorization": "Bearer wrong"}).status_code
            for _ in range(5)
        ]
        assert statuses == [401, 401, 401, 401, 429]
        blocked = client.get(
            "/api/investigations", headers={"Authorization": "Bearer correct-token"}
        )
        assert blocked.status_code == 429
        assert blocked.json()["code"] == "auth_locked"
        assert int(blocked.headers["Retry-After"]) > 0

        audit = client.get("/api/audit", headers={"Authorization": "Bearer correct-token"})
        # Still locked, so even a valid token cannot read the audit yet.
        assert audit.status_code == 429
