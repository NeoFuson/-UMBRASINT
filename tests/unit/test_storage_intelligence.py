import sqlite3
from pathlib import Path

import pytest

from umbrasint.core.models import (
    InvestigationStatus,
    ProviderRun,
    Relationship,
)
from umbrasint.evidence import EvidenceFactory
from umbrasint.intelligence.cross_search import CrossSearchService
from umbrasint.intelligence.entity_resolution import EntityResolutionService
from umbrasint.modules.graph.service import GraphService
from umbrasint.storage import Database
from umbrasint.utils.time import utcnow


def _seed(path: Path) -> tuple[Database, str, str]:
    database = Database(path)
    investigation = database.create_investigation("Intel", "domain", "example.com", "lite")
    database.update_investigation(
        investigation.id, InvestigationStatus.COMPLETED, metadata={"module": "domain"}
    )
    domain_evidence = database.add_evidence(
        EvidenceFactory().observed(
            entity_type="domain",
            entity_value="example.com",
            data_type="dns_record",
            value={"type": "A", "value": "93.184.216.34"},
            source="fixture",
            provider="system_dns",
        ),
        investigation.id,
    )
    ip = database.ensure_entity(investigation.id, "ip", "93.184.216.34")
    database.add_relationship(
        Relationship(
            source_entity_id=domain_evidence.entity_id,
            target_entity_id=ip.id,
            relationship_type="resolves_to",
            evidence_id=domain_evidence.id,
            confidence=0.95,
        ),
        investigation.id,
    )
    return database, investigation.id, domain_evidence.id


def test_evidence_deduplication_preserves_original_and_references(tmp_path: Path) -> None:
    database, investigation_id, first_id = _seed(tmp_path / "dedup.db")
    with database:
        duplicate = database.add_evidence(
            EvidenceFactory().observed(
                entity_type="domain",
                entity_value="example.com",
                data_type="dns_record",
                value={"type": "A", "value": "93.184.216.34"},
                source="second_source",
                provider="system_dns",
            ),
            investigation_id,
        )
        assert duplicate.id == first_id
        stored = database.get_evidence(investigation_id, first_id)
        assert stored.metadata["duplicate_count"] == 2
        assert stored.metadata["duplicate_refs"][0]["source"] == "second_source"
        assert database.count_evidence(investigation_id) == 1


def test_notes_audit_provider_health_and_timeline(tmp_path: Path) -> None:
    database, investigation_id, _ = _seed(tmp_path / "ops.db")
    with database:
        note = database.add_note(investigation_id, "Check the registrar next.")
        assert database.list_notes(investigation_id)[0]["body"].startswith("Check")
        assert database.delete_note(investigation_id, note["id"]) is True
        assert database.list_notes(investigation_id) == []

        database.add_audit_event("run_completed", target="domain:example.com")
        events = database.list_audit_events()
        assert events[0]["action"] == "run_completed"

        database.add_provider_run(
            investigation_id,
            ProviderRun(
                provider="fixture",
                target="domain:example.com",
                status="completed",
                completed_at=utcnow(),
                request_count=2,
            ),
        )
        database.add_provider_run(
            investigation_id,
            ProviderRun(
                provider="fixture",
                target="domain:example.com",
                status="failed",
                completed_at=utcnow(),
                error="upstream 503",
            ),
        )
        health = database.list_provider_health()["fixture"]
        assert health["last_status"] == "failed"
        assert health["consecutive_failures"] == 1
        assert health["last_success_at"]
        assert health["last_error"] == "upstream 503"

        timeline = database.timeline(investigation_id)
        kinds = {event["kind"] for event in timeline}
        assert {"case", "evidence", "provider"} <= kinds


def test_schema_v1_migrates_additively(tmp_path: Path) -> None:
    path = tmp_path / "legacy.db"
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE investigations (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, target_type TEXT NOT NULL,
            target_value TEXT NOT NULL, status TEXT NOT NULL, profile TEXT NOT NULL,
            created_at TEXT NOT NULL, started_at TEXT, completed_at TEXT, error TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE evidence (
            id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, entity_id TEXT,
            entity_type TEXT NOT NULL, entity_value TEXT NOT NULL, data_type TEXT NOT NULL,
            value_json TEXT NOT NULL, source TEXT NOT NULL, source_url TEXT,
            provider TEXT NOT NULL, collected_at TEXT NOT NULL, confidence REAL NOT NULL,
            verification_status TEXT NOT NULL, data_origin TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        INSERT INTO investigations
            (id,name,target_type,target_value,status,profile,created_at,metadata_json)
        VALUES ('legacy','Legacy','domain','example.com','completed','lite','2026-01-01','{}');
        INSERT INTO evidence
            (id,investigation_id,entity_type,entity_value,data_type,value_json,source,
             provider,collected_at,confidence,verification_status,data_origin,metadata_json)
        VALUES ('e1','legacy','domain','example.com','fixture','{}','fixture','fixture',
                '2026-01-01',0.9,'observed','observed','{}');
        PRAGMA user_version = 1;
        """
    )
    connection.commit()
    connection.close()

    with Database(path) as database:
        columns = {row[1] for row in database.connect().execute("PRAGMA table_info(evidence)")}
        assert "fingerprint" in columns
        tables = {
            row[0]
            for row in database.connect().execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert {"notes", "audit_log", "provider_health"} <= tables
        assert database.get_investigation("legacy").name == "Legacy"
        assert database.count_evidence("legacy") == 1


def test_cross_search_and_entity_resolution(tmp_path: Path) -> None:
    database, investigation_id, _ = _seed(tmp_path / "intel.db")
    with database:
        suggestions = CrossSearchService(database).suggest(investigation_id)
        modules = {item["module"] for item in suggestions["suggestions"]}
        assert {"subdomain", "certificate", "ip"} <= modules
        assert all(item["reason"] for item in suggestions["suggestions"])

        resolution = EntityResolutionService(database).resolve(
            investigation_id, "domain", "Example.COM"
        )
        assert resolution["counts"]["exact"] == 1
        assert resolution["related"][0]["relation_class"] == "confirmed"
        assert resolution["query"]["normalized"] == "example.com"

        graph = GraphService(database).export(investigation_id)
        assert graph["edges"][0]["relation_class"] == "confirmed"


def _create_full_v1_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE investigations (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, target_type TEXT NOT NULL,
            target_value TEXT NOT NULL, status TEXT NOT NULL, profile TEXT NOT NULL,
            created_at TEXT NOT NULL, started_at TEXT, completed_at TEXT, error TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE entities (
            id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, type TEXT NOT NULL,
            value TEXT NOT NULL, normalized_value TEXT NOT NULL,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            UNIQUE(investigation_id, type, normalized_value)
        );
        CREATE TABLE evidence (
            id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, entity_id TEXT,
            entity_type TEXT NOT NULL, entity_value TEXT NOT NULL,
            data_type TEXT NOT NULL, value_json TEXT NOT NULL,
            source TEXT NOT NULL, source_url TEXT, provider TEXT NOT NULL,
            collected_at TEXT NOT NULL, confidence REAL NOT NULL,
            verification_status TEXT NOT NULL, data_origin TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE relationships (
            id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL,
            source_entity_id TEXT NOT NULL, target_entity_id TEXT NOT NULL,
            relationship_type TEXT NOT NULL, evidence_id TEXT NOT NULL,
            confidence REAL NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE provider_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id TEXT NOT NULL,
            provider TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL,
            started_at TEXT NOT NULL, completed_at TEXT, error TEXT,
            request_count INTEGER NOT NULL DEFAULT 0,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE cache (
            key TEXT PRIMARY KEY, response_json TEXT NOT NULL,
            expires_at INTEGER NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE reports (
            id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL,
            format TEXT NOT NULL, path TEXT NOT NULL, created_at TEXT NOT NULL
        );
        INSERT INTO investigations
            (id,name,target_type,target_value,status,profile,created_at,started_at,
             completed_at,error,metadata_json)
        VALUES ('legacy','Legacy','domain','example.com','completed','lite',
                '2026-01-01T00:00:00+00:00','2026-01-01T00:01:00+00:00',
                '2026-01-01T00:02:00+00:00',NULL,'{}');
        INSERT INTO entities
            (id,investigation_id,type,value,normalized_value,first_seen,last_seen,metadata_json)
        VALUES
            ('ent1','legacy','domain','example.com','example.com',
             '2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00','{}'),
            ('ent2','legacy','ip','192.0.2.1','192.0.2.1',
             '2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00','{}');
        INSERT INTO evidence
            (id,investigation_id,entity_id,entity_type,entity_value,data_type,value_json,
             source,source_url,provider,collected_at,confidence,verification_status,
             data_origin,metadata_json)
        VALUES ('e1','legacy','ent1','domain','example.com','dns_record',
                '{"type":"A","value":"192.0.2.1"}','fixture',NULL,'fixture',
                '2026-01-01T00:00:00+00:00',0.9,'observed','observed','{}');
        INSERT INTO relationships
            (id,investigation_id,source_entity_id,target_entity_id,relationship_type,
             evidence_id,confidence,created_at)
        VALUES ('r1','legacy','ent1','ent2','resolves_to','e1',0.9,
                '2026-01-01T00:00:00+00:00');
        PRAGMA user_version = 1;
        """
    )
    connection.commit()
    connection.close()


def test_v1_migration_backfills_fingerprints_and_deduplicates(tmp_path: Path) -> None:
    path = tmp_path / "legacy-full.db"
    _create_full_v1_database(path)

    with Database(path) as database:
        version = database.connect().execute("PRAGMA user_version").fetchone()[0]
        assert version == 3
        fingerprint = (
            database.connect()
            .execute("SELECT fingerprint FROM evidence WHERE id='e1'")
            .fetchone()[0]
        )
        assert isinstance(fingerprint, str)
        assert len(fingerprint) == 64
        assert database.count_evidence("legacy") == 1
        stored = database.get_evidence("legacy", "e1")
        assert stored.collected_at.isoformat().startswith("2026-01-01")
        assert len(database.list_relationships("legacy")) == 1

        duplicate = database.add_evidence(
            EvidenceFactory().observed(
                entity_type="domain",
                entity_value="example.com",
                data_type="dns_record",
                value={"type": "A", "value": "192.0.2.1"},
                source="second_source",
                provider="fixture",
            ),
            "legacy",
        )
        assert duplicate.id == "e1"
        assert database.count_evidence("legacy") == 1
        assert duplicate.metadata["duplicate_count"] == 2

    with Database(path) as database:
        fingerprint_after = (
            database.connect()
            .execute("SELECT fingerprint FROM evidence WHERE id='e1'")
            .fetchone()[0]
        )
        assert fingerprint_after == fingerprint
        again = database.add_evidence(
            EvidenceFactory().observed(
                entity_type="domain",
                entity_value="example.com",
                data_type="dns_record",
                value={"type": "A", "value": "192.0.2.1"},
                source="third_source",
                provider="fixture",
            ),
            "legacy",
        )
        assert again.id == "e1"
        assert database.count_evidence("legacy") == 1
        assert again.metadata["duplicate_count"] == 3


def test_v1_migration_preserves_malformed_evidence(tmp_path: Path) -> None:
    path = tmp_path / "legacy-malformed.db"
    _create_full_v1_database(path)
    connection = sqlite3.connect(path)
    connection.execute(
        """INSERT INTO evidence
        (id,investigation_id,entity_id,entity_type,entity_value,data_type,value_json,
         source,source_url,provider,collected_at,confidence,verification_status,
         data_origin,metadata_json)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            "e2",
            "legacy",
            None,
            "ip",
            "not-an-ip",
            "dns_record",
            '{"x": 1}',
            "fixture",
            None,
            "fixture",
            "2026-01-02T00:00:00+00:00",
            0.9,
            "observed",
            "observed",
            "{}",
        ),
    )
    connection.commit()
    connection.close()

    with Database(path) as database:
        assert database.connect().execute("PRAGMA user_version").fetchone()[0] == 3
        assert database.count_evidence("legacy") == 2
        valid = (
            database.connect()
            .execute("SELECT fingerprint FROM evidence WHERE id='e1'")
            .fetchone()[0]
        )
        malformed = (
            database.connect()
            .execute("SELECT fingerprint, entity_value, collected_at FROM evidence WHERE id='e2'")
            .fetchone()
        )
        assert isinstance(valid, str)
        assert len(valid) == 64
        assert malformed["fingerprint"] is None
        assert malformed["entity_value"] == "not-an-ip"
        assert malformed["collected_at"].startswith("2026-01-02")
        assert len(database.list_relationships("legacy")) == 1

    # Reopening is idempotent: the malformed row is kept and the backfill is skipped.
    with Database(path) as database:
        assert database.connect().execute("PRAGMA user_version").fetchone()[0] == 3
        assert database.count_evidence("legacy") == 2
        assert (
            database.connect()
            .execute("SELECT fingerprint FROM evidence WHERE id='e2'")
            .fetchone()[0]
            is None
        )


def test_audit_log_is_append_only(tmp_path: Path) -> None:
    with Database(tmp_path / "audit.db") as database:
        database.add_audit_event("run_completed", target="domain:example.com")
        with pytest.raises(sqlite3.IntegrityError):
            database.connect().execute("UPDATE audit_log SET action='changed'")
        with pytest.raises(sqlite3.IntegrityError):
            database.connect().execute("DELETE FROM audit_log")
        assert database.list_audit_events()[0]["action"] == "run_completed"
