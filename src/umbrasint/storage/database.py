"""Versioned SQLite persistence; no external database service is required."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from umbrasint.core.exceptions import StorageError, UmbraError
from umbrasint.core.models import (
    Entity,
    Evidence,
    Investigation,
    InvestigationStatus,
    ProviderRun,
    Relationship,
)
from umbrasint.utils.text import json_dumps
from umbrasint.utils.time import isoformat
from umbrasint.utils.validation import normalize_entity

SCHEMA_VERSION = 3
SCHEMA = """
CREATE TABLE investigations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_value TEXT NOT NULL,
    status TEXT NOT NULL,
    profile TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    error TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE entities (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(investigation_id, type, normalized_value)
);
CREATE TABLE evidence (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    entity_id TEXT REFERENCES entities(id) ON DELETE SET NULL,
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    data_type TEXT NOT NULL,
    value_json TEXT NOT NULL,
    source TEXT NOT NULL,
    source_url TEXT,
    provider TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    confidence REAL NOT NULL CHECK(confidence >= 0 AND confidence <= 1),
    verification_status TEXT NOT NULL,
    data_origin TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    fingerprint TEXT
);
CREATE TABLE relationships (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    source_entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    target_entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relationship_type TEXT NOT NULL,
    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    confidence REAL NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(investigation_id, source_entity_id, target_entity_id, relationship_type, evidence_id)
);
CREATE TABLE provider_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    error TEXT,
    request_count INTEGER NOT NULL DEFAULT 0,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE cache (
    key TEXT PRIMARY KEY,
    response_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE reports (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    format TEXT NOT NULL,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE notes (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    author TEXT NOT NULL DEFAULT 'local',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'local',
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT 'ok',
    detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE provider_health (
    provider TEXT PRIMARY KEY,
    last_status TEXT NOT NULL,
    last_run_at TEXT NOT NULL,
    last_success_at TEXT,
    last_failure_at TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    request_count INTEGER NOT NULL DEFAULT 0,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_evidence_investigation ON evidence(investigation_id, entity_type, data_type);
CREATE INDEX idx_evidence_fingerprint ON evidence(investigation_id, fingerprint);
CREATE INDEX idx_entities_investigation ON entities(investigation_id, type);
CREATE INDEX idx_relationships_investigation ON relationships(investigation_id);
CREATE INDEX idx_provider_runs_investigation ON provider_runs(investigation_id);
CREATE INDEX idx_cache_expiry ON cache(expires_at);
CREATE INDEX idx_notes_investigation ON notes(investigation_id, created_at);
CREATE INDEX idx_audit_log_at ON audit_log(at);
"""


class Database:
    """A small thread-safe repository using parameterized queries and transactions."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser().resolve()
        self._lock = threading.RLock()
        self._connection: sqlite3.Connection | None = None

    def connect(self) -> sqlite3.Connection:
        if self._connection is None:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                connection = sqlite3.connect(
                    self.path, timeout=5, check_same_thread=False, isolation_level=None
                )
                connection.row_factory = sqlite3.Row
                connection.execute("PRAGMA foreign_keys = ON")
                connection.execute("PRAGMA busy_timeout = 5000")
                try:
                    connection.execute("PRAGMA journal_mode = WAL")
                except sqlite3.DatabaseError:
                    # Some Android/shared filesystems do not support WAL; rollback journal is safe.
                    connection.execute("PRAGMA journal_mode = DELETE")
                connection.execute("PRAGMA synchronous = NORMAL")
                self._connection = connection
                self._migrate()
                self._ensure_audit_triggers()
                self._ensure_fingerprints()
            except sqlite3.Error as exc:
                raise StorageError(f"Cannot initialize SQLite database: {exc}") from exc
        return self._connection

    def _migrate(self) -> None:
        assert self._connection is not None
        version = self._connection.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise StorageError(
                f"Database schema {version} is newer than supported schema {SCHEMA_VERSION}"
            )
        if version == 0:
            self._connection.executescript(SCHEMA)
            self._connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            return
        if version == 1:
            # Additive migration only: existing evidence and relationships are preserved.
            columns = {
                row[1] for row in self._connection.execute("PRAGMA table_info(evidence)").fetchall()
            }
            if "fingerprint" not in columns:
                self._connection.execute("ALTER TABLE evidence ADD COLUMN fingerprint TEXT")
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS notes (
                    id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
                    body TEXT NOT NULL,
                    author TEXT NOT NULL DEFAULT 'local',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT 'local',
                    action TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    outcome TEXT NOT NULL DEFAULT 'ok',
                    detail_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS provider_health (
                    provider TEXT PRIMARY KEY,
                    last_status TEXT NOT NULL,
                    last_run_at TEXT NOT NULL,
                    last_success_at TEXT,
                    last_failure_at TEXT,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    request_count INTEGER NOT NULL DEFAULT 0,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_fingerprint
                    ON evidence(investigation_id, fingerprint);
                CREATE INDEX IF NOT EXISTS idx_notes_investigation
                    ON notes(investigation_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_audit_log_at ON audit_log(at);
                """
            )
            # Leave the version at 2 so ``_ensure_fingerprints`` runs once and
            # then promotes the database to SCHEMA_VERSION (3).
            self._connection.execute("PRAGMA user_version = 2")

    def _ensure_audit_triggers(self) -> None:
        """Keep the administrative trail append-only for both new and migrated databases."""
        assert self._connection is not None
        self._connection.executescript(
            """
            CREATE TRIGGER IF NOT EXISTS audit_log_no_update
            BEFORE UPDATE ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_log is append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
            BEFORE DELETE ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_log is append-only');
            END;
            """
        )

    def _ensure_fingerprints(self) -> None:
        """Backfill fingerprints once, then promote the schema version.

        The migration from v1 added the column but could not know the normalized
        entity value at the time. This method reuses the exact same fingerprint
        algorithm as ``add_evidence`` and is idempotent: rows that already have a
        fingerprint are never touched. Existing ids, timestamps, relationships,
        and duplicate rows are preserved.

        Legacy rows whose values cannot be normalized (for example a malformed
        IP with no linked entity) are deliberately kept with a NULL fingerprint
        instead of aborting the whole database open. The schema version is
        promoted only after the pass completes, so an interrupted migration is
        retried on the next connection.
        """
        assert self._connection is not None
        version = self._connection.execute("PRAGMA user_version").fetchone()[0]
        if version >= SCHEMA_VERSION:
            return
        pending = self._connection.execute(
            "SELECT 1 FROM evidence WHERE fingerprint IS NULL LIMIT 1"
        ).fetchone()
        if pending is not None:
            evidence_columns = {
                row[1] for row in self._connection.execute("PRAGMA table_info(evidence)").fetchall()
            }
            has_entities = (
                self._connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entities'"
                ).fetchone()
                is not None
            )
            if has_entities and "entity_id" in evidence_columns:
                rows = self._connection.execute(
                    """SELECT e.*, ent.normalized_value AS entity_normalized
                    FROM evidence e
                    LEFT JOIN entities ent ON ent.id = e.entity_id
                    WHERE e.fingerprint IS NULL"""
                ).fetchall()
            else:
                # A minimal legacy database may predate the entities table or the
                # entity_id column; the fingerprint can still be computed from the
                # evidence fields themselves.
                rows = self._connection.execute(
                    """SELECT e.*, NULL AS entity_normalized
                    FROM evidence e
                    WHERE e.fingerprint IS NULL"""
                ).fetchall()
            updates: list[tuple[str, str]] = []
            for row in rows:
                try:
                    evidence = self._evidence(row)
                    # Mirror ``add_evidence``: when no entity row is linked, derive
                    # the normalized value the same way ``ensure_entity`` does.
                    normalized = row["entity_normalized"] or normalize_entity(
                        evidence.entity_type, evidence.entity_value
                    )
                    fingerprint = self.evidence_fingerprint(evidence, normalized)
                except (ValueError, TypeError, KeyError, UmbraError):
                    # Preserve the row even if a legacy value cannot be interpreted;
                    # a future explicit repair can still fingerprint it.
                    continue
                updates.append((fingerprint, str(row["id"])))
            if updates:
                self._connection.executemany(
                    "UPDATE evidence SET fingerprint=? WHERE id=? AND fingerprint IS NULL",
                    updates,
                )
        self._connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def close(self) -> None:
        with self._lock:
            if self._connection is not None:
                self._connection.close()
                self._connection = None

    def __enter__(self) -> Database:
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def _investigation(row: sqlite3.Row) -> Investigation:
        values = dict(row)
        values["metadata"] = json.loads(values.pop("metadata_json"))
        return Investigation.model_validate(values)

    @staticmethod
    def _entity(row: sqlite3.Row) -> Entity:
        values = dict(row)
        values["metadata"] = json.loads(values.pop("metadata_json"))
        return Entity.model_validate(values)

    @staticmethod
    def _evidence(row: sqlite3.Row) -> Evidence:
        values = dict(row)
        values["value"] = json.loads(values.pop("value_json"))
        values["metadata"] = json.loads(values.pop("metadata_json"))
        return Evidence.model_validate(values)

    def create_investigation(
        self, name: str, target_type: str, target_value: str, profile: str
    ) -> Investigation:
        investigation = Investigation(
            name=name, target_type=target_type, target_value=target_value, profile=profile
        )
        with self._lock, self.connect():
            self.connect().execute(
                """INSERT INTO investigations
                (id,name,target_type,target_value,status,profile,created_at,metadata_json)
                VALUES (?,?,?,?,?,?,?,?)""",
                (
                    investigation.id,
                    name,
                    target_type,
                    target_value,
                    investigation.status.value,
                    profile,
                    isoformat(investigation.created_at),
                    "{}",
                ),
            )
        return investigation

    def update_investigation(
        self,
        investigation_id: str,
        status: InvestigationStatus,
        *,
        error: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        now = isoformat()
        started = now if status == InvestigationStatus.RUNNING else None
        completed = (
            now
            if status
            in {
                InvestigationStatus.COMPLETED,
                InvestigationStatus.PARTIAL,
                InvestigationStatus.PARTIAL_TIMEOUT,
                InvestigationStatus.TIMED_OUT,
                InvestigationStatus.FAILED,
                InvestigationStatus.CANCELLED,
            }
            else None
        )
        with self._lock, self.connect():
            if metadata is not None:
                current = self.get_investigation(investigation_id)
                merged = {**current.metadata, **metadata}
                self.connect().execute(
                    "UPDATE investigations SET metadata_json=? WHERE id=?",
                    (json_dumps(merged), investigation_id),
                )
            self.connect().execute(
                """UPDATE investigations SET status=?, error=?,
                started_at=COALESCE(?,started_at), completed_at=? WHERE id=?""",
                (status.value, error, started, completed, investigation_id),
            )

    def get_investigation(self, investigation_id: str) -> Investigation:
        if investigation_id == "latest":
            row = (
                self.connect()
                .execute("SELECT * FROM investigations ORDER BY created_at DESC LIMIT 1")
                .fetchone()
            )
        else:
            row = (
                self.connect()
                .execute("SELECT * FROM investigations WHERE id=?", (investigation_id,))
                .fetchone()
            )
        if row is None:
            raise StorageError(
                f"Investigation not found: {investigation_id}",
                hint="Use 'umbra investigations list'.",
            )
        return self._investigation(row)

    def list_investigations(self, *, limit: int = 50, offset: int = 0) -> list[Investigation]:
        limit = min(max(limit, 1), 500)
        offset = max(offset, 0)
        rows = (
            self.connect()
            .execute(
                "SELECT * FROM investigations ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            )
            .fetchall()
        )
        return [self._investigation(row) for row in rows]

    def delete_investigation(self, investigation_id: str) -> bool:
        with self._lock, self.connect():
            cursor = self.connect().execute(
                "DELETE FROM investigations WHERE id=?", (investigation_id,)
            )
            return cursor.rowcount > 0

    def ensure_entity(
        self,
        investigation_id: str,
        entity_type: str,
        value: str,
        metadata: dict[str, Any] | None = None,
    ) -> Entity:
        normalized = normalize_entity(entity_type, value)
        now = isoformat()
        with self._lock, self.connect():
            self.connect().execute(
                """INSERT INTO entities
                (id,investigation_id,type,value,normalized_value,first_seen,last_seen,metadata_json)
                VALUES (?,?,?,?,?,?,?,?)
                ON CONFLICT(investigation_id,type,normalized_value)
                DO UPDATE SET last_seen=excluded.last_seen""",
                (
                    __import__("uuid").uuid4().hex,
                    investigation_id,
                    entity_type,
                    value,
                    normalized,
                    now,
                    now,
                    json_dumps(metadata or {}),
                ),
            )
            row = (
                self.connect()
                .execute(
                    "SELECT * FROM entities WHERE investigation_id=? AND type=? AND normalized_value=?",
                    (investigation_id, entity_type, normalized),
                )
                .fetchone()
            )
        assert row is not None
        return self._entity(row)

    @staticmethod
    def evidence_fingerprint(evidence: Evidence, normalized_value: str | None = None) -> str:
        """Stable identity for an observation, independent of collection time and id."""
        payload = {
            "entity_type": evidence.entity_type,
            "entity_value": normalized_value or evidence.entity_value,
            "data_type": evidence.data_type,
            "provider": evidence.provider,
            "value": evidence.value,
        }
        return hashlib.sha256(json_dumps(payload).encode("utf-8")).hexdigest()

    def add_evidence(self, evidence: Evidence, investigation_id: str) -> Evidence:
        """Store an observation once and preserve later duplicate references.

        Repeated observations are not discarded: the original record keeps its id,
        collected_at and provenance, while ``metadata.duplicate_refs`` records each
        additional source/time so the analyst can audit every sighting.
        """
        entity = self.ensure_entity(investigation_id, evidence.entity_type, evidence.entity_value)
        stored = evidence.model_copy(
            update={"investigation_id": investigation_id, "entity_id": entity.id}
        )
        fingerprint = self.evidence_fingerprint(stored, entity.normalized_value)
        with self._lock, self.connect():
            existing_row = (
                self.connect()
                .execute(
                    "SELECT * FROM evidence WHERE investigation_id=? AND fingerprint=? LIMIT 1",
                    (investigation_id, fingerprint),
                )
                .fetchone()
            )
            if existing_row is not None:
                existing = self._evidence(existing_row)
                metadata = dict(existing.metadata)
                references = list(metadata.get("duplicate_refs") or [])
                references.append(
                    {
                        "source": stored.source,
                        "source_url": stored.source_url,
                        "provider": stored.provider,
                        "collected_at": isoformat(stored.collected_at),
                    }
                )
                metadata["duplicate_count"] = int(metadata.get("duplicate_count", 1)) + 1
                metadata["duplicate_refs"] = references[-25:]
                metadata["last_duplicate_at"] = isoformat(stored.collected_at)
                self.connect().execute(
                    "UPDATE evidence SET metadata_json=? WHERE id=?",
                    (json_dumps(metadata), existing.id),
                )
                updated = (
                    self.connect()
                    .execute("SELECT * FROM evidence WHERE id=?", (existing.id,))
                    .fetchone()
                )
                assert updated is not None
                return self._evidence(updated)
            self.connect().execute(
                """INSERT OR REPLACE INTO evidence
                (id,investigation_id,entity_id,entity_type,entity_value,data_type,value_json,
                 source,source_url,provider,collected_at,confidence,verification_status,
                 data_origin,metadata_json,fingerprint)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    stored.id,
                    investigation_id,
                    entity.id,
                    stored.entity_type,
                    stored.entity_value,
                    stored.data_type,
                    json_dumps(stored.value),
                    stored.source,
                    stored.source_url,
                    stored.provider,
                    isoformat(stored.collected_at),
                    stored.confidence,
                    stored.verification_status.value,
                    stored.data_origin.value,
                    json_dumps(stored.metadata),
                    fingerprint,
                ),
            )
        return stored

    def add_relationship(self, relationship: Relationship, investigation_id: str) -> bool:
        with self._lock, self.connect():
            cursor = self.connect().execute(
                """INSERT OR IGNORE INTO relationships
                (id,investigation_id,source_entity_id,target_entity_id,relationship_type,
                 evidence_id,confidence,created_at) VALUES (?,?,?,?,?,?,?,?)""",
                (
                    relationship.id,
                    investigation_id,
                    relationship.source_entity_id,
                    relationship.target_entity_id,
                    relationship.relationship_type,
                    relationship.evidence_id,
                    relationship.confidence,
                    isoformat(relationship.created_at),
                ),
            )
            return cursor.rowcount > 0

    def list_evidence(
        self,
        investigation_id: str,
        *,
        limit: int = 500,
        offset: int = 0,
        entity_type: str | None = None,
        provider: str | None = None,
        entity_id: str | None = None,
        source: str | None = None,
        verification: str | None = None,
        min_confidence: float | None = None,
        query: str | None = None,
        sort: str = "oldest",
    ) -> list[Evidence]:
        clauses, parameters = self._evidence_filters(
            investigation_id,
            entity_type=entity_type,
            provider=provider,
            entity_id=entity_id,
            source=source,
            verification=verification,
            min_confidence=min_confidence,
            query=query,
        )
        order = {
            "oldest": "collected_at,id",
            "newest": "collected_at DESC,id DESC",
            "confidence": "confidence DESC,collected_at DESC",
            "type": "data_type,entity_value",
        }.get(sort, "collected_at,id")
        parameters.extend([min(max(limit, 1), 5000), max(offset, 0)])
        rows = (
            self.connect()
            .execute(
                f"SELECT * FROM evidence WHERE {' AND '.join(clauses)} ORDER BY {order} LIMIT ? OFFSET ?",
                parameters,
            )
            .fetchall()
        )
        return [self._evidence(row) for row in rows]

    def count_evidence(
        self,
        investigation_id: str,
        *,
        entity_type: str | None = None,
        provider: str | None = None,
        entity_id: str | None = None,
        source: str | None = None,
        verification: str | None = None,
        min_confidence: float | None = None,
        query: str | None = None,
    ) -> int:
        clauses, parameters = self._evidence_filters(
            investigation_id,
            entity_type=entity_type,
            provider=provider,
            entity_id=entity_id,
            source=source,
            verification=verification,
            min_confidence=min_confidence,
            query=query,
        )
        row = (
            self.connect()
            .execute(
                f"SELECT COUNT(*) FROM evidence WHERE {' AND '.join(clauses)}",
                parameters,
            )
            .fetchone()
        )
        return int(row[0]) if row else 0

    @staticmethod
    def _evidence_filters(
        investigation_id: str,
        *,
        entity_type: str | None = None,
        provider: str | None = None,
        entity_id: str | None = None,
        source: str | None = None,
        verification: str | None = None,
        min_confidence: float | None = None,
        query: str | None = None,
    ) -> tuple[list[str], list[Any]]:
        clauses = ["investigation_id=?"]
        parameters: list[Any] = [investigation_id]
        if entity_type:
            clauses.append("entity_type=?")
            parameters.append(entity_type)
        if provider:
            clauses.append("provider=?")
            parameters.append(provider)
        if entity_id:
            clauses.append("entity_id=?")
            parameters.append(entity_id)
        if source:
            clauses.append("source=?")
            parameters.append(source)
        if verification:
            clauses.append("verification_status=?")
            parameters.append(verification)
        if min_confidence is not None:
            clauses.append("confidence>=?")
            parameters.append(float(min_confidence))
        if query:
            clauses.append("(entity_value LIKE ? OR data_type LIKE ? OR value_json LIKE ?)")
            parameters.extend([f"%{query}%"] * 3)
        return clauses, parameters

    def get_evidence(self, investigation_id: str, evidence_id: str) -> Evidence:
        row = (
            self.connect()
            .execute(
                "SELECT * FROM evidence WHERE investigation_id=? AND id=?",
                (investigation_id, evidence_id),
            )
            .fetchone()
        )
        if row is None:
            raise StorageError(
                f"Evidence not found: {evidence_id}",
                hint="Reload the investigation and try again.",
            )
        return self._evidence(row)

    def entity_metrics(self, investigation_id: str) -> dict[str, dict[str, int]]:
        """Per-entity evidence and relationship counts for the entity explorer."""
        metrics: dict[str, dict[str, int]] = {}
        evidence_rows = (
            self.connect()
            .execute(
                """SELECT entity_id, COUNT(*) FROM evidence
                WHERE investigation_id=? AND entity_id IS NOT NULL GROUP BY entity_id""",
                (investigation_id,),
            )
            .fetchall()
        )
        for entity_id, count in evidence_rows:
            metrics.setdefault(str(entity_id), {"evidence": 0, "relationships": 0})["evidence"] = (
                int(count)
            )
        relationship_rows = (
            self.connect()
            .execute(
                """SELECT entity_id, COUNT(*) FROM (
                    SELECT source_entity_id AS entity_id FROM relationships WHERE investigation_id=?
                    UNION ALL
                    SELECT target_entity_id AS entity_id FROM relationships WHERE investigation_id=?
                ) GROUP BY entity_id""",
                (investigation_id, investigation_id),
            )
            .fetchall()
        )
        for entity_id, count in relationship_rows:
            metrics.setdefault(str(entity_id), {"evidence": 0, "relationships": 0})[
                "relationships"
            ] = int(count)
        return metrics

    def provider_evidence_counts(self, investigation_id: str) -> dict[str, int]:
        rows = (
            self.connect()
            .execute(
                """SELECT provider, COUNT(*) FROM evidence
                WHERE investigation_id=? GROUP BY provider ORDER BY provider""",
                (investigation_id,),
            )
            .fetchall()
        )
        return {str(provider): int(count) for provider, count in rows}

    def summary_aggregates(self, investigation_id: str) -> dict[str, Any]:
        source_rows = (
            self.connect()
            .execute(
                """SELECT source, COUNT(*) FROM evidence WHERE investigation_id=?
                GROUP BY source ORDER BY COUNT(*) DESC, source""",
                (investigation_id,),
            )
            .fetchall()
        )
        entity_type_rows = (
            self.connect()
            .execute(
                """SELECT type, COUNT(*) FROM entities WHERE investigation_id=?
                GROUP BY type ORDER BY COUNT(*) DESC, type""",
                (investigation_id,),
            )
            .fetchall()
        )
        return {
            "sources": [
                {"source": str(source), "count": int(count)} for source, count in source_rows
            ],
            "entity_types": [
                {"type": str(entity_type), "count": int(count)}
                for entity_type, count in entity_type_rows
            ],
            "provider_counts": self.provider_evidence_counts(investigation_id),
        }

    def iter_evidence(self, investigation_id: str, batch_size: int = 250) -> Iterator[Evidence]:
        offset = 0
        while True:
            batch = self.list_evidence(investigation_id, limit=min(batch_size, 5000), offset=offset)
            if not batch:
                break
            yield from batch
            if len(batch) < batch_size:
                break
            offset += len(batch)

    def list_entities(self, investigation_id: str, *, limit: int = 5000) -> list[Entity]:
        rows = (
            self.connect()
            .execute(
                "SELECT * FROM entities WHERE investigation_id=? ORDER BY type,normalized_value LIMIT ?",
                (investigation_id, min(max(limit, 1), 10000)),
            )
            .fetchall()
        )
        return [self._entity(row) for row in rows]

    def find_entities(
        self, entity_type: str, normalized_value: str, *, limit: int = 100
    ) -> list[Entity]:
        """Find the same normalized entity across every local investigation."""
        rows = (
            self.connect()
            .execute(
                """SELECT * FROM entities WHERE type=? AND normalized_value=?
                ORDER BY last_seen DESC LIMIT ?""",
                (entity_type, normalized_value, min(max(limit, 1), 500)),
            )
            .fetchall()
        )
        return [self._entity(row) for row in rows]

    def list_relationships(
        self, investigation_id: str, *, limit: int = 10000
    ) -> list[Relationship]:
        rows = (
            self.connect()
            .execute(
                "SELECT * FROM relationships WHERE investigation_id=? LIMIT ?",
                (investigation_id, min(max(limit, 1), 20000)),
            )
            .fetchall()
        )
        return [Relationship.model_validate(dict(row)) for row in rows]

    def add_provider_run(self, investigation_id: str, run: ProviderRun) -> None:
        # Duration and retry counters are kept in the existing metadata JSON so
        # older databases remain readable without a schema migration.
        metadata = dict(run.metadata)
        metadata.setdefault("duration_ms", run.duration_ms)
        metadata.setdefault("retry_count", run.retry_count)
        with self._lock, self.connect():
            self.connect().execute(
                """INSERT INTO provider_runs
                (investigation_id,provider,target,status,started_at,completed_at,error,
                 request_count,metadata_json) VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    investigation_id,
                    run.provider,
                    run.target,
                    run.status,
                    isoformat(run.started_at),
                    isoformat(run.completed_at) if run.completed_at else None,
                    run.error,
                    run.request_count,
                    json_dumps(metadata),
                ),
            )
            self._record_provider_health(run)

    def list_provider_runs(self, investigation_id: str) -> list[dict[str, Any]]:
        rows = (
            self.connect()
            .execute(
                "SELECT * FROM provider_runs WHERE investigation_id=? ORDER BY id",
                (investigation_id,),
            )
            .fetchall()
        )
        result = []
        for row in rows:
            item = dict(row)
            item["metadata"] = json.loads(item.pop("metadata_json"))
            result.append(item)
        return result

    def counts(self, investigation_id: str) -> dict[str, int]:
        result: dict[str, int] = {}
        for table in ("entities", "evidence", "relationships", "provider_runs"):
            result[table] = (
                self.connect()
                .execute(
                    f"SELECT COUNT(*) FROM {table} WHERE investigation_id=?", (investigation_id,)
                )
                .fetchone()[0]
            )
        return result

    def cache_get(self, key: str) -> Any | None:
        row = (
            self.connect()
            .execute(
                "SELECT response_json FROM cache WHERE key=? AND expires_at>?",
                (key, int(time.time())),
            )
            .fetchone()
        )
        return json.loads(row[0]) if row else None

    def cache_set(self, key: str, value: Any, ttl: int) -> None:
        with self._lock, self.connect():
            self.connect().execute(
                "INSERT OR REPLACE INTO cache(key,response_json,expires_at,created_at) VALUES(?,?,?,?)",
                (key, json_dumps(value), int(time.time()) + max(ttl, 0), isoformat()),
            )
            self.connect().execute("DELETE FROM cache WHERE expires_at<=?", (int(time.time()),))

    def add_report(self, report_id: str, investigation_id: str, format: str, path: str) -> None:
        with self._lock, self.connect():
            self.connect().execute(
                "INSERT INTO reports(id,investigation_id,format,path,created_at) VALUES(?,?,?,?,?)",
                (report_id, investigation_id, format, path, isoformat()),
            )

    # -- Analyst notes -------------------------------------------------------

    def add_note(
        self, investigation_id: str, body: str, *, author: str = "local"
    ) -> dict[str, Any]:
        note = {
            "id": __import__("uuid").uuid4().hex,
            "investigation_id": investigation_id,
            "body": body,
            "author": author,
            "created_at": isoformat(),
            "updated_at": isoformat(),
        }
        with self._lock, self.connect():
            self.connect().execute(
                """INSERT INTO notes(id,investigation_id,body,author,created_at,updated_at)
                VALUES (?,?,?,?,?,?)""",
                (
                    note["id"],
                    investigation_id,
                    note["body"],
                    note["author"],
                    note["created_at"],
                    note["updated_at"],
                ),
            )
        return note

    def list_notes(self, investigation_id: str) -> list[dict[str, Any]]:
        rows = (
            self.connect()
            .execute(
                "SELECT * FROM notes WHERE investigation_id=? ORDER BY created_at,id",
                (investigation_id,),
            )
            .fetchall()
        )
        return [dict(row) for row in rows]

    def delete_note(self, investigation_id: str, note_id: str) -> bool:
        with self._lock, self.connect():
            cursor = self.connect().execute(
                "DELETE FROM notes WHERE investigation_id=? AND id=?",
                (investigation_id, note_id),
            )
            return cursor.rowcount > 0

    # -- Administrative audit trail -----------------------------------------

    def add_audit_event(
        self,
        action: str,
        *,
        actor: str = "local",
        target: str = "",
        outcome: str = "ok",
        detail: dict[str, Any] | None = None,
    ) -> None:
        with self._lock, self.connect():
            self.connect().execute(
                """INSERT INTO audit_log(at,actor,action,target,outcome,detail_json)
                VALUES (?,?,?,?,?,?)""",
                (isoformat(), actor, action, target, outcome, json_dumps(detail or {})),
            )

    def list_audit_events(self, *, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        rows = (
            self.connect()
            .execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?",
                (min(max(limit, 1), 500), max(offset, 0)),
            )
            .fetchall()
        )
        result = []
        for row in rows:
            item = dict(row)
            item["detail"] = json.loads(item.pop("detail_json"))
            result.append(item)
        return result

    # -- Provider availability ----------------------------------------------

    def _record_provider_health(self, run: ProviderRun) -> None:
        now = isoformat()
        completed = isoformat(run.completed_at) if run.completed_at else now
        with self._lock, self.connect():
            previous = (
                self.connect()
                .execute("SELECT * FROM provider_health WHERE provider=?", (run.provider,))
                .fetchone()
            )
            failures = int(previous["consecutive_failures"]) if previous else 0
            last_success = previous["last_success_at"] if previous else None
            last_failure = previous["last_failure_at"] if previous else None
            if run.status == "completed":
                failures = 0
                last_success = completed
            elif run.status in {"failed", "rate_limited", "timed_out"}:
                failures += 1
                last_failure = completed
            self.connect().execute(
                """INSERT INTO provider_health
                (provider,last_status,last_run_at,last_success_at,last_failure_at,
                 consecutive_failures,last_error,request_count,metadata_json)
                VALUES (?,?,?,?,?,?,?,?,?)
                ON CONFLICT(provider) DO UPDATE SET
                    last_status=excluded.last_status,
                    last_run_at=excluded.last_run_at,
                    last_success_at=excluded.last_success_at,
                    last_failure_at=excluded.last_failure_at,
                    consecutive_failures=excluded.consecutive_failures,
                    last_error=excluded.last_error,
                    request_count=excluded.request_count,
                    metadata_json=excluded.metadata_json""",
                (
                    run.provider,
                    run.status,
                    now,
                    last_success,
                    last_failure,
                    failures,
                    run.error,
                    run.request_count,
                    json_dumps(run.metadata),
                ),
            )

    def list_provider_health(self) -> dict[str, dict[str, Any]]:
        rows = self.connect().execute("SELECT * FROM provider_health").fetchall()
        result: dict[str, dict[str, Any]] = {}
        for row in rows:
            item = dict(row)
            item["metadata"] = json.loads(item.pop("metadata_json"))
            result[str(item["provider"])] = item
        return result

    # -- Timeline ------------------------------------------------------------

    def timeline(self, investigation_id: str, *, limit: int = 2000) -> list[dict[str, Any]]:
        """Chronological view of case events, observations, provider runs, and notes."""
        investigation = self.get_investigation(investigation_id)
        events: list[dict[str, Any]] = []

        def add(at: str | None, kind: str, title: str, **detail: Any) -> None:
            if not at:
                return
            events.append({"at": at, "kind": kind, "title": title, "detail": detail})

        add(investigation.created_at.isoformat(), "case", "Investigation created")
        add(
            investigation.started_at.isoformat() if investigation.started_at else None,
            "case",
            "Investigation started",
        )
        add(
            investigation.completed_at.isoformat() if investigation.completed_at else None,
            "case",
            f"Investigation {investigation.status.value}",
        )
        for item in self.list_evidence(investigation_id, limit=limit):
            add(
                item.collected_at.isoformat(),
                "evidence",
                f"{item.data_type} · {item.provider}",
                evidence_id=item.id,
                entity_type=item.entity_type,
                entity_value=item.entity_value,
                source=item.source,
                provider=item.provider,
                confidence=item.confidence,
                verification_status=item.verification_status.value,
                data_origin=item.data_origin.value,
                duplicate_count=int(item.metadata.get("duplicate_count", 1)),
            )
        for run in self.list_provider_runs(investigation_id):
            add(
                run.get("completed_at") or run.get("started_at"),
                "provider",
                f"{run.get('provider')} {run.get('status')}",
                provider=run.get("provider"),
                status=run.get("status"),
                error=run.get("error"),
                request_count=run.get("request_count", 0),
            )
        for note in self.list_notes(investigation_id):
            add(note["created_at"], "note", "Analyst note", note_id=note["id"], body=note["body"])
        events.sort(key=lambda item: (item["at"], item["kind"], item["title"]))
        return events[-limit:]

    def database_stats(self) -> dict[str, Any]:
        connection = self.connect()
        return {
            "path": str(self.path),
            "size_bytes": self.path.stat().st_size if self.path.exists() else 0,
            "schema_version": connection.execute("PRAGMA user_version").fetchone()[0],
            "investigations": connection.execute("SELECT COUNT(*) FROM investigations").fetchone()[
                0
            ],
            "integrity": connection.execute("PRAGMA integrity_check").fetchone()[0],
        }

    def backup(self, destination: str | Path) -> Path:
        target = Path(destination).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            output = sqlite3.connect(target)
            try:
                self.connect().backup(output)
            finally:
                output.close()
        return target
