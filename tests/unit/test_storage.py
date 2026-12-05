from pathlib import Path

from umbrasint.core.models import InvestigationStatus, Relationship
from umbrasint.evidence import EvidenceFactory
from umbrasint.storage import Database


def test_investigation_evidence_graph_and_cascade(tmp_path: Path) -> None:
    with Database(tmp_path / "test.db") as database:
        investigation = database.create_investigation("Example", "domain", "example.com", "lite")
        database.update_investigation(investigation.id, InvestigationStatus.RUNNING)
        evidence = EvidenceFactory().observed(
            entity_type="domain",
            entity_value="example.com",
            data_type="dns_record",
            value={"type": "A", "value": "93.184.216.34"},
            source="test_resolver",
        )
        stored = database.add_evidence(evidence, investigation.id)
        ip = database.ensure_entity(investigation.id, "ip", "93.184.216.34")
        assert stored.entity_id is not None
        database.add_relationship(
            Relationship(
                source_entity_id=stored.entity_id,
                target_entity_id=ip.id,
                relationship_type="resolves_to",
                evidence_id=stored.id,
                confidence=stored.confidence,
            ),
            investigation.id,
        )
        database.update_investigation(investigation.id, InvestigationStatus.COMPLETED)
        assert database.counts(investigation.id) == {
            "entities": 2,
            "evidence": 1,
            "relationships": 1,
            "provider_runs": 0,
        }
        assert database.list_evidence(investigation.id)[0].value["type"] == "A"
        assert database.get_investigation(investigation.id).status is InvestigationStatus.COMPLETED
        assert database.database_stats()["integrity"] == "ok"
        assert database.delete_investigation(investigation.id)
        assert database.list_evidence(investigation.id) == []


def test_cache_expiry_and_pagination(tmp_path: Path) -> None:
    with Database(tmp_path / "cache.db") as database:
        database.cache_set("one", {"ok": True}, 60)
        assert database.cache_get("one") == {"ok": True}
        database.cache_set("expired", {"ok": False}, -1)
        assert database.cache_get("expired") is None
