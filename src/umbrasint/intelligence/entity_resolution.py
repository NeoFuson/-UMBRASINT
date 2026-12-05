"""Entity resolution that separates exact matches from hypotheses."""

from __future__ import annotations

from typing import Any

from umbrasint.storage.database import Database
from umbrasint.utils.validation import normalize_entity


class EntityResolutionService:
    """Resolve one normalized entity inside a case and across local cases.

    Exact matches share the same normalized type and value. Relationships are
    reported as ``confirmed`` only when their stored confidence is high enough;
    every other edge is explicitly labelled ``hypothesis``.
    """

    CONFIRMED_THRESHOLD = 0.8

    def __init__(self, database: Database) -> None:
        self.database = database

    def resolve(self, investigation_id: str, entity_type: str, value: str) -> dict[str, Any]:
        investigation = self.database.get_investigation(investigation_id)
        normalized = normalize_entity(entity_type, value)
        entities = self.database.list_entities(investigation.id, limit=5000)
        exact = [
            item
            for item in entities
            if item.type == entity_type and item.normalized_value == normalized
        ]
        exact_ids = {item.id for item in exact}
        relationships = self.database.list_relationships(investigation.id)
        node_index = {item.id: item for item in entities}
        related = []
        for edge in relationships:
            if edge.source_entity_id in exact_ids:
                other_id = edge.target_entity_id
            elif edge.target_entity_id in exact_ids:
                other_id = edge.source_entity_id
            else:
                continue
            other = node_index.get(other_id)
            related.append(
                {
                    "entity_id": other_id,
                    "type": other.type if other else None,
                    "value": other.value if other else None,
                    "relationship": edge.relationship_type,
                    "confidence": edge.confidence,
                    "relation_class": (
                        "confirmed" if edge.confidence >= self.CONFIRMED_THRESHOLD else "hypothesis"
                    ),
                    "evidence_id": edge.evidence_id,
                }
            )
        related.sort(
            key=lambda item: (-float(item["confidence"] or 0.0), str(item["relationship"]))
        )
        matches = self.database.find_entities(entity_type, normalized)
        cross_case = [
            {
                "entity_id": item.id,
                "investigation_id": item.investigation_id,
                "value": item.value,
                "first_seen": item.first_seen.isoformat(),
                "last_seen": item.last_seen.isoformat(),
            }
            for item in matches
            if item.investigation_id != investigation.id
        ]
        return {
            "investigation_id": investigation.id,
            "query": {"type": entity_type, "value": value, "normalized": normalized},
            "exact": [
                {
                    "entity_id": item.id,
                    "type": item.type,
                    "value": item.value,
                    "normalized_value": item.normalized_value,
                    "first_seen": item.first_seen.isoformat(),
                    "last_seen": item.last_seen.isoformat(),
                }
                for item in exact
            ],
            "related": related[:200],
            "cross_case": cross_case[:100],
            "counts": {
                "exact": len(exact),
                "related": len(related),
                "cross_case": len(cross_case),
                "confirmed": sum(1 for item in related if item["relation_class"] == "confirmed"),
                "hypothesis": sum(1 for item in related if item["relation_class"] == "hypothesis"),
            },
            "limitations": [
                "Exact means the same normalized type and value, not the same real-world actor.",
                "Hypothesis edges are low-confidence correlations and must be verified independently.",
                "Cross-case matches only cover investigations stored in this local database.",
            ],
        }
