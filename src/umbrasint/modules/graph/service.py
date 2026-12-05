"""Bounded JSON graph export with evidence references on every edge."""

from __future__ import annotations

from typing import Any

from umbrasint.storage.database import Database
from umbrasint.utils.time import isoformat


class GraphService:
    def __init__(self, database: Database) -> None:
        self.database = database

    def export(self, investigation_id: str, *, max_nodes: int = 2000) -> dict[str, Any]:
        investigation = self.database.get_investigation(investigation_id)
        entities = self.database.list_entities(investigation.id, limit=max_nodes + 1)
        truncated = len(entities) > max_nodes
        entities = entities[:max_nodes]
        included = {item.id for item in entities}
        relationships = self.database.list_relationships(investigation.id)
        edges = [
            {
                "id": item.id,
                "source": item.source_entity_id,
                "target": item.target_entity_id,
                "relationship": item.relationship_type,
                "evidence_id": item.evidence_id,
                "confidence": item.confidence,
                "relation_class": "confirmed" if item.confidence >= 0.8 else "hypothesis",
            }
            for item in relationships
            if item.source_entity_id in included and item.target_entity_id in included
        ]
        return {
            "schema": "umbrasint.graph.v1",
            "generated_at": isoformat(),
            "investigation_id": investigation.id,
            "target": {"type": investigation.target_type, "value": investigation.target_value},
            "nodes": [
                {
                    "id": item.id,
                    "type": item.type,
                    "value": item.value,
                    "normalized_value": item.normalized_value,
                    "first_seen": item.first_seen.isoformat(),
                    "last_seen": item.last_seen.isoformat(),
                }
                for item in entities
            ],
            "edges": edges,
            "truncated": truncated,
            "limitations": [
                "Every edge references supporting evidence; the graph does not infer personal identity or unsupported relationships.",
                "Node limits can omit entities and their incident edges.",
            ],
        }
