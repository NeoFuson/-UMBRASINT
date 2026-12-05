"""Suggest evidence-backed pivots without silently querying third parties.

Cross-search is a planning aid: it reads entities and evidence already stored
in a case and proposes other modules that could deepen the investigation. A
suggestion is never presented as a fact, and running it still requires the
normal explicit action from the analyst.
"""

from __future__ import annotations

from typing import Any

from umbrasint.core.models import Evidence
from umbrasint.storage.database import Database
from umbrasint.utils.validation import detect_indicator


class CrossSearchService:
    def __init__(self, database: Database) -> None:
        self.database = database

    def suggest(self, investigation_id: str) -> dict[str, Any]:
        investigation = self.database.get_investigation(investigation_id)
        entities = self.database.list_entities(investigation.id, limit=5000)
        evidence = self.database.list_evidence(investigation.id, limit=5000)
        by_entity: dict[str, list[Evidence]] = {}
        for item in evidence:
            if item.entity_id:
                by_entity.setdefault(item.entity_id, []).append(item)

        suggestions: dict[tuple[str, str], dict[str, Any]] = {}

        def add(
            module: str,
            target: str,
            label: str,
            reason: str,
            confidence: float,
            evidence_ids: list[str],
        ) -> None:
            candidate = str(target or "").strip()
            if not candidate:
                return
            if module == investigation.metadata.get("module") and (
                candidate.casefold() == investigation.target_value.casefold()
            ):
                return
            key = (module, candidate.casefold())
            existing = suggestions.get(key)
            if existing:
                existing["evidence_ids"] = sorted({*existing["evidence_ids"], *evidence_ids})[:20]
                return
            suggestions[key] = {
                "module": module,
                "target": candidate,
                "label": label,
                "reason": reason,
                "confidence": round(max(0.0, min(0.95, confidence)), 2),
                "evidence_ids": evidence_ids[:20],
                "relationship": "exact_entity" if evidence_ids else "hypothesis",
            }

        for entity in entities:
            items = by_entity.get(entity.id, [])
            evidence_ids = [item.id for item in items]
            if entity.type == "domain":
                add(
                    "subdomain",
                    entity.value,
                    "Subdomain pivot",
                    "A domain is already observed; Certificate Transparency can reveal related hostnames.",
                    0.72,
                    evidence_ids,
                )
                add(
                    "certificate",
                    entity.value,
                    "Certificate pivot",
                    "Inspect certificate identities and the live leaf certificate for this domain.",
                    0.70,
                    evidence_ids,
                )
                for item in items:
                    value = item.value if isinstance(item.value, dict) else {}
                    if item.data_type == "dns_record" and value.get("type") in {"A", "AAAA"}:
                        add(
                            "ip",
                            str(value.get("value", "")),
                            "Resolved IP",
                            "An A/AAAA record in this case resolves the domain to this address.",
                            0.85,
                            [item.id],
                        )
            elif entity.type == "subdomain":
                add(
                    "certificate",
                    entity.value,
                    "Certificate pivot",
                    "Inspect certificates that mention this hostname.",
                    0.70,
                    evidence_ids,
                )
                for item in items:
                    parent = item.metadata.get("parent_domain")
                    if parent:
                        add(
                            "domain",
                            str(parent),
                            "Parent domain",
                            "Certificate Transparency evidence records this parent domain.",
                            0.80,
                            [item.id],
                        )
            elif entity.type == "ip":
                for item in items:
                    value = item.value if isinstance(item.value, dict) else {}
                    connection = value.get("connection")
                    if isinstance(connection, dict) and connection.get("asn"):
                        add(
                            "asn",
                            f"AS{connection['asn']}",
                            "Reported ASN",
                            "A provider observation associates this address with an autonomous system.",
                            0.78,
                            [item.id],
                        )
            elif entity.type == "email":
                domain = entity.value.rsplit("@", 1)[-1]
                add(
                    "domain",
                    domain,
                    "Email domain",
                    "The email address belongs to this domain; domain configuration is observable.",
                    0.90,
                    evidence_ids,
                )
            elif entity.type == "asn":
                for item in items:
                    value = item.value if isinstance(item.value, dict) else {}
                    for prefix in (value.get("prefixes") or [])[:10]:
                        if isinstance(prefix, dict) and prefix.get("prefix"):
                            add(
                                "ip",
                                str(prefix["prefix"]),
                                "Announced prefix",
                                "The ASN record reports this prefix; investigate a concrete address inside it.",
                                0.55,
                                [item.id],
                            )
            elif entity.type == "username":
                add(
                    "organization",
                    entity.value,
                    "Name-search candidate",
                    "A username can be searched as an organization name; results are candidates, not affiliations.",
                    0.25,
                    evidence_ids,
                )

        try:
            detection = detect_indicator(investigation.target_value)
        except Exception:
            detection = None
        if detection:
            for alternative in detection.alternatives:
                add(
                    alternative,
                    detection.value,
                    f"{alternative.title()} interpretation",
                    "The same indicator is syntactically valid for another module; verify before running.",
                    0.35,
                    [],
                )

        ordered = sorted(
            suggestions.values(),
            key=lambda item: (-item["confidence"], item["module"], item["target"]),
        )[:30]
        return {
            "investigation_id": investigation.id,
            "target": {
                "type": investigation.target_type,
                "value": investigation.target_value,
            },
            "suggestions": ordered,
            "limitations": [
                "Suggestions are derived from stored evidence and syntax only.",
                "A suggested pivot is not proof of a relationship and is not queried automatically.",
                "Running a suggestion creates a separate investigation unless explicitly resumed.",
            ],
        }
