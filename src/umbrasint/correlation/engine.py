"""Deterministic, evidence-backed entity correlation; no inferred identity claims."""

from __future__ import annotations

import ipaddress
import logging
from typing import Any

from umbrasint.core.models import Evidence, Relationship
from umbrasint.storage.database import Database


class CorrelationEngine:
    def __init__(self, database: Database) -> None:
        self.database = database

    def correlate(self, investigation_id: str, evidence_items: list[Evidence]) -> int:
        count = 0
        for evidence in evidence_items:
            if not evidence.entity_id:
                continue
            for target_type, target_value, relation in self._relations(evidence):
                try:
                    if target_type == "ip":
                        target_value = ipaddress.ip_address(target_value).compressed
                except ValueError:
                    continue
                if target_type == evidence.entity_type and target_value == evidence.entity_value:
                    continue
                target = self.database.ensure_entity(investigation_id, target_type, target_value)
                relationship = Relationship(
                    investigation_id=investigation_id,
                    source_entity_id=evidence.entity_id,
                    target_entity_id=target.id,
                    relationship_type=relation,
                    evidence_id=evidence.id,
                    confidence=evidence.confidence,
                )
                count += self.database.add_relationship(relationship, investigation_id)
        return count

    def _relations(self, evidence: Evidence) -> list[tuple[str, str, str]]:
        value = evidence.value if isinstance(evidence.value, dict) else {}
        relations: list[tuple[str, str, str]] = []
        if evidence.data_type == "dns_record":
            record_type = value.get("type")
            if record_type in {"A", "AAAA"} and value.get("value"):
                relations.append(("ip", str(value["value"]), "resolves_to"))
            elif record_type == "MX" and value.get("exchange"):
                relations.append(("hostname", str(value["exchange"]), "mail_exchanged_by"))
            elif record_type == "NS" and value.get("target"):
                relations.append(("hostname", str(value["target"]), "delegated_to"))
            elif record_type == "CNAME" and value.get("target"):
                relations.append(("hostname", str(value["target"]), "alias_of"))
            elif record_type == "SOA" and value.get("mname"):
                relations.append(("hostname", str(value["mname"]), "authoritative_nameserver"))
        elif evidence.data_type == "reverse_dns" and value.get("target"):
            relations.append(("reverse_dns", str(value["target"]), "has_reverse_dns"))
        elif evidence.data_type == "registration_nameserver" and isinstance(evidence.value, str):
            relations.append(("hostname", evidence.value, "registered_nameserver"))
        elif evidence.data_type == "registrar" and isinstance(evidence.value, str):
            relations.append(("registrar", evidence.value, "registered_by"))
        elif evidence.data_type == "certificate_identity":
            parent = evidence.metadata.get("parent_domain")
            if parent and evidence.entity_type == "subdomain":
                relations.append(("domain", str(parent), "certificate_observed_under_domain"))
            if value.get("crtsh_id"):
                relations.append(
                    ("certificate", f"crtsh:{value['crtsh_id']}", "listed_certificate")
                )
        elif evidence.data_type == "routing_network":
            for asn in value.get("asns", [])[:50]:
                relations.append(("asn", f"AS{asn}", "routed_by"))
            if value.get("prefix"):
                relations.append(("prefix", str(value["prefix"]), "within_prefix"))
        elif evidence.data_type == "asn_overview" and value.get("holder"):
            relations.append(("organization", str(value["holder"]), "has_reported_holder"))
        elif evidence.data_type == "dns_resolution":
            for address in value.get("addresses", [])[:50]:
                relations.append(("ip", str(address), "resolves_to"))
        elif evidence.data_type == "http_redirect" and value.get("destination"):
            relations.append(("url", str(value["destination"]), "redirects_to"))
        elif evidence.data_type == "tls_certificate" and value.get("sha256_fingerprint"):
            relations.append(
                ("certificate", str(value["sha256_fingerprint"]), "has_leaf_certificate")
            )
        elif evidence.data_type == "email_domain_configuration" and value.get("domain"):
            relations.append(("domain", str(value["domain"]), "has_domain_configuration"))
        elif evidence.data_type == "public_repository" and evidence.metadata.get("owner_login"):
            relations.append(
                (
                    str(evidence.metadata.get("owner_type", "username")),
                    str(evidence.metadata["owner_login"]),
                    "owned_by",
                )
            )
        elif evidence.data_type == "github_profile" and value.get("profile_url"):
            relations.append(("url", str(value["profile_url"]), "has_public_profile_url"))
        elif evidence.data_type == "github_organization_candidate" and evidence.metadata.get(
            "queried_organization"
        ):
            relations.append(
                (
                    "organization",
                    str(evidence.metadata["queried_organization"]),
                    "unverified_name_candidate_for",
                )
            )
        elif evidence.data_type == "file_hashes":
            for algorithm in ("sha256", "sha1"):
                if value.get(algorithm):
                    relations.append((algorithm, str(value[algorithm]), "has_hash"))
        elif evidence.data_type == "shodan_host":
            for hostname in value.get("hostnames", [])[:100]:
                relations.append(("hostname", str(hostname), "shodan_reported_hostname"))
        elif evidence.data_type == "shodan_internetdb_host":
            for hostname in value.get("hostnames", [])[:100]:
                relations.append(("hostname", str(hostname), "shodan_internetdb_reported_hostname"))
        elif evidence.data_type == "passive_dns_record":
            query = value.get("query")
            answer = value.get("answer")
            if evidence.entity_type == "domain" and answer:
                try:
                    ipaddress.ip_address(str(answer))
                except ValueError:
                    relations.append(("hostname", str(answer), "passive_dns_historically_observed"))
                else:
                    relations.append(("ip", str(answer), "passive_dns_historically_resolved_to"))
            elif evidence.entity_type == "ip" and query:
                relations.append(("hostname", str(query), "passive_dns_historically_resolved_to"))
        elif evidence.data_type == "ip_geolocation":
            connection = value.get("connection")
            if isinstance(connection, dict) and connection.get("asn"):
                relations.append(("asn", f"AS{connection['asn']}", "geolocation_reported_network"))
        elif evidence.data_type == "peeringdb_network" and value.get("name"):
            relations.append(
                ("organization", str(value["name"]), "peeringdb_reported_network_name")
            )
        elif evidence.data_type in {"gitlab_profile", "hackernews_profile"} and (
            evidence.source_url
        ):
            relations.append(("url", str(evidence.source_url), "has_public_profile_url"))
        elif evidence.data_type == "hackertarget_host" and value.get("address"):
            relations.append(("ip", str(value["address"]), "hackertarget_reported_resolution"))
        elif evidence.data_type == "urlscan_historical_result":
            task = value.get("task")
            if isinstance(task, dict) and task.get("url"):
                relations.append(("url", str(task["url"]), "has_historical_scan"))
        elif evidence.data_type == "malwarebazaar_hash":
            if value.get("file_name"):
                relations.append(
                    ("file", str(value["file_name"]), "malwarebazaar_reported_file_name")
                )
            if value.get("signature"):
                relations.append(
                    ("malware_family", str(value["signature"]), "malwarebazaar_reported_signature")
                )
        elif evidence.data_type == "hibp_breach" and value.get("domain"):
            relations.append(("domain", str(value["domain"]), "breach_dataset_domain"))
        elif evidence.data_type == "bgpview_asn" and value.get("name"):
            relations.append(("organization", str(value["name"]), "bgpview_reported_holder"))
        elif evidence.data_type == "bgpview_prefix" and value.get("prefix"):
            relations.append(("prefix", str(value["prefix"]), "announces_prefix"))
        elif evidence.data_type == "bgpview_ip_prefix":
            if value.get("prefix"):
                relations.append(("prefix", str(value["prefix"]), "within_prefix"))
            if value.get("asn"):
                relations.append(("asn", f"AS{value['asn']}", "routed_by"))
        elif evidence.data_type in {"wayback_capture", "commoncrawl_capture"} and (
            parent := evidence.metadata.get("queried_target")
        ):
            parent_type = "url" if str(parent).startswith(("http://", "https://")) else "domain"
            relations.append((parent_type, str(parent), "archived_capture_for"))
        if (
            parent_domain := evidence.metadata.get("queried_domain")
        ) and evidence.entity_type == "url":
            relations.append(("domain", str(parent_domain), "observed_for_domain"))
        if (
            organization := evidence.metadata.get("queried_organization")
        ) and evidence.metadata.get("organization_association") == "user_provided":
            relations.append(
                ("organization", str(organization), "user_associated_with_organization")
            )
        if (email := evidence.metadata.get("queried_email")) and evidence.entity_type == "domain":
            relations.append(("email", str(email), "configuration_observed_for_email"))
        from umbrasint.plugins.registry import plugin_registry

        for name, rule in plugin_registry.correlation_rules.items():
            try:
                for relation in rule(evidence):
                    if len(relation) == 3:
                        relations.append((str(relation[0]), str(relation[1]), str(relation[2])))
            except Exception as exc:
                logging.getLogger(__name__).warning(
                    "Enabled plugin correlation rule %s failed: %s", name, type(exc).__name__
                )
        return relations

    @staticmethod
    def signatures(items: list[Evidence]) -> set[str]:
        from umbrasint.utils.text import json_dumps

        return {
            json_dumps(
                {
                    "entity_type": item.entity_type,
                    "entity_value": item.entity_value,
                    "data_type": item.data_type,
                    "value": item.value,
                    "provider": item.provider,
                }
            )
            for item in items
        }

    def compare(self, first_id: str, second_id: str, *, limit: int = 5000) -> dict[str, Any]:
        first = self.signatures(self.database.list_evidence(first_id, limit=limit))
        second = self.signatures(self.database.list_evidence(second_id, limit=limit))
        return {
            "first_id": first_id,
            "second_id": second_id,
            "only_first": sorted(first - second),
            "only_second": sorted(second - first),
            "common_count": len(first & second),
            "limitation": "Differences between observations are not automatically proof of infrastructure changes.",
        }
