"""IANA-bootstrapped RDAP registration data for domains, IPs, and ASNs."""

from __future__ import annotations

import ipaddress
from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class RDAPProvider(BaseProvider):
    name = "rdap"
    display_name = "RDAP / IANA bootstrap"
    description = (
        "Registration data returned by the authoritative RDAP service selected through IANA."
    )
    documentation = "https://www.icann.org/rdap"
    homepage = "https://data.iana.org/rdap/"
    supported_targets: ClassVar[set[str]] = {"domain", "ip", "asn"}
    healthcheck_url = "https://data.iana.org/rdap/dns.json"
    min_interval = 0.25

    async def _service(self, target: Target) -> tuple[str, str]:
        if target.type == "domain":
            document = "dns.json"
            needles = [target.value.rsplit(".", 1)[-1].lower()]
        elif target.type == "ip":
            address = ipaddress.ip_address(target.value)
            document = "ipv4.json" if address.version == 4 else "ipv6.json"
            needles = []
        elif target.type == "asn":
            document = "asn.json"
            needles = []
        else:
            raise ProviderError("RDAP does not support this target", provider=self.name)
        data = await self.http.get_json(
            f"https://data.iana.org/rdap/{document}",
            provider=self.name,
            cache_ttl=86400,
            min_interval=self.min_interval,
            concurrency=1,
        )
        for service in data.get("services", []):
            if len(service) != 2 or not service[1]:
                continue
            ranges, urls = service
            matched = False
            if target.type == "domain":
                matched = any(str(needle).lower() in needles for needle in ranges)
            elif target.type == "ip":
                address = ipaddress.ip_address(target.value)
                for cidr in ranges:
                    try:
                        if address in ipaddress.ip_network(cidr):
                            matched = True
                            break
                    except ValueError:
                        continue
            else:
                number = int(target.value.upper().removeprefix("AS"))
                for item in ranges:
                    try:
                        if "-" in str(item):
                            first, last = str(item).split("-", 1)
                            matched = int(first) <= number <= int(last)
                        else:
                            matched = int(item) == number
                    except (ValueError, TypeError):
                        continue
                    if matched:
                        break
            if matched:
                return str(urls[0]).rstrip("/") + "/", document
        raise ProviderError(
            "No authoritative RDAP service found in IANA bootstrap", provider=self.name
        )

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        base, _ = await self._service(target)
        if not base.startswith("https://"):
            raise ProviderError("IANA returned a non-HTTPS RDAP service", provider=self.name)
        route = {"domain": "domain", "ip": "ip", "asn": "autnum"}[target.type]
        identifier = (
            target.value.upper().removeprefix("AS") if target.type == "asn" else target.value
        )
        url = f"{base}{route}/{quote(identifier, safe=':.')}"
        data = await self.http.get_json(
            url,
            provider=self.name,
            min_interval=self.min_interval,
            cache_ttl=3600,
            concurrency=1,
        )
        if not isinstance(data, dict) or "objectClassName" not in data:
            raise ProviderError("RDAP response is missing its object class", provider=self.name)
        return self.normalize(target, data, url)

    def normalize(self, target: Target, data: dict[str, Any], source_url: str) -> list[Evidence]:
        factory = EvidenceFactory()
        registration = {
            "object_class": data.get("objectClassName"),
            "handle": data.get("handle"),
            "ldh_name": data.get("ldhName"),
            "unicode_name": data.get("unicodeName"),
            "status": data.get("status", []),
            "events": [
                {"action": item.get("eventAction"), "date": item.get("eventDate")}
                for item in data.get("events", [])
                if isinstance(item, dict)
            ],
            "port43": data.get("port43"),
        }
        if target.type in {"ip", "asn"}:
            registration.update(
                {
                    "name": data.get("name"),
                    "type": data.get("type"),
                    "start_address": data.get("startAddress"),
                    "end_address": data.get("endAddress"),
                    "start_autnum": data.get("startAutnum"),
                    "end_autnum": data.get("endAutnum"),
                    "country": data.get("country"),
                    "parent_handle": data.get("parentHandle"),
                    "cidr0_cidrs": data.get("cidr0_cidrs", []),
                }
            )
        evidence = [
            factory.external(
                entity_type=target.type,
                entity_value=target.value,
                data_type="registration",
                value=registration,
                source="authoritative_rdap",
                provider=self.name,
                source_url=source_url,
                confidence_rule="registration_record",
            )
        ]
        registrar = self._registrar(data.get("entities", []))
        if registrar:
            evidence.append(
                factory.external(
                    entity_type=target.type,
                    entity_value=target.value,
                    data_type="registrar",
                    value=registrar,
                    source="authoritative_rdap",
                    provider=self.name,
                    source_url=source_url,
                    confidence_rule="registration_record",
                    metadata={"role": "registrar"},
                )
            )
        for server in data.get("nameservers", [])[:100]:
            if isinstance(server, dict) and (name := server.get("ldhName")):
                evidence.append(
                    factory.external(
                        entity_type=target.type,
                        entity_value=target.value,
                        data_type="registration_nameserver",
                        value=str(name).rstrip(".").lower(),
                        source="authoritative_rdap",
                        provider=self.name,
                        source_url=source_url,
                        confidence_rule="registration_record",
                    )
                )
        if secure_dns := data.get("secureDNS"):
            evidence.append(
                factory.external(
                    entity_type=target.type,
                    entity_value=target.value,
                    data_type="rdap_secure_dns",
                    value={
                        "zone_signed": secure_dns.get("zoneSigned"),
                        "delegation_signed": secure_dns.get("delegationSigned"),
                        "ds_data_present": bool(secure_dns.get("dsData")),
                        "key_data_present": bool(secure_dns.get("keyData")),
                    },
                    source="authoritative_rdap",
                    provider=self.name,
                    source_url=source_url,
                    confidence_rule="registration_record",
                )
            )
        return evidence

    @staticmethod
    def _registrar(entities: list[Any]) -> str | None:
        for entity in entities:
            if not isinstance(entity, dict) or "registrar" not in entity.get("roles", []):
                continue
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        return str(item[3])
            if handle := entity.get("handle"):
                return str(handle)
        return None
