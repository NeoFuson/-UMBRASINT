from __future__ import annotations

import pytest

from umbrasint.core.http import HttpService
from umbrasint.core.models import Target, VerificationStatus
from umbrasint.core.settings import Settings
from umbrasint.providers.abuseipdb import AbuseIPDBProvider
from umbrasint.providers.base import BaseProvider
from umbrasint.providers.otx import OTXProvider
from umbrasint.providers.shodan import ShodanProvider
from umbrasint.providers.virustotal import VirusTotalProvider
from umbrasint.security.credentials import CredentialStore


class StaticCredentials(CredentialStore):
    def __init__(self, secrets: dict[str, str] | None = None) -> None:
        self.secrets = secrets or {}

    def get(self, provider: str) -> str | None:
        return self.secrets.get(provider)


def make_provider(
    provider_class: type[BaseProvider], secrets: dict[str, str] | None = None
) -> BaseProvider:
    settings = Settings(providers={provider_class.name: True})
    return provider_class(
        settings,
        HttpService(settings.limits()),
        StaticCredentials(secrets),
    )


@pytest.mark.parametrize(
    ("provider_class", "targets", "requires_key"),
    [
        (OTXProvider, {"domain", "ip", "url"}, False),
        (AbuseIPDBProvider, {"ip"}, True),
        (VirusTotalProvider, {"domain", "hash", "ip", "url"}, True),
        (ShodanProvider, {"ip"}, True),
    ],
)
def test_provider_contract_and_limitations(
    provider_class: type[BaseProvider], targets: set[str], requires_key: bool
) -> None:
    item = make_provider(provider_class)
    metadata = item.get_metadata()
    assert metadata["supported_targets"] == sorted(targets)
    assert metadata["requires_api_key"] is requires_key
    assert metadata["no_result_not_safety"] is True
    assert item.healthcheck_url is None
    assert item.active_submission is (provider_class is VirusTotalProvider)


def test_quota_pacing_and_otx_anonymous_access_are_explicit() -> None:
    otx = make_provider(OTXProvider)
    virustotal = make_provider(VirusTotalProvider)
    shodan = make_provider(ShodanProvider)
    assert "unreliable" in otx.description
    assert otx.get_metadata()["anonymous_access_unreliable"] is True
    assert virustotal.min_interval == 15
    assert virustotal.get_metadata()["queried_ioc_shared"] is True
    assert virustotal.get_metadata()["queried_ioc_may_be_scanned"] is True
    assert shodan.min_interval == 1


def test_header_authentication_and_shodan_query_key_separation() -> None:
    assert make_provider(OTXProvider).auth_headers() == {"Accept": "application/json"}
    assert make_provider(OTXProvider, {"otx": "otx-secret"}).auth_headers() == {
        "Accept": "application/json",
        "X-OTX-API-KEY": "otx-secret",
    }
    assert make_provider(AbuseIPDBProvider, {"abuseipdb": "abuse-secret"}).auth_headers() == {
        "Accept": "application/json",
        "Key": "abuse-secret",
    }
    assert make_provider(VirusTotalProvider, {"virustotal": "vt-secret"}).auth_headers() == {
        "Accept": "application/json",
        "x-apikey": "vt-secret",
    }
    shodan = make_provider(ShodanProvider, {"shodan": "shodan-secret"})
    assert shodan.auth_headers() == {}
    assert "shodan-secret" not in str(shodan.get_metadata())


def test_otx_normalization_bounds_and_summarizes_real_pulse_fields() -> None:
    item = make_provider(OTXProvider)
    target = Target(type="domain", value="example.com")
    data = {
        "indicator": "example.com",
        "type": "domain",
        "reputation": 0,
        "pulse_info": {
            "count": 2,
            "pulses": [
                {
                    "id": "pulse-1",
                    "name": "Example pulse",
                    "author_name": "researcher",
                    "tags": ["phishing"],
                    "references": ["https://example.invalid/reference"],
                    "unneeded_nested_field": {"not": "copied"},
                },
                {"id": "pulse-2", "name": "Second pulse"},
            ],
        },
        "sections": ["general", "geo"],
        "validation": [],
        "false_positive": [],
    }
    evidence = item.normalize(target, data, "https://otx.test/general", limit=1)[0]
    assert evidence.data_type == "otx_general"
    assert evidence.value["indicator"] == "example.com"
    assert evidence.value["pulse_count"] == 2
    assert evidence.value["pulses"] == [
        {
            "id": "pulse-1",
            "name": "Example pulse",
            "description": None,
            "author_name": "researcher",
            "created": None,
            "modified": None,
            "tags": ["phishing"],
            "references": ["https://example.invalid/reference"],
            "adversary": None,
            "targeted_countries": [],
            "malware_families": [],
            "attack_ids": [],
        }
    ]
    assert evidence.metadata["pulses_truncated"] is True
    assert evidence.metadata["no_result_not_safety"] is True
    assert evidence.verification_status is VerificationStatus.EXTERNALLY_REPORTED


def test_abuseipdb_normalization_preserves_nullable_and_reported_fields() -> None:
    item = make_provider(AbuseIPDBProvider)
    evidence = item.normalize(
        Target(type="ip", value="192.0.2.1"),
        {
            "ipAddress": "192.0.2.1",
            "isPublic": True,
            "ipVersion": 4,
            "isWhitelisted": None,
            "abuseConfidenceScore": 42,
            "countryCode": "ZZ",
            "usageType": "Data Center/Web Hosting/Transit",
            "isp": "Example ISP",
            "domain": "example.com",
            "hostnames": ["host.example.com"],
            "isTor": False,
            "totalReports": 7,
            "numDistinctUsers": 3,
            "lastReportedAt": "2026-01-02T03:04:05+00:00",
        },
        "https://api.abuseipdb.com/api/v2/check",
    )[0]
    assert evidence.value["abuse_confidence_score"] == 42
    assert evidence.value["is_whitelisted"] is None
    assert evidence.value["total_reports"] == 7
    assert evidence.value["num_distinct_users"] == 3
    assert evidence.metadata["max_age_in_days"] == 90
    assert evidence.metadata["verbose"] is False
    assert evidence.metadata["confidence_score_not_verdict"] is True


def test_virustotal_normalization_retains_statistics_without_making_a_verdict() -> None:
    item = make_provider(VirusTotalProvider)
    stats = {"harmless": 10, "malicious": 1, "suspicious": 0, "undetected": 20}
    results = {"Example Engine": {"category": "undetected", "result": None}}
    evidence = item.normalize(
        Target(type="domain", value="example.com"),
        {
            "id": "example.com",
            "type": "domain",
            "attributes": {
                "reputation": 3,
                "total_votes": {"harmless": 2, "malicious": 0},
                "last_analysis_date": 1_700_000_000,
                "last_modification_date": 1_700_000_100,
                "last_analysis_stats": stats,
                "last_analysis_results": results,
                "registrar": "Example Registrar",
                "creation_date": 1_000_000_000,
            },
        },
        "https://www.virustotal.com/api/v3/domains/example.com",
    )[0]
    assert evidence.value["last_analysis_stats"] == stats
    assert evidence.value["last_analysis_results"] == results
    assert evidence.value["registrar"] == "Example Registrar"
    assert evidence.metadata["analysis_stats_not_verdict"] is True
    assert evidence.metadata["queried_ioc_shared"] is True
    assert "maliciousness" not in evidence.value
    assert "safe" not in evidence.value


def test_virustotal_url_identifier_is_urlsafe_and_unpadded() -> None:
    identifier = VirusTotalProvider._url_id("https://example.com/a?x=1")
    assert identifier == "aHR0cHM6Ly9leGFtcGxlLmNvbS9hP3g9MQ"
    assert "=" not in identifier


def test_shodan_normalization_summarizes_services_and_keeps_key_out_of_provenance() -> None:
    item = make_provider(ShodanProvider, {"shodan": "do-not-copy"})
    source_url = "https://api.shodan.io/shodan/host/192.0.2.1"
    evidence = item.normalize(
        Target(type="ip", value="192.0.2.1"),
        {
            "ip_str": "192.0.2.1",
            "org": "Example Org",
            "isp": "Example ISP",
            "asn": "AS64500",
            "hostnames": ["host.example.com"],
            "domains": ["example.com"],
            "ports": [443, 22],
            "last_update": "2026-01-02T03:04:05.000000",
            "data": [
                {
                    "port": 443,
                    "transport": "tcp",
                    "product": "Example HTTP",
                    "version": "1.2",
                    "cpe": ["cpe:/a:example:http"],
                    "timestamp": "2026-01-02T03:04:05.000000",
                    "data": "HTTP/1.1 200 OK",
                    "unneeded_nested_field": {"not": "copied"},
                },
                {"port": 22, "transport": "tcp"},
            ],
        },
        source_url,
        limit=1,
    )[0]
    assert evidence.value["ports"] == [443, 22]
    assert evidence.value["services"] == [
        {
            "port": 443,
            "transport": "tcp",
            "product": "Example HTTP",
            "version": "1.2",
            "cpe": ["cpe:/a:example:http"],
            "timestamp": "2026-01-02T03:04:05.000000",
            "banner": "HTTP/1.1 200 OK",
        }
    ]
    assert evidence.metadata["services_truncated"] is True
    assert evidence.metadata["crawl_data_may_be_stale"] is True
    assert evidence.source_url == source_url
    assert "do-not-copy" not in evidence.model_dump_json()
