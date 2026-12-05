from __future__ import annotations

from umbrasint.core.http import HttpService
from umbrasint.core.models import Target, VerificationStatus
from umbrasint.core.settings import Settings
from umbrasint.providers.base import BaseProvider
from umbrasint.providers.bgpview import BGPViewProvider
from umbrasint.providers.epss import EPSSProvider
from umbrasint.providers.gitlab import GitLabProvider
from umbrasint.providers.hackernews import HackerNewsProvider
from umbrasint.providers.hackertarget import HackerTargetProvider
from umbrasint.providers.hibp import HIBPProvider
from umbrasint.providers.ipwhois import IPWhoisProvider
from umbrasint.providers.malwarebazaar import MalwareBazaarProvider
from umbrasint.providers.mnemonic import MnemonicPassiveDNSProvider
from umbrasint.providers.nvd import NVDProvider
from umbrasint.providers.osv import OSVProvider
from umbrasint.providers.peeringdb import PeeringDBProvider
from umbrasint.providers.registry import PROVIDER_CLASSES
from umbrasint.providers.shodan_internetdb import ShodanInternetDBProvider
from umbrasint.providers.urlscan import URLScanProvider
from umbrasint.security.credentials import CredentialStore


def provider(cls: type[BaseProvider]) -> BaseProvider:
    settings = Settings()
    return cls(settings, HttpService(settings.limits()), CredentialStore())


def test_keyless_providers_are_registered_and_enabled_by_default() -> None:
    names = {
        "shodan_internetdb",
        "ipwhois",
        "mnemonic",
        "nvd",
        "epss",
        "osv",
        "peeringdb",
        "gitlab",
        "hackernews",
        "hackertarget",
        "urlscan",
    }
    assert names <= set(PROVIDER_CLASSES)
    settings = Settings()
    for name in names - {"hackertarget"}:
        assert settings.provider_enabled(name) is True
    assert settings.provider_enabled("hackertarget") is False


def test_shodan_internetdb_normalization() -> None:
    evidence = provider(ShodanInternetDBProvider).normalize(
        Target(type="ip", value="192.0.2.10"),
        {
            "ip": "192.0.2.10",
            "ports": [80, 443],
            "hostnames": ["host.example.com"],
            "cpes": ["cpe:/a:example:server"],
            "tags": ["cdn"],
            "vulns": ["CVE-2024-0001"],
        },
        "https://internetdb.shodan.io/192.0.2.10",
    )[0]
    assert evidence.data_type == "shodan_internetdb_host"
    assert evidence.value["ports"] == [80, 443]
    assert evidence.value["vulns"] == ["CVE-2024-0001"]
    assert evidence.metadata["keyless"] is True
    assert evidence.verification_status is VerificationStatus.EXTERNALLY_REPORTED


def test_ipwhois_normalization_and_no_result() -> None:
    item = provider(IPWhoisProvider)
    evidence = item.normalize(
        Target(type="ip", value="192.0.2.10"),
        {
            "ip": "192.0.2.10",
            "success": True,
            "type": "IPv4",
            "country": "Example",
            "country_code": "EX",
            "city": "Example City",
            "latitude": 1.23,
            "longitude": 4.56,
            "connection": {
                "asn": 64500,
                "org": "Example Org",
                "isp": "Example ISP",
                "domain": "example.com",
            },
            "timezone": {"id": "UTC", "abbr": "UTC", "utc": "+00:00"},
        },
        "https://ipwho.is/192.0.2.10",
    )[0]
    assert evidence.data_type == "ip_geolocation"
    assert evidence.value["connection"]["asn"] == 64500
    assert evidence.metadata["geolocation_is_approximate"] is True

    missing = item.normalize(
        Target(type="ip", value="192.0.2.10"),
        {"success": False, "message": "Reserved range"},
        "https://ipwho.is/192.0.2.10",
    )[0]
    assert missing.data_type == "ipwhois_lookup"
    assert missing.value["status"] == "no_result_returned"


def test_mnemonic_passive_dns_normalization() -> None:
    evidence = provider(MnemonicPassiveDNSProvider).normalize(
        Target(type="domain", value="example.com"),
        {
            "responseCode": 200,
            "count": 3,
            "data": [
                {
                    "query": "example.com",
                    "answer": "192.0.2.10",
                    "rrtype": "a",
                    "rrclass": "in",
                    "times": 7,
                    "firstSeenTimestamp": 1_700_000_000_000,
                    "lastSeenTimestamp": 1_700_003_600_000,
                    "minTtl": 300,
                    "maxTtl": 300,
                    "tlp": "white",
                    "flags": [],
                }
            ],
        },
        "https://api.mnemonic.no/pdns/v3/example.com",
    )[0]
    assert evidence.data_type == "passive_dns_record"
    assert evidence.value["answer"] == "192.0.2.10"
    assert evidence.value["first_seen"].endswith("+00:00")
    assert evidence.verification_status is VerificationStatus.HISTORICAL
    assert evidence.metadata["records_truncated"] is True


def test_nvd_normalization_extracts_scores_weaknesses_and_configurations() -> None:
    evidence = provider(NVDProvider).normalize(
        Target(type="cve", value="CVE-2024-3094"),
        {
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-3094",
                        "sourceIdentifier": "secalert@redhat.com",
                        "published": "2024-03-29T17:15:21.150",
                        "lastModified": "2026-11-23T14:17:21.190",
                        "vulnStatus": "Modified",
                        "descriptions": [
                            {"lang": "en", "value": "Malicious code in upstream tarballs."}
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "source": "nvd@nist.gov",
                                    "type": "Primary",
                                    "cvssData": {
                                        "version": "3.1",
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                        "baseScore": 10.0,
                                        "baseSeverity": "CRITICAL",
                                    },
                                    "exploitabilityScore": 3.9,
                                    "impactScore": 6.0,
                                }
                            ]
                        },
                        "weaknesses": [
                            {
                                "description": [
                                    {"lang": "en", "value": "CWE-506"},
                                    {"lang": "en", "value": "CWE-506"},
                                ]
                            }
                        ],
                        "references": [
                            {
                                "url": "https://example.test/advisory",
                                "source": "example",
                                "tags": ["Vendor Advisory"],
                            }
                        ],
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "criteria": "cpe:2.3:a:example:lib:5.6.0:*:*:*:*:*:*:*",
                                                "vulnerable": True,
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                }
            ],
        },
        "CVE-2024-3094",
    )[0]
    assert evidence.data_type == "nvd_cve_record"
    assert evidence.value["description"] == "Malicious code in upstream tarballs."
    assert evidence.value["metrics"][0]["base_score"] == 10.0
    assert evidence.value["weaknesses"] == ["CWE-506"]
    assert evidence.value["references"][0]["tags"] == ["Vendor Advisory"]
    assert evidence.value["configurations"][0]["vulnerable"] is True


def test_epss_normalization() -> None:
    evidence = provider(EPSSProvider).normalize(
        Target(type="cve", value="CVE-2024-3094"),
        {
            "status": "OK",
            "version": "1.0",
            "access": "public",
            "total": 1,
            "data": [
                {
                    "cve": "CVE-2024-3094",
                    "epss": "0.909000000",
                    "percentile": "0.998050000",
                    "date": "2026-12-01",
                }
            ],
        },
        "CVE-2024-3094",
    )[0]
    assert evidence.data_type == "epss_score"
    assert evidence.value["epss"] == 0.909
    assert evidence.value["percentile"] == 0.99805
    assert evidence.metadata["probability_not_verdict"] is True


def test_osv_normalization_bounds_affected_packages() -> None:
    evidence = provider(OSVProvider).normalize(
        Target(type="cve", value="CVE-2024-3094"),
        {
            "id": "CVE-2024-3094",
            "summary": "Xz malicious code",
            "details": "Details",
            "aliases": ["GHSA-rxwq-x6h5-x525"],
            "published": "2024-03-29T16:51:12Z",
            "modified": "2026-11-24T20:45:42Z",
            "database_specific": {"cwe_ids": ["CWE-506"]},
            "references": [{"type": "WEB", "url": "https://example.test/advisory"}],
            "affected": [
                {
                    "package": {
                        "ecosystem": "Debian",
                        "name": "xz-utils",
                        "purl": "pkg:deb/debian/xz-utils",
                    },
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "5.6.1"}],
                        }
                    ],
                    "versions": ["5.6.0"],
                }
            ],
        },
        "CVE-2024-3094",
    )[0]
    assert evidence.data_type == "osv_record"
    assert evidence.value["cwe_ids"] == ["CWE-506"]
    assert evidence.value["affected"][0]["package"]["name"] == "xz-utils"
    assert evidence.value["affected"][0]["ranges"][0]["events"][1]["fixed"] == "5.6.1"


def test_peeringdb_normalization() -> None:
    evidence = provider(PeeringDBProvider).normalize(
        Target(type="asn", value="AS15169"),
        {
            "data": [
                {
                    "asn": 15169,
                    "name": "Google LLC",
                    "aka": "Google",
                    "website": "https://about.google/",
                    "info_type": "Content",
                    "info_types": ["Content"],
                    "info_prefixes4": 15000,
                    "info_prefixes6": 10000,
                    "ix_count": 152,
                    "fac_count": 135,
                    "irr_as_set": "RADB::AS-GOOGLE",
                    "social_media": [{"service": "website", "identifier": "https://about.google/"}],
                }
            ]
        },
        "15169",
    )[0]
    assert evidence.data_type == "peeringdb_network"
    assert evidence.value["name"] == "Google LLC"
    assert evidence.value["ix_count"] == 152
    assert evidence.metadata["self_reported_by_network"] is True


def test_gitlab_profile_and_group_candidates() -> None:
    item = provider(GitLabProvider)
    profile = item.normalize_user(
        Target(type="username", value="gitlab"),
        [
            {
                "id": 397121,
                "username": "gitlab",
                "name": "GitLab",
                "state": "active",
                "web_url": "https://gitlab.com/gitlab",
            }
        ],
    )[0]
    assert profile.data_type == "gitlab_profile"
    assert profile.value["web_url"] == "https://gitlab.com/gitlab"

    group = item.normalize_groups(
        Target(type="organization", value="Example"),
        [
            {
                "id": 1,
                "name": "Example",
                "path": "example",
                "full_path": "example",
                "web_url": "https://gitlab.com/example",
                "visibility": "public",
            }
        ],
    )[0]
    assert group.data_type == "gitlab_group_candidate"
    assert group.verification_status is VerificationStatus.UNVERIFIED


def test_hackernews_profile_normalization() -> None:
    evidence = provider(HackerNewsProvider).normalize(
        Target(type="username", value="pg"),
        {
            "id": "pg",
            "created": 1_160_418_092,
            "karma": 157316,
            "about": "Bug fixer.",
            "submitted": [1, 2, 3],
        },
        "https://hacker-news.firebaseio.com/v0/user/pg.json",
    )[0]
    assert evidence.data_type == "hackernews_profile"
    assert evidence.value["karma"] == 157316
    assert evidence.value["submitted_count"] == 3
    assert evidence.value["created"].endswith("+00:00")


def test_hackertarget_filters_out_of_scope_and_reports_no_result() -> None:
    item = provider(HackerTargetProvider)
    evidence = item.normalize(
        Target(type="domain", value="example.com"),
        "www.example.com,192.0.2.10\nevil.invalid,192.0.2.11\nexample.com,192.0.2.12\n",
        "https://api.hackertarget.com/hostsearch/",
    )
    assert {entry.entity_value for entry in evidence} == {"www.example.com", "example.com"}
    assert all(entry.provider == "hackertarget" for entry in evidence)

    missing = item.normalize(
        Target(type="domain", value="example.com"),
        "No matches",
        "https://api.hackertarget.com/hostsearch/",
    )[0]
    assert missing.data_type == "hackertarget_lookup"


def test_urlscan_search_is_keyless_and_not_an_active_submission() -> None:
    item = provider(URLScanProvider)
    metadata = item.get_metadata()
    assert metadata["requires_api_key"] is False
    assert metadata["active_submission"] is False
    assert metadata["free_keyless_search"] is True
    assert metadata["submission_requires_consent"] is True
    evidence = item.normalize(
        Target(type="domain", value="example.com"),
        {
            "search_date_limit_days": 30,
            "results": [
                {
                    "_id": "scan-id",
                    "task": {"url": "https://example.com/"},
                    "page": {"url": "https://example.com/"},
                    "stats": {"requests": 2},
                    "verdicts": {},
                    "result": "https://urlscan.io/result/scan-id/",
                }
            ],
        },
        10,
    )[0]
    assert evidence.data_type == "urlscan_historical_result"
    assert evidence.metadata["new_scan_submitted"] is False


def test_malwarebazaar_normalizes_metadata_and_missing_results() -> None:
    item = provider(MalwareBazaarProvider)
    found = item.normalize(
        Target(type="hash", value="44d88612fea8a8f36de82e1278abb02f"),
        {
            "query_status": "ok",
            "data": [
                {
                    "sha256_hash": "a" * 64,
                    "sha1_hash": "b" * 40,
                    "md5_hash": "44d88612fea8a8f36de82e1278abb02f",
                    "file_name": "sample.exe",
                    "file_type": "exe",
                    "file_size": 1234,
                    "signature": "Example.Family",
                    "first_seen": "2024-01-01 00:00:00",
                    "last_seen": "2024-01-02 00:00:00",
                    "tags": ["dropper"],
                    "comment": "<b>public note</b>",
                }
            ],
        },
        10,
    )
    assert len(found) == 1
    assert found[0].data_type == "malwarebazaar_hash"
    assert found[0].value["signature"] == "Example.Family"
    assert found[0].metadata["metadata_not_verdict"] is True
    assert found[0].metadata["sample_metadata_not_execution"] is True

    missing = item.normalize(
        Target(type="hash", value="44d88612fea8a8f36de82e1278abb02f"),
        {"query_status": "hash_not_found"},
        10,
    )[0]
    assert missing.data_type == "malwarebazaar_lookup"
    assert missing.value["query_status"] == "hash_not_found"
    assert missing.metadata["not_found_is_not_safety"] is True


def test_hibp_normalizes_public_breach_records_without_secrets() -> None:
    item = provider(HIBPProvider)
    evidence = item.normalize(
        Target(type="email", value="analyst@example.com"),
        [
            {
                "Name": "ExampleBreach",
                "Title": "Example Breach",
                "Domain": "example.com",
                "BreachDate": "2024-01-01",
                "AddedDate": "2024-01-02T00:00:00Z",
                "ModifiedDate": "2024-01-03T00:00:00Z",
                "PwnCount": 1000,
                "DataClasses": ["Email addresses", "Passwords"],
                "IsVerified": True,
                "IsFabricated": False,
                "IsSensitive": False,
                "IsRetired": False,
                "IsSpamList": False,
                "IsMalware": False,
                "Description": "<p>Example &amp; public breach.</p>",
            }
        ],
        10,
    )[0]
    assert evidence.data_type == "hibp_breach"
    assert evidence.value["name"] == "ExampleBreach"
    assert evidence.value["pwn_count"] == 1000
    assert evidence.value["description"] == "Example & public breach."
    assert evidence.metadata["breach_exposure_not_account_compromise"] is True
    assert evidence.metadata["password_or_secret_not_returned"] is True
    assert evidence.source_url.endswith("#ExampleBreach")


def test_bgpview_normalizes_asn_and_ip_routing_observations() -> None:
    item = provider(BGPViewProvider)
    asn_evidence = item.normalize_asn(
        Target(type="asn", value="AS64500"),
        {
            "asn": 64500,
            "name": "EXAMPLE-AS",
            "description_short": "Example network",
            "country_code": "EX",
            "website": "https://example.com/",
            "email_contacts": ["noc@example.com"],
            "abuse_contacts": ["abuse@example.com"],
            "rir_allocation": {
                "rir_name": "EXAMPLE-RIR",
                "date_allocated": "2024-01-01T00:00:00Z",
                "allocation_status": "assigned",
            },
        },
        {
            "ipv4_prefixes": [
                {"prefix": "192.0.2.0/24", "ip": "192.0.2.0", "cidr": 24},
                {"prefix": "192.0.2.0/24", "ip": "192.0.2.0", "cidr": 24},
            ]
        },
        10,
    )
    assert asn_evidence[0].data_type == "bgpview_asn"
    assert asn_evidence[0].value["rir"] == "EXAMPLE-RIR"
    assert len([entry for entry in asn_evidence if entry.data_type == "bgpview_prefix"]) == 1
    assert asn_evidence[0].metadata["routing_observation_not_ownership"] is True

    ip_evidence = item.normalize_ip(
        Target(type="ip", value="192.0.2.10"),
        {
            "rir_allocation": {
                "rir_name": "EXAMPLE-RIR",
                "country_code": "EX",
                "date_allocated": "2024-01-01T00:00:00Z",
                "allocation_status": "assigned",
            },
            "prefixes": [
                {
                    "prefix": "192.0.2.0/24",
                    "ip": "192.0.2.0",
                    "cidr": 24,
                    "asn": {
                        "asn": 64500,
                        "name": "EXAMPLE-AS",
                        "description_short": "Example network",
                        "country_code": "EX",
                    },
                }
            ],
        },
        10,
    )
    assert ip_evidence[0].data_type == "bgpview_ip"
    assert ip_evidence[0].value["prefix_count"] == 1
    assert ip_evidence[1].data_type == "bgpview_ip_prefix"
    assert ip_evidence[1].value["asn"] == 64500
