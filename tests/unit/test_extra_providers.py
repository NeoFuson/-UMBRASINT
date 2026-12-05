from __future__ import annotations

import json

import httpx
import pytest

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.http import HTTPResult, HttpService
from umbrasint.core.models import Target, VerificationStatus
from umbrasint.core.settings import Profile, Settings
from umbrasint.providers.base import BaseProvider, CollectionContext
from umbrasint.providers.cisa_kev import CisaKevProvider
from umbrasint.providers.commoncrawl import CommonCrawlProvider
from umbrasint.providers.github import GitHubProvider
from umbrasint.providers.threatfox import ThreatFoxProvider
from umbrasint.providers.urlhaus import URLhausProvider
from umbrasint.providers.wayback import WaybackProvider
from umbrasint.security.credentials import CredentialStore


def provider(cls: type[BaseProvider]) -> BaseProvider:
    settings = Settings()
    return cls(settings, HttpService(settings.limits()), CredentialStore())


# -- CISA KEV ---------------------------------------------------------------


async def test_cisa_kev_matches_catalog_and_reports_absence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item = provider(CisaKevProvider)

    async def fake_get_json(*_args, **_kwargs):
        return {
            "catalogVersion": "2026.01",
            "dateReleased": "2026-01-01",
            "vulnerabilities": [
                {"cveID": "CVE-2024-3094", "vendorProject": "Example"},
                {"cveID": "CVE-2023-0001", "vendorProject": "Other"},
            ],
        }

    monkeypatch.setattr(item.http, "get_json", fake_get_json)
    matched = await item.collect(Target(type="cve", value="cve-2024-3094"), CollectionContext())
    assert matched[0].data_type == "cisa_kev_match"
    assert matched[0].value["matches"][0]["cveID"] == "CVE-2024-3094"
    assert matched[0].metadata["candidate_cve_sent_to_cisa"] is False

    missing = await item.collect(Target(type="cve", value="CVE-0000-0000"), CollectionContext())
    assert missing[0].data_type == "cisa_kev_lookup"
    assert missing[0].value["matches"] == []


async def test_cisa_kev_rejects_unexpected_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    item = provider(CisaKevProvider)

    async def fake_get_json(*_args, **_kwargs):
        return {"vulnerabilities": "not-a-list"}

    monkeypatch.setattr(item.http, "get_json", fake_get_json)
    with pytest.raises(ProviderError, match="unexpected schema"):
        await item.collect(Target(type="cve", value="CVE-2024-3094"), CollectionContext())


async def test_cisa_kev_catalog_larger_than_lite_limit() -> None:
    payload = {
        "catalogVersion": "2026.01",
        "dateReleased": "2026-01-01",
        "vulnerabilities": [
            {"cveID": "CVE-2024-3094", "padding": "x" * 1_100_000},
        ],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    settings = Settings()
    async with HttpService(
        settings.limits(Profile.LITE), transport=httpx.MockTransport(handler)
    ) as http:
        item = CisaKevProvider(settings, http, CredentialStore())
        evidence = await item.collect(
            Target(type="cve", value="CVE-2024-3094"), CollectionContext()
        )

    assert evidence[0].data_type == "cisa_kev_match"
    assert evidence[0].value["matches"][0]["cveID"] == "CVE-2024-3094"


# -- Common Crawl -----------------------------------------------------------


def test_commoncrawl_normalizes_ndjson_and_bounds_results() -> None:
    item = provider(CommonCrawlProvider)
    text = "\n".join(
        [
            json.dumps(
                {
                    "url": "https://example.com/a",
                    "timestamp": "20260101000000",
                    "status": "200",
                    "mime": "text/html",
                    "digest": "abc",
                }
            ),
            json.dumps({"url": "https://example.com/b", "status": "200"}),
        ]
    )
    evidence = item.normalize(
        Target(type="domain", value="example.com"),
        text,
        "https://index.commoncrawl.org/CC-MAIN-2026",
        "CC-MAIN-2026",
        1,
    )
    assert len(evidence) == 1
    assert evidence[0].data_type == "commoncrawl_capture"
    assert evidence[0].value["url"] == "https://example.com/a"
    assert evidence[0].metadata["warc_content_retrieved"] is False
    assert evidence[0].metadata["current_state_claim"] is False


def test_commoncrawl_rejects_malformed_ndjson() -> None:
    item = provider(CommonCrawlProvider)
    with pytest.raises(ProviderError, match="malformed NDJSON"):
        item.normalize(
            Target(type="domain", value="example.com"),
            "{not-json}",
            "https://index.commoncrawl.org/CC-MAIN-2026",
            "CC-MAIN-2026",
            10,
        )


async def test_commoncrawl_reports_no_capture_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item = provider(CommonCrawlProvider)

    async def fake_get_json(*_args, **_kwargs):
        return [{"id": "CC-MAIN-2026", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026"}]

    async def fake_request(*_args, **_kwargs):
        return HTTPResult(
            status_code=404,
            headers={},
            content=b"No capture for this URL",
            url="https://index.commoncrawl.org/CC-MAIN-2026",
        )

    monkeypatch.setattr(item.http, "get_json", fake_get_json)
    monkeypatch.setattr(item.http, "request", fake_request)
    evidence = await item.collect(Target(type="domain", value="example.com"), CollectionContext())
    assert evidence[0].data_type == "commoncrawl_index_lookup"
    assert evidence[0].value["status"] == "no_capture_response"
    assert evidence[0].metadata["no_result_not_safety"] is True


async def test_commoncrawl_rejects_empty_collection_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item = provider(CommonCrawlProvider)

    async def fake_get_json(*_args, **_kwargs):
        return []

    monkeypatch.setattr(item.http, "get_json", fake_get_json)
    with pytest.raises(ProviderError, match="collection list is empty"):
        await item.collect(Target(type="domain", value="example.com"), CollectionContext())


# -- GitHub -----------------------------------------------------------------


async def test_github_profile_and_repository_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item = provider(GitHubProvider)
    profile = {
        "login": "octocat",
        "id": 1,
        "type": "User",
        "html_url": "https://github.com/octocat",
        "public_repos": 1,
        "created_at": "2011-01-25T18:44:36Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "repos_url": "https://api.github.com/users/octocat/repos",
    }

    async def fake_request(*_args, **_kwargs):
        return HTTPResult(
            status_code=200,
            headers={},
            content=json.dumps(profile).encode(),
            url="https://api.github.com/users/octocat",
        )

    async def fake_get_json(*_args, **_kwargs):
        return [
            {
                "full_name": "octocat/Hello-World",
                "html_url": "https://github.com/octocat/Hello-World",
                "description": "demo",
                "language": "Python",
                "archived": False,
                "fork": False,
                "default_branch": "main",
                "pushed_at": "2026-01-01T00:00:00Z",
                "stargazers_count": 1,
            }
        ]

    monkeypatch.setattr(item.http, "request", fake_request)
    monkeypatch.setattr(item.http, "get_json", fake_get_json)
    evidence = await item.collect(Target(type="username", value="octocat"), CollectionContext())
    assert evidence[0].data_type == "github_profile"
    assert evidence[0].value["login"] == "octocat"
    assert evidence[1].data_type == "public_repository"
    assert evidence[1].entity_value == "octocat/Hello-World"


async def test_github_no_profile_and_organization_search(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item = provider(GitHubProvider)

    async def fake_request(*_args, **_kwargs):
        return HTTPResult(
            status_code=404,
            headers={},
            content=b"{}",
            url="https://api.github.com/users/missing",
        )

    async def fake_get_json(*_args, **_kwargs):
        return {
            "incomplete_results": False,
            "items": [
                {
                    "login": "example-org",
                    "id": 2,
                    "html_url": "https://github.com/example-org",
                    "score": 1.0,
                }
            ],
        }

    monkeypatch.setattr(item.http, "request", fake_request)
    monkeypatch.setattr(item.http, "get_json", fake_get_json)
    missing = await item.collect(Target(type="username", value="missing"), CollectionContext())
    assert missing[0].data_type == "github_profile_lookup"
    assert missing[0].value["http_status"] == 404

    candidates = await item.collect(
        Target(type="organization", value="Example"), CollectionContext()
    )
    assert candidates[0].data_type == "github_organization_candidate"
    assert candidates[0].entity_value == "example-org"
    assert candidates[0].verification_status is VerificationStatus.UNVERIFIED


async def test_github_rejects_invalid_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item = provider(GitHubProvider)

    async def fake_request(*_args, **_kwargs):
        return HTTPResult(
            status_code=200,
            headers={},
            content=b"{}",
            url="https://api.github.com/users/octocat",
        )

    monkeypatch.setattr(item.http, "request", fake_request)
    with pytest.raises(ProviderError, match="profile response is invalid"):
        await item.collect(Target(type="username", value="octocat"), CollectionContext())


# -- ThreatFox --------------------------------------------------------------


def test_threatfox_normalizes_matches_no_result_and_rejections() -> None:
    item = provider(ThreatFoxProvider)
    target = Target(type="domain", value="example.com")
    data = {
        "query_status": "ok",
        "data": [
            {
                "id": "1",
                "ioc": "example.com",
                "threat_type": "botnet_cc",
                "ioc_type": "domain",
                "malware": "example",
                "confidence_level": 90,
                "tags": ["c2"],
                "unexpected": "not-copied",
            }
        ],
    }
    evidence = item.normalize(target, data, "https://threatfox-api.abuse.ch/api/v1/", 10)[0]
    assert evidence.data_type == "threatfox_ioc_report"
    assert evidence.value["matches"][0]["ioc"] == "example.com"
    assert "unexpected" not in evidence.value["matches"][0]
    assert evidence.metadata["submission_performed"] is False
    assert evidence.metadata["no_result_not_safety"] is True

    missing = item.normalize(
        target, {"query_status": "no_result"}, "https://threatfox-api.abuse.ch/api/v1/", 10
    )[0]
    assert missing.value["matches"] == []
    assert missing.value["query_status"] == "no_result"

    with pytest.raises(ProviderError, match="rejected the lookup"):
        item.normalize(
            target, {"query_status": "illegal"}, "https://threatfox-api.abuse.ch/api/v1/", 10
        )


async def test_threatfox_rejects_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    item = provider(ThreatFoxProvider)

    async def fake_request(*_args, **_kwargs):
        return HTTPResult(
            status_code=200,
            headers={},
            content=b"not-json",
            url="https://threatfox-api.abuse.ch/api/v1/",
        )

    monkeypatch.setattr(item.http, "request", fake_request)
    with pytest.raises(ProviderError, match="invalid JSON"):
        await item.collect(Target(type="domain", value="example.com"), CollectionContext())


# -- URLhaus ----------------------------------------------------------------


def test_urlhaus_normalizes_ok_no_results_and_rejections() -> None:
    item = provider(URLhausProvider)
    target = Target(type="url", value="https://example.com/a")
    data = {
        "query_status": "ok",
        "id": "1",
        "url": "https://example.com/a",
        "url_status": "online",
        "host": "example.com",
        "date_added": "2026-01-01",
        "last_online": "2026-01-02",
        "threat": "malware_download",
        "blacklists": {"example": "listed"},
        "tags": ["payload"],
        "payloads": [
            {
                "id": "p1",
                "url": "https://example.com/payload",
                "url_status": "online",
                "date_added": "2026-01-01",
                "threat": "malware_download",
                "tags": ["dropper"],
                "sha256_hash": "not-copied",
            }
        ],
    }
    evidence = item.normalize(target, data, "https://urlhaus-api.abuse.ch/v1/url/", 10)[0]
    assert evidence.data_type == "urlhaus_reputation"
    assert evidence.value["related_indicators"][0]["id"] == "p1"
    assert "sha256_hash" not in evidence.value["related_indicators"][0]
    assert evidence.metadata["payload_download_performed"] is False

    missing = item.normalize(
        target, {"query_status": "no_results"}, "https://urlhaus-api.abuse.ch/v1/url/", 10
    )[0]
    assert missing.value == {"query_status": "no_results"}

    with pytest.raises(ProviderError, match="rejected the lookup"):
        item.normalize(
            target, {"query_status": "illegal"}, "https://urlhaus-api.abuse.ch/v1/url/", 10
        )


# -- Wayback ----------------------------------------------------------------


def test_wayback_normalizes_rows_and_handles_empty_or_invalid_data() -> None:
    item = provider(WaybackProvider)
    target = Target(type="domain", value="example.com")
    data = [
        ["timestamp", "original", "statuscode", "mimetype", "digest"],
        ["20260101000000", "https://example.com/", "200", "text/html", "abc"],
        ["20260102000000", "https://example.com/b", "200", "text/html", "def"],
    ]
    evidence = item.normalize(target, data, 1)
    assert len(evidence) == 1
    assert evidence[0].data_type == "wayback_capture"
    assert evidence[0].value["original"] == "https://example.com/"
    assert evidence[0].metadata["save_page_now_used"] is False
    assert evidence[0].metadata["current_state_claim"] is False

    assert item.normalize(target, [], 10) == []
    with pytest.raises(ProviderError, match="header row is missing"):
        item.normalize(target, [{"not": "a list"}], 10)


async def test_wayback_rejects_unexpected_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item = provider(WaybackProvider)

    async def fake_get_json(*_args, **_kwargs):
        return {"unexpected": True}

    monkeypatch.setattr(item.http, "get_json", fake_get_json)
    with pytest.raises(ProviderError, match="unexpected response"):
        await item.collect(Target(type="domain", value="example.com"), CollectionContext())
