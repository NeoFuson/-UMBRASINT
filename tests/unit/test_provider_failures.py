"""Offline provider failure-path tests using httpx.MockTransport.

These tests never contact a real endpoint. They verify that HTTP failures are
isolated per provider and that empty/absent results are not confused with
transport or parsing failures.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest

from umbrasint.core.http import HttpService
from umbrasint.core.models import Target
from umbrasint.core.settings import Profile, Settings
from umbrasint.providers.base import BaseProvider, CollectionContext
from umbrasint.providers.crtsh import CrtShProvider
from umbrasint.providers.shodan_internetdb import ShodanInternetDBProvider
from umbrasint.security.credentials import CredentialStore


def _service(
    handler: Callable[[httpx.Request], httpx.Response],
    profile: Profile = Profile.BALANCED,
) -> tuple[Settings, HttpService]:
    settings = Settings()
    return settings, HttpService(settings.limits(profile), transport=httpx.MockTransport(handler))


def _provider(cls: type[BaseProvider], settings: Settings, http: HttpService) -> BaseProvider:
    return cls(settings, http, CredentialStore())


async def test_http_429_marks_provider_rate_limited() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"error": "slow down"})

    settings, http = _service(handler)
    async with http:
        item = _provider(ShodanInternetDBProvider, settings, http)
        outcome = await item.run(Target(type="ip", value="1.1.1.1"), CollectionContext())

    assert outcome.run is not None
    assert outcome.run.status == "rate_limited"
    assert outcome.issue is not None
    assert outcome.issue.code == "rate_limited"


async def test_http_500_marks_provider_failed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    settings, http = _service(handler)
    async with http:
        item = _provider(ShodanInternetDBProvider, settings, http)
        outcome = await item.run(Target(type="ip", value="1.1.1.1"), CollectionContext())

    assert outcome.run is not None
    assert outcome.run.status == "failed"
    assert outcome.issue is not None
    assert outcome.issue.code == "provider_error"
    assert "HTTP 500" in outcome.issue.message


async def test_timeout_marks_provider_failed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    settings, http = _service(handler)
    async with http:
        item = _provider(ShodanInternetDBProvider, settings, http)
        outcome = await item.run(Target(type="ip", value="1.1.1.1"), CollectionContext())

    assert outcome.run is not None
    assert outcome.run.status == "failed"
    assert outcome.issue is not None
    assert "Network request failed" in outcome.issue.message


async def test_invalid_json_marks_provider_failed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not-json")

    settings, http = _service(handler)
    async with http:
        item = _provider(ShodanInternetDBProvider, settings, http)
        outcome = await item.run(Target(type="ip", value="1.1.1.1"), CollectionContext())

    assert outcome.run is not None
    assert outcome.run.status == "failed"
    assert outcome.issue is not None
    assert "invalid JSON" in outcome.issue.message


async def test_empty_result_is_completed_not_failed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"[]")

    settings, http = _service(handler)
    async with http:
        item = _provider(CrtShProvider, settings, http)
        outcome = await item.run(Target(type="domain", value="example.com"), CollectionContext())

    assert outcome.run is not None
    assert outcome.run.status == "completed"
    assert outcome.evidence == []
    assert outcome.issue is None


async def test_http_404_is_explicit_absence_not_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, content=b"")

    settings, http = _service(handler)
    async with http:
        item = _provider(ShodanInternetDBProvider, settings, http)
        outcome = await item.run(Target(type="ip", value="192.0.2.1"), CollectionContext())

    assert outcome.run is not None
    assert outcome.run.status == "completed"
    assert outcome.issue is None
    assert outcome.evidence[0].data_type == "shodan_internetdb_lookup"
    assert outcome.evidence[0].value["status"] == "no_record_returned"


async def test_missing_optional_fields_are_tolerated() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ip": "1.1.1.1"})

    settings, http = _service(handler)
    async with http:
        item = _provider(ShodanInternetDBProvider, settings, http)
        outcome = await item.run(Target(type="ip", value="1.1.1.1"), CollectionContext())

    assert outcome.run is not None
    assert outcome.run.status == "completed"
    assert outcome.issue is None
    assert outcome.evidence[0].value["ports"] == []
    assert outcome.evidence[0].value["hostnames"] == []


async def test_unexpected_schema_is_a_provider_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": True})

    settings, http = _service(handler)
    async with http:
        item = _provider(CrtShProvider, settings, http)
        outcome = await item.run(Target(type="domain", value="example.com"), CollectionContext())

    assert outcome.run is not None
    assert outcome.run.status == "failed"
    assert outcome.issue is not None
    assert outcome.issue.code == "provider_error"
    assert "unexpected JSON document" in outcome.issue.message


async def test_unexpected_adapter_exception_is_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={})

    settings, http = _service(handler)
    item = _provider(CrtShProvider, settings, http)

    async def boom(*_args: object, **_kwargs: object) -> list[object]:
        raise RuntimeError("internal adapter bug")

    monkeypatch.setattr(item, "collect", boom)
    outcome = await item.run(Target(type="domain", value="example.com"), CollectionContext())

    assert outcome.run is not None
    assert outcome.run.status == "failed"
    assert outcome.issue is not None
    assert outcome.issue.code == "adapter_error"
    assert "internal adapter bug" not in outcome.issue.message
