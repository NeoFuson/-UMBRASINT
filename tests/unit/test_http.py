import json

import httpx
import pytest

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.http import MAX_RESPONSE_SIZE_CEILING, HttpService
from umbrasint.core.settings import PROFILES, Profile


@pytest.mark.asyncio
async def test_json_request_and_oversized_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/large":
            return httpx.Response(200, content=b"x" * 2000)
        return httpx.Response(200, json={"real": True})

    limits = PROFILES[Profile.LITE].model_copy(update={"max_response_size": 1024})
    async with HttpService(limits, transport=httpx.MockTransport(handler)) as http:
        assert await http.get_json("https://provider.test/data", provider="test") == {"real": True}
        with pytest.raises(ProviderError, match="size limit"):
            await http.get_json("https://provider.test/large", provider="test")


@pytest.mark.asyncio
async def test_per_request_response_size_override_is_bounded() -> None:
    body = {"data": "x" * 1_100_000}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=body)

    limits = PROFILES[Profile.LITE]
    async with HttpService(limits, transport=httpx.MockTransport(handler)) as http:
        with pytest.raises(ProviderError, match="size limit"):
            await http.get_json("https://provider.test/catalog", provider="test")
        value = await http.get_json(
            "https://provider.test/catalog",
            provider="test",
            max_response_size=2_000_000,
        )
        assert value["data"].startswith("x")
        assert http._response_limit(10**12) == MAX_RESPONSE_SIZE_CEILING


@pytest.mark.asyncio
async def test_non_idempotent_failure_is_never_retried() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    async with HttpService(PROFILES[Profile.LITE], transport=httpx.MockTransport(handler)) as http:
        with pytest.raises(ProviderError) as error:
            await http.request("POST", "https://provider.test/lookup", provider="test", attempts=4)
    assert calls == 1
    assert error.value.status_code == 500


@pytest.mark.asyncio
async def test_retry_after_and_malformed_json(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    async def no_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr("umbrasint.core.http.asyncio.sleep", no_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        if request.url.path == "/bad":
            return httpx.Response(200, content=b"not-json")
        return httpx.Response(200, content=json.dumps({"ok": True}))

    async with HttpService(PROFILES[Profile.LITE], transport=httpx.MockTransport(handler)) as http:
        assert await http.get_json("https://provider.test/retry", provider="test") == {"ok": True}
        assert calls == 2
        assert http.retry_count("test") == 1
        with pytest.raises(ProviderError, match="valid JSON"):
            await http.get_json("https://provider.test/bad", provider="test")


@pytest.mark.asyncio
async def test_only_https_provider_endpoints() -> None:
    async with HttpService(PROFILES[Profile.LITE]) as http:
        with pytest.raises(ProviderError, match="HTTPS"):
            await http.request("GET", "http://provider.test", provider="test")
