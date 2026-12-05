import httpx
import pytest

from umbrasint.core.exceptions import SafetyError
from umbrasint.core.settings import Settings
from umbrasint.modules.url.inspector import SafeWebInspector
from umbrasint.security.ssrf import (
    PinnedPublicTransport,
    ResolvedDestination,
    resolve_public_url,
    validate_public_address,
)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "224.0.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
    ],
)
def test_non_public_addresses_are_blocked(address: str) -> None:
    with pytest.raises(SafetyError):
        validate_public_address(address)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/admin",
        "http://metadata.google.internal/latest",
        "https://printer.local/",
        "file:///etc/passwd",
    ],
)
async def test_internal_hostnames_and_schemes_are_blocked(url: str) -> None:
    with pytest.raises(SafetyError):
        await resolve_public_url(url)


@pytest.mark.asyncio
async def test_mixed_public_and_private_dns_answers_are_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda *args: [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ],
    )
    with pytest.raises(SafetyError, match="non-public"):
        await resolve_public_url("https://rebinding.example/")


class CaptureTransport(httpx.AsyncBaseTransport):
    def __init__(self):
        self.captured = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.captured = request
        return httpx.Response(200, request=request)


@pytest.mark.asyncio
async def test_transport_pins_ip_and_preserves_host_and_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = ResolvedDestination("example.com", 443, ("93.184.216.34",), "93.184.216.34")

    async def fake_resolve(url: str, timeout: float = 8):
        return destination

    monkeypatch.setattr("umbrasint.security.ssrf.resolve_public_url", fake_resolve)
    transport = PinnedPublicTransport()
    capture = CaptureTransport()
    await transport._transport.aclose()
    transport._transport = capture
    response = await transport.handle_async_request(
        httpx.Request("GET", "https://example.com/path")
    )
    assert response.status_code == 200
    assert capture.captured.url.host == "93.184.216.34"
    assert capture.captured.headers["host"] == "example.com"
    assert capture.captured.extensions["sni_hostname"] == "example.com"


@pytest.mark.asyncio
async def test_redirect_to_private_network_is_not_followed(monkeypatch: pytest.MonkeyPatch) -> None:
    public = ResolvedDestination("example.com", 443, ("93.184.216.34",), "93.184.216.34")

    async def fake_resolve(url: str, timeout: float = 8):
        if "127.0.0.1" in url:
            raise SafetyError("Blocked non-public destination")
        return public

    async def fake_get(self, url: str):
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"}), b""

    monkeypatch.setattr("umbrasint.modules.url.inspector.resolve_public_url", fake_resolve)
    monkeypatch.setattr(SafeWebInspector, "_get", fake_get)
    inspection = await SafeWebInspector(Settings()).inspect("https://example.com/")
    assert any(issue.code == "ssrf_blocked" for issue in inspection.issues)
    assert inspection.final_url is None
