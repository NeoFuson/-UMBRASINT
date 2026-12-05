"""SSRF defenses with per-connection DNS validation and IP pinning."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from umbrasint.core.exceptions import SafetyError

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.azure.internal",
    "instance-data.ec2.internal",
}
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")


def validate_public_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise SafetyError("Destination is not a valid IP address") from exc
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    if (
        not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        raise SafetyError(
            f"Blocked non-public destination address {address.compressed}",
            hint="Loopback, private, link-local, multicast, reserved, and cloud-metadata ranges are not allowed.",
        )
    return address


@dataclass(frozen=True, slots=True)
class ResolvedDestination:
    hostname: str
    port: int
    addresses: tuple[str, ...]
    selected: str


async def resolve_public_url(url: str, *, timeout: float = 8) -> ResolvedDestination:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise SafetyError("Only HTTP and HTTPS destinations are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise SafetyError("Credential-bearing URLs are blocked")
    hostname = parsed.hostname
    if not hostname:
        raise SafetyError("Destination hostname is required")
    hostname = hostname.rstrip(".").lower()
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_SUFFIXES):
        raise SafetyError("Local and internal hostnames are blocked")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise SafetyError("Invalid destination port") from exc
    try:
        direct = ipaddress.ip_address(hostname)
    except ValueError:
        direct = None
    if direct is not None:
        addresses: tuple[str, ...] = (validate_public_address(str(direct)).compressed,)
    else:
        try:
            infos = await asyncio.wait_for(
                asyncio.to_thread(
                    socket.getaddrinfo,
                    hostname,
                    port,
                    socket.AF_UNSPEC,
                    socket.SOCK_STREAM,
                ),
                timeout=timeout,
            )
        except (socket.gaierror, TimeoutError) as exc:
            raise SafetyError(
                f"Unable to resolve destination hostname: {type(exc).__name__}"
            ) from exc
        # Validate every answer. A mixed public/private answer set is rejected, not filtered.
        addresses = tuple(
            dict.fromkeys(validate_public_address(str(info[4][0])).compressed for info in infos)
        )
        if not addresses:
            raise SafetyError("Destination returned no usable public addresses")
    return ResolvedDestination(
        hostname=hostname,
        port=port,
        addresses=addresses,
        selected=addresses[0],
    )


class PinnedPublicTransport(httpx.AsyncBaseTransport):
    """Resolve, validate, then connect to the validated IP while preserving TLS identity."""

    def __init__(self, *, dns_timeout: float = 8) -> None:
        self.dns_timeout = dns_timeout
        self._transport = httpx.AsyncHTTPTransport(trust_env=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        original_host = request.url.host
        if not original_host:
            raise SafetyError("Outbound request has no hostname")
        destination = await resolve_public_url(str(request.url), timeout=self.dns_timeout)
        original_port = request.url.port or (443 if request.url.scheme == "https" else 80)
        default_port = (request.url.scheme == "https" and original_port == 443) or (
            request.url.scheme == "http" and original_port == 80
        )
        host_header = original_host if default_port else f"{original_host}:{original_port}"
        request.headers["Host"] = host_header
        request.url = request.url.copy_with(
            host=destination.selected,
            port=destination.port,
        )
        request.extensions["sni_hostname"] = original_host
        request.extensions["umbra_resolved_addresses"] = destination.addresses
        return await self._transport.handle_async_request(request)

    async def aclose(self) -> None:
        await self._transport.aclose()
