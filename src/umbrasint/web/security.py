"""Binding, origin, and authentication guards for the optional local web UI."""

from __future__ import annotations

import hmac
import ipaddress
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from umbrasint.core.exceptions import SafetyError

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def normalize_host(value: str) -> str:
    """Return a bare lower-case host without brackets or port."""
    candidate = value.strip().lower()
    if candidate.startswith("["):
        end = candidate.find("]")
        return candidate[1:end] if end != -1 else candidate
    if candidate.count(":") == 1:
        return candidate.rsplit(":", 1)[0]
    return candidate


def is_loopback_host(host: str) -> bool:
    candidate = normalize_host(host)
    if candidate in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def validate_binding(host: str, *, allow_remote: bool) -> str:
    """Reject accidental public binds; loopback is the default and only safe default."""
    candidate = normalize_host(host)
    if not candidate:
        raise SafetyError("Web host must not be empty")
    if is_loopback_host(candidate):
        return candidate
    if not allow_remote:
        raise SafetyError(
            "Refusing to bind the web UI to a non-loopback address",
            hint="Use --allow-remote only on a trusted network, together with a strong token.",
        )
    return candidate


@dataclass(slots=True)
class WebGuard:
    """Per-process token and host allowlist used by middleware and the CLI."""

    host: str = "127.0.0.1"
    allow_remote: bool = False
    token: str | None = None
    allowed_hosts: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.host = validate_binding(self.host, allow_remote=self.allow_remote)
        self.allowed_hosts = {normalize_host(self.host), *LOOPBACK_HOSTS}
        if not is_loopback_host(self.host) and not self.token:
            # A remote bind without authentication would expose local evidence.
            self.token = secrets.token_urlsafe(32)

    @property
    def remote(self) -> bool:
        return not is_loopback_host(self.host)

    @property
    def wildcard(self) -> bool:
        return self.host in {"0.0.0.0", "::"}

    def host_allowed(self, host_header: str | None) -> bool:
        if self.wildcard and self.token:
            # A wildcard bind is already protected by the mandatory bearer token.
            return bool(host_header)
        if not host_header:
            return False
        return normalize_host(host_header) in self.allowed_hosts

    def authorized(self, header: str | None) -> bool:
        if not self.token:
            return True
        if not header:
            return False
        scheme, _, supplied = header.partition(" ")
        if scheme.lower() != "bearer" or not supplied:
            return False
        return hmac.compare_digest(supplied.strip(), self.token)

    def public_base(self, port: int) -> str:
        host = "127.0.0.1" if self.wildcard else self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{port}/"


def _host_and_port(value: str, *, scheme: str) -> tuple[str, int] | None:
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if not hostname:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return hostname.rstrip(".").lower(), port


def origin_is_same(
    request_origin: str | None,
    host_header: str | None,
    request_scheme: str = "http",
) -> bool:
    """Defense in depth against cross-site form posts from a browser.

    A browser origin is the tuple ``(scheme, host, port)``. Comparing only the
    host would accept a page served from another local port or over a different
    scheme, so all three components are checked. Default ports 80/443 are
    normalized explicitly.
    """
    if not request_origin:
        return True
    if request_origin.strip().lower() == "null":
        return False
    scheme = (request_scheme or "http").lower()
    if scheme not in {"http", "https"}:
        return False
    try:
        parsed_origin = urlsplit(request_origin)
    except ValueError:
        return False
    origin_scheme = parsed_origin.scheme.lower()
    if origin_scheme not in {"http", "https"}:
        return False
    origin = _host_and_port(request_origin, scheme=origin_scheme)
    host = _host_and_port(f"//{host_header or ''}", scheme=scheme)
    if origin is None or host is None:
        return False
    return origin_scheme == scheme and origin == host
