"""Safe public web response, redirect, security-header, and TLS observation."""

from __future__ import annotations

import asyncio
import hashlib
import re
import ssl
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import httpx

from umbrasint.core.exceptions import ProviderError, SafetyError
from umbrasint.core.models import Evidence, Issue
from umbrasint.core.settings import Settings
from umbrasint.evidence import EvidenceFactory
from umbrasint.security.ssrf import PinnedPublicTransport, resolve_public_url
from umbrasint.utils.validation import normalize_url

_GENERATOR = re.compile(
    rb"<meta[^>]+name=['\"]generator['\"][^>]+content=['\"]([^'\"]{1,200})['\"]",
    re.IGNORECASE,
)
_SENSITIVE_RESPONSE_HEADERS = {"set-cookie", "www-authenticate", "proxy-authenticate"}
_SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
)


@dataclass(slots=True)
class WebInspection:
    evidence: list[Evidence] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    final_url: str | None = None


class SafeWebInspector:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.limits = settings.limits()
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> SafeWebInspector:
        transport = PinnedPublicTransport(dns_timeout=self.limits.timeout)
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(self.limits.timeout),
            follow_redirects=False,
            trust_env=False,
            headers={
                "User-Agent": "UMBRASINT/0.2.0rc2 (public URL metadata investigation)",
                "Accept": "text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.2",
            },
        )
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def inspect(self, url: str, *, queried_domain: str | None = None) -> WebInspection:
        output = WebInspection()
        current = normalize_url(url)
        factory = EvidenceFactory()
        for hop in range(self.limits.max_redirects + 1):
            try:
                destination = await resolve_public_url(current, timeout=self.limits.timeout)
            except SafetyError:
                if hop == 0:
                    raise
                output.issues.append(
                    Issue(
                        source="safe_http",
                        message=f"Redirect {hop} was blocked because its destination is not public",
                        code="ssrf_blocked",
                    )
                )
                break
            output.evidence.append(
                factory.observed(
                    entity_type="url",
                    entity_value=current,
                    data_type="dns_resolution",
                    value={"hostname": destination.hostname, "addresses": destination.addresses},
                    source="system_dns_and_socket",
                    provider="safe_http",
                    metadata={
                        "all_answers_validated": True,
                        "selected_connection_ip": destination.selected,
                        "queried_domain": queried_domain,
                    },
                )
            )
            try:
                response, body = await self._get(current)
            except (httpx.HTTPError, ProviderError) as exc:
                output.issues.append(
                    Issue(
                        source="safe_http",
                        message=f"HTTP request failed: {type(exc).__name__}",
                        code="http_error",
                        retryable=True,
                    )
                )
                break
            headers = {
                key: value
                for key, value in response.headers.items()
                if key.lower() not in _SENSITIVE_RESPONSE_HEADERS
            }
            output.evidence.append(
                factory.observed(
                    entity_type="url",
                    entity_value=current,
                    data_type="http_response",
                    value={
                        "status_code": response.status_code,
                        "http_version": response.http_version,
                        "headers": headers,
                        "body_bytes_read": len(body),
                        "response_size_limit": self.limits.max_response_size,
                    },
                    source="direct_https_observation"
                    if current.startswith("https:")
                    else "direct_http_observation",
                    provider="safe_http",
                    source_url=current,
                    metadata={"redirect_hop": hop, "queried_domain": queried_domain},
                )
            )
            if response.status_code not in {301, 302, 303, 307, 308}:
                output.final_url = current
                self._header_evidence(output, current, headers, body, queried_domain)
                break
            location = response.headers.get("location")
            if not location:
                output.issues.append(
                    Issue(
                        source="safe_http",
                        message="Redirect response has no Location header",
                        code="invalid_redirect",
                    )
                )
                break
            if hop >= self.limits.max_redirects:
                output.issues.append(
                    Issue(
                        source="safe_http", message="Redirect limit reached", code="redirect_limit"
                    )
                )
                break
            try:
                next_url = normalize_url(urljoin(current, location))
            except Exception:
                output.issues.append(
                    Issue(
                        source="safe_http",
                        message="Redirect destination is malformed or not HTTP(S)",
                        code="invalid_redirect",
                    )
                )
                break
            output.evidence.append(
                factory.observed(
                    entity_type="url",
                    entity_value=current,
                    data_type="http_redirect",
                    value={
                        "status_code": response.status_code,
                        "destination": next_url,
                        "hop": hop,
                    },
                    source="direct_http_observation",
                    provider="safe_http",
                    source_url=current,
                    metadata={"queried_domain": queried_domain},
                )
            )
            current = next_url
        if output.final_url and output.final_url.startswith("https:"):
            try:
                certificate = await self.tls_certificate(output.final_url)
                output.evidence.append(
                    factory.observed(
                        entity_type="url",
                        entity_value=output.final_url,
                        data_type="tls_certificate",
                        value=certificate,
                        source="direct_tls_observation",
                        provider="safe_tls",
                        source_url=output.final_url,
                        metadata={"queried_domain": queried_domain, "validated_chain": True},
                    )
                )
            except (OSError, ssl.SSLError, SafetyError, TimeoutError) as exc:
                output.issues.append(
                    Issue(
                        source="safe_tls",
                        message=f"TLS observation failed: {type(exc).__name__}",
                        code="tls_error",
                    )
                )
        return output

    async def _get(self, url: str) -> tuple[httpx.Response, bytes]:
        assert self._client is not None
        async with self._client.stream("GET", url) as response:
            length = response.headers.get("content-length")
            if length and length.isdigit() and int(length) > self.limits.max_response_size:
                raise ProviderError("Response exceeds configured size limit", provider="safe_http")
            buffer = bytearray()
            async for chunk in response.aiter_bytes():
                if len(buffer) + len(chunk) > self.limits.max_response_size:
                    raise ProviderError(
                        "Response exceeds configured size limit", provider="safe_http"
                    )
                buffer.extend(chunk)
            return response, bytes(buffer)

    def _header_evidence(
        self,
        output: WebInspection,
        url: str,
        headers: dict[str, str],
        body: bytes,
        queried_domain: str | None,
    ) -> None:
        factory = EvidenceFactory()
        lowered = {key.lower(): value for key, value in headers.items()}
        output.evidence.append(
            factory.observed(
                entity_type="url",
                entity_value=url,
                data_type="security_headers",
                value={name: lowered.get(name) for name in _SECURITY_HEADERS},
                source="direct_http_observation",
                provider="safe_http",
                source_url=url,
                metadata={
                    "presence_not_complete_security_assessment": True,
                    "queried_domain": queried_domain,
                },
            )
        )
        technologies = []
        for header in ("server", "x-powered-by", "x-aspnet-version"):
            if value := lowered.get(header):
                technologies.append({"kind": "http_header", "name": header, "value": value})
        if match := _GENERATOR.search(body):
            technologies.append(
                {
                    "kind": "html_meta_generator",
                    "name": "generator",
                    "value": match.group(1).decode("utf-8", errors="replace"),
                }
            )
        for technology in technologies:
            output.evidence.append(
                factory.observed(
                    entity_type="url",
                    entity_value=url,
                    data_type="technology_observation",
                    value=technology,
                    source="direct_http_observation",
                    provider="safe_http",
                    source_url=url,
                    metadata={
                        "reliably_identified_from": technology["kind"],
                        "exhaustive": False,
                        "queried_domain": queried_domain,
                    },
                )
            )

    async def tls_certificate(self, url: str) -> dict[str, Any]:
        destination = await resolve_public_url(url, timeout=self.limits.timeout)
        if not url.startswith("https:"):
            raise SafetyError("TLS certificate requested for a non-HTTPS URL")
        context = ssl.create_default_context()
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                destination.selected,
                destination.port,
                ssl=context,
                server_hostname=destination.hostname,
            ),
            timeout=self.limits.timeout,
        )
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            if ssl_object is None:
                raise ssl.SSLError("TLS session was not established")
            certificate = ssl_object.getpeercert()
            binary = ssl_object.getpeercert(binary_form=True)
            return {
                "subject": {
                    key: value for rdn in certificate.get("subject", ()) for key, value in rdn
                },
                "issuer": {
                    key: value for rdn in certificate.get("issuer", ()) for key, value in rdn
                },
                "serial_number": certificate.get("serialNumber"),
                "version": certificate.get("version"),
                "not_before": certificate.get("notBefore"),
                "not_after": certificate.get("notAfter"),
                "subject_alt_names": certificate.get("subjectAltName", ())[:100],
                "sha256_fingerprint": hashlib.sha256(binary).hexdigest(),
                "tls_version": ssl_object.version(),
                "cipher": ssl_object.cipher(),
                "connected_ip": destination.selected,
            }
        finally:
            writer.close()
            await writer.wait_closed()
