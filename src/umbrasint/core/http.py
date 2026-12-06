"""Bounded asynchronous HTTP with caching, retry, and provider isolation."""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlencode

import httpx

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.settings import ProfileLimits
from umbrasint.security.redaction import SENSITIVE_KEYS
from umbrasint.storage.database import Database
from umbrasint.utils.text import truncate

# A per-request override may exceed the profile limit for known large catalogs,
# but never without an absolute bound. This keeps the default safety envelope
# while allowing a specific provider to opt into a larger, still finite body.
MAX_RESPONSE_SIZE_CEILING = 16 * 1024 * 1024


@dataclass(slots=True)
class HTTPResult:
    status_code: int
    headers: dict[str, str]
    content: bytes
    url: str
    from_cache: bool = False

    def json(self) -> Any:
        try:
            return json.loads(self.content)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Response is not valid JSON") from exc

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")


@dataclass(slots=True)
class Circuit:
    failures: int = 0
    open_until: float = 0.0


class HttpService:
    """One shared client with per-provider concurrency and circuit breakers."""

    def __init__(
        self,
        limits: ProfileLimits,
        *,
        database: Database | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        user_agent: str = "UMBRASINT/0.2.0rc2 (+https://github.com/umbrasint/umbrasint)",
    ) -> None:
        self.limits = limits
        self.database = database
        self.transport = transport
        self.user_agent = user_agent
        self._client: httpx.AsyncClient | None = None
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._provider_locks: dict[str, asyncio.Lock] = {}
        self._last_request: dict[str, float] = {}
        self._circuits: dict[str, Circuit] = {}
        self._request_counts: dict[str, int] = {}
        self._retry_counts: dict[str, int] = {}

    async def __aenter__(self) -> HttpService:
        self._ensure_client()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.limits.timeout),
                follow_redirects=False,
                transport=self.transport,
                headers={"User-Agent": self.user_agent, "Accept-Encoding": "gzip, deflate"},
                limits=httpx.Limits(
                    max_connections=self.limits.max_concurrency * 2,
                    max_keepalive_connections=self.limits.max_concurrency,
                ),
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def request_count(self, provider: str) -> int:
        return self._request_counts.get(provider, 0)

    def retry_count(self, provider: str) -> int:
        return self._retry_counts.get(provider, 0)

    def circuit_status(self, provider: str) -> dict[str, Any]:
        circuit = self._circuits.get(provider, Circuit())
        return {
            "open": circuit.open_until > time.monotonic(),
            "consecutive_failures": circuit.failures,
        }

    def _response_limit(self, override: int | None) -> int:
        """Return the effective response cap, never above the absolute ceiling."""
        requested = self.limits.max_response_size if override is None else override
        return max(1, min(int(requested), MAX_RESPONSE_SIZE_CEILING))

    async def _pace(self, provider: str, interval: float) -> None:
        lock = self._provider_locks.setdefault(provider, asyncio.Lock())
        async with lock:
            elapsed = time.monotonic() - self._last_request.get(provider, 0.0)
            if elapsed < interval:
                await asyncio.sleep(interval - elapsed)
            self._last_request[provider] = time.monotonic()

    @staticmethod
    def _cache_key(url: str, params: dict[str, Any] | None) -> str:
        safe_params = {
            key: ("credential" if key.lower() in SENSITIVE_KEYS else value)
            for key, value in (params or {}).items()
        }
        canonical = url + "?" + urlencode(sorted(safe_params.items()), doseq=True)
        return hashlib.sha256(canonical.encode()).hexdigest()

    async def request(
        self,
        method: str,
        url: str,
        *,
        provider: str,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        json_body: Any | None = None,
        data: dict[str, Any] | None = None,
        allowed_statuses: set[int] | None = None,
        attempts: int = 2,
        min_interval: float = 0.15,
        timeout: float | None = None,
        concurrency: int | None = None,
        max_response_size: int | None = None,
    ) -> HTTPResult:
        if not url.startswith("https://"):
            raise ProviderError("Only HTTPS provider endpoints are allowed", provider=provider)
        method = method.upper()
        allowed = allowed_statuses or {200}
        idempotent = method in {"GET", "HEAD"}
        max_attempts = max(1, min(attempts if idempotent else 1, 4))
        circuit = self._circuits.setdefault(provider, Circuit())
        if circuit.open_until > time.monotonic():
            raise ProviderError(
                "Provider circuit breaker is temporarily open after repeated failures",
                provider=provider,
                retryable=True,
            )
        semaphore = self._semaphores.setdefault(
            provider,
            asyncio.Semaphore(
                max(1, min(concurrency or self.limits.max_concurrency, self.limits.max_concurrency))
            ),
        )
        last_error: ProviderError | None = None
        async with semaphore:
            for attempt in range(max_attempts):
                try:
                    await self._pace(provider, min_interval)
                    self._request_counts[provider] = self.request_count(provider) + 1
                    result = await self._single_request(
                        method,
                        url,
                        provider=provider,
                        params=params,
                        headers=headers,
                        json_body=json_body,
                        data=data,
                        timeout=timeout,
                        max_response_size=max_response_size,
                    )
                    if result.status_code in allowed:
                        circuit.failures = 0
                        circuit.open_until = 0
                        return result
                    retryable = result.status_code == 429 or result.status_code >= 500
                    last_error = ProviderError(
                        f"Provider returned HTTP {result.status_code}",
                        provider=provider,
                        retryable=retryable,
                        status_code=result.status_code,
                    )
                    if not retryable or attempt + 1 >= max_attempts:
                        break
                    self._retry_counts[provider] = self.retry_count(provider) + 1
                    await self._retry_delay(result, attempt)
                except (httpx.TimeoutException, httpx.NetworkError) as exc:
                    last_error = ProviderError(
                        f"Network request failed: {type(exc).__name__}",
                        provider=provider,
                        retryable=True,
                    )
                    if attempt + 1 >= max_attempts:
                        break
                    self._retry_counts[provider] = self.retry_count(provider) + 1
                    await asyncio.sleep(min(0.25 * (2**attempt) + random.random() * 0.1, 2))
            assert last_error is not None
            if last_error.retryable:
                circuit.failures += 1
                if circuit.failures >= 3:
                    circuit.open_until = time.monotonic() + 60
                    circuit.failures = 0
            raise last_error

    async def _single_request(
        self,
        method: str,
        url: str,
        *,
        provider: str,
        params: dict[str, Any] | None,
        headers: dict[str, str] | None,
        json_body: Any | None,
        data: dict[str, Any] | None,
        timeout: float | None,
        max_response_size: int | None,
    ) -> HTTPResult:
        client = self._ensure_client()
        limit = self._response_limit(max_response_size)
        async with client.stream(
            method,
            url,
            params=params,
            headers=headers,
            json=json_body,
            data=data,
            timeout=timeout or self.limits.timeout,
        ) as response:
            length = response.headers.get("Content-Length")
            if length and length.isdigit() and int(length) > limit:
                raise ProviderError(
                    "Provider response exceeds configured size limit",
                    provider=provider,
                    retryable=False,
                )
            buffer = bytearray()
            async for chunk in response.aiter_bytes():
                if len(buffer) + len(chunk) > limit:
                    raise ProviderError(
                        "Provider response exceeds configured size limit",
                        provider=provider,
                        retryable=False,
                    )
                buffer.extend(chunk)
            return HTTPResult(
                status_code=response.status_code,
                headers={key.lower(): value for key, value in response.headers.items()},
                content=bytes(buffer),
                url=str(response.url),
            )

    async def _retry_delay(self, result: HTTPResult, attempt: int) -> None:
        delay = min(0.25 * (2**attempt) + random.random() * 0.1, 2.0)
        if retry_after := result.headers.get("retry-after"):
            try:
                delay = min(max(float(retry_after), 0), 5.0)
            except ValueError:
                try:
                    target = parsedate_to_datetime(retry_after).timestamp()
                    delay = min(max(target - time.time(), 0), 5.0)
                except (TypeError, ValueError, OverflowError):
                    pass
        await asyncio.sleep(delay)

    async def get_json(
        self,
        url: str,
        *,
        provider: str,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        allowed_statuses: set[int] | None = None,
        cache_ttl: int | None = None,
        min_interval: float = 0.15,
        timeout: float | None = None,
        concurrency: int | None = None,
        attempts: int = 2,
        max_response_size: int | None = None,
    ) -> Any:
        ttl = self.limits.cache_ttl if cache_ttl is None else cache_ttl
        key = self._cache_key(url, params)
        cacheable = self.database is not None and ttl > 0 and (allowed_statuses or {200}) == {200}
        if cacheable:
            assert self.database is not None
            cached = self.database.cache_get(key)
            if cached is not None:
                return cached
        result = await self.request(
            "GET",
            url,
            provider=provider,
            params=params,
            headers=headers,
            allowed_statuses=allowed_statuses,
            min_interval=min_interval,
            timeout=timeout,
            concurrency=concurrency,
            attempts=attempts,
            max_response_size=max_response_size,
        )
        try:
            value = result.json()
        except ValueError as exc:
            raise ProviderError(str(exc), provider=provider) from exc
        if cacheable and result.status_code == 200:
            assert self.database is not None
            self.database.cache_set(key, value, ttl)
        return value

    async def post_json(
        self,
        url: str,
        *,
        provider: str,
        data: dict[str, Any] | None = None,
        json_body: Any | None = None,
        headers: dict[str, str] | None = None,
        allowed_statuses: set[int] | None = None,
        min_interval: float = 0.15,
        timeout: float | None = None,
        concurrency: int | None = None,
        max_response_size: int | None = None,
    ) -> Any:
        """POST a documented query and parse JSON; POST is never retried automatically."""
        result = await self.request(
            "POST",
            url,
            provider=provider,
            headers=headers,
            json_body=json_body,
            data=data,
            allowed_statuses=allowed_statuses,
            attempts=1,
            min_interval=min_interval,
            timeout=timeout,
            concurrency=concurrency,
            max_response_size=max_response_size,
        )
        try:
            return result.json()
        except ValueError as exc:
            raise ProviderError(str(exc), provider=provider) from exc

    @staticmethod
    def safe_excerpt(result: HTTPResult, limit: int = 200) -> str:
        """Non-secret response excerpt for diagnostics, never for fabricated evidence."""
        return truncate(result.text.replace("\x00", ""), limit)
