"""Small in-process rate limiting and authentication failure protection.

The web console is a local, single-process application, so a lightweight
token-bucket limiter is sufficient and avoids adding a Redis or proxy
dependency. Keys are client addresses; forwarded headers are never trusted
unless a reverse proxy is explicitly configured in front of the app.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    """Token bucket keyed by client, with a bounded number of tracked keys."""

    def __init__(
        self,
        limit: int,
        window: float,
        *,
        burst: int | None = None,
        max_keys: int = 4096,
    ) -> None:
        if limit < 1 or window <= 0:
            raise ValueError("limit and window must be positive")
        self.limit = limit
        self.window = window
        self.capacity = max(1, burst or limit)
        self.refill_per_second = limit / window
        self.max_keys = max(64, max_keys)
        self._buckets: OrderedDict[str, _Bucket] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str, *, cost: float = 1.0) -> tuple[bool, float]:
        """Return ``(allowed, retry_after_seconds)`` for one request."""
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self.max_keys:
                    self._prune(now)
                # Hard cap: evict the least-recently-used client instead of
                # allowing the dictionary to grow without bound.
                while len(self._buckets) >= self.max_keys:
                    self._buckets.popitem(last=False)
                bucket = _Bucket(tokens=float(self.capacity), updated=now)
                self._buckets[key] = bucket
            else:
                self._buckets.move_to_end(key)
                elapsed = max(0.0, now - bucket.updated)
                bucket.tokens = min(
                    float(self.capacity), bucket.tokens + elapsed * self.refill_per_second
                )
                bucket.updated = now
            if bucket.tokens >= cost:
                bucket.tokens -= cost
                return True, 0.0
            missing = cost - bucket.tokens
            retry_after = missing / self.refill_per_second if self.refill_per_second else 1.0
            return False, max(0.5, round(retry_after, 2))

    def _prune(self, now: float) -> None:
        stale_after = max(self.window * 2, 60.0)
        for key in [
            key for key, bucket in self._buckets.items() if now - bucket.updated > stale_after
        ]:
            self._buckets.pop(key, None)


class AuthFailureGuard:
    """Lock a client after repeated bearer-token failures.

    This complements the constant-time token comparison and prevents a
    token-guessing loop from consuming CPU or filling the audit log.
    """

    def __init__(
        self,
        *,
        threshold: int = 5,
        window: float = 300.0,
        lockout: float = 300.0,
        max_keys: int = 4096,
    ) -> None:
        self.threshold = max(1, threshold)
        self.window = max(1.0, window)
        self.lockout = max(1.0, lockout)
        self.max_keys = max(64, max_keys)
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def locked_for(self, key: str) -> float:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(key, 0.0)
            if until <= now:
                self._locked_until.pop(key, None)
                return 0.0
            return round(until - now, 2)

    def record_failure(self, key: str) -> float:
        """Record a failure and return remaining lockout seconds (0 if not locked)."""
        now = time.monotonic()
        with self._lock:
            if key not in self._failures and len(self._failures) >= self.max_keys:
                self._prune(now)
                # Hard cap: evict the oldest tracked client when the table is
                # full and no stale entries can be reclaimed.
                while len(self._failures) >= self.max_keys:
                    self._failures.pop(next(iter(self._failures)))
            failures = self._failures.get(key)
            if failures is None:
                failures = deque()
                self._failures[key] = failures
            failures.append(now)
            while failures and now - failures[0] > self.window:
                failures.popleft()
            if len(failures) >= self.threshold:
                if key not in self._locked_until and len(self._locked_until) >= self.max_keys:
                    for locked_key, until in list(self._locked_until.items()):
                        if until <= now:
                            self._locked_until.pop(locked_key, None)
                    while len(self._locked_until) >= self.max_keys:
                        self._locked_until.pop(next(iter(self._locked_until)))
                self._locked_until[key] = now + self.lockout
                failures.clear()
                return round(self.lockout, 2)
            return 0.0

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)

    def _prune(self, now: float) -> None:
        for key in list(self._failures):
            failures = self._failures[key]
            while failures and now - failures[0] > self.window:
                failures.popleft()
            if not failures:
                self._failures.pop(key, None)
        for key, until in list(self._locked_until.items()):
            if until <= now:
                self._locked_until.pop(key, None)
