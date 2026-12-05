from umbrasint.web.ratelimit import AuthFailureGuard, RateLimiter


def test_rate_limiter_blocks_and_recovers_per_key() -> None:
    limiter = RateLimiter(limit=3, window=60, burst=3)
    assert [limiter.allow("a")[0] for _ in range(3)] == [True, True, True]
    allowed, retry_after = limiter.allow("a")
    assert allowed is False
    assert retry_after > 0
    # A different client has an independent bucket.
    assert limiter.allow("b")[0] is True


def test_auth_failure_guard_locks_after_threshold_and_resets() -> None:
    guard = AuthFailureGuard(threshold=3, window=300, lockout=120)
    assert guard.locked_for("client") == 0.0
    assert guard.record_failure("client") == 0.0
    assert guard.record_failure("client") == 0.0
    lockout = guard.record_failure("client")
    assert lockout > 0
    assert guard.locked_for("client") > 0
    guard.reset("client")
    assert guard.locked_for("client") == 0.0


def test_rate_limiter_enforces_a_hard_key_limit() -> None:
    limiter = RateLimiter(limit=10, window=60, burst=10, max_keys=64)
    for index in range(500):
        assert limiter.allow(f"client-{index}")[0] is True
    # The table must never exceed the configured cap, even when every key is
    # fresh and none of them can be pruned as stale.
    assert len(limiter._buckets) <= 64
    # The most recent key survives; an old one was evicted.
    assert "client-499" in limiter._buckets
    assert "client-0" not in limiter._buckets


def test_auth_failure_guard_enforces_a_hard_key_limit() -> None:
    guard = AuthFailureGuard(threshold=100, window=300, lockout=120, max_keys=64)
    for index in range(500):
        guard.record_failure(f"client-{index}")
    assert len(guard._failures) <= 64
    assert "client-499" in guard._failures
    assert "client-0" not in guard._failures
