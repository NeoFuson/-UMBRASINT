from umbrasint.core.http import HttpService
from umbrasint.security.redaction import redact_mapping, redact_text


def test_headers_and_query_secrets_are_redacted() -> None:
    assert redact_mapping({"Authorization": "secret", "Accept": "json"}) == {
        "Authorization": "[REDACTED]",
        "Accept": "json",
    }
    text = redact_text("token=abc Authorization=Bearer-secret", ["Bearer-secret"])
    assert "abc" not in text
    assert "Bearer-secret" not in text


def test_cache_key_does_not_contain_api_key() -> None:
    key = HttpService._cache_key(
        "https://api.test/endpoint", {"key": "super-secret", "ip": "1.1.1.1"}
    )
    assert "super-secret" not in key
    assert len(key) == 64
