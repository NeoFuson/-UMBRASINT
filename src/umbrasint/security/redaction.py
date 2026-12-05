"""Secret and sensitive-value redaction helpers."""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEYS = {
    "authorization",
    "proxy-authorization",
    "x-apikey",
    "x-api-key",
    "api-key",
    "apikey",
    "api_key",
    "key",
    "token",
    "access_token",
    "password",
    "secret",
}
REDACTED = "[REDACTED]"


def redact_mapping(values: dict[str, Any]) -> dict[str, Any]:
    return {
        key: REDACTED if key.lower() in SENSITIVE_KEYS else value for key, value in values.items()
    }


def redact_text(value: str, secrets: list[str] | tuple[str, ...] = ()) -> str:
    result = value
    for secret in secrets:
        if secret:
            result = result.replace(secret, REDACTED)
    result = re.sub(
        r"(?i)(authorization|api[-_]?key|token|password)=([^\s&]+)",
        lambda match: f"{match.group(1)}={REDACTED}",
        result,
    )
    return result
