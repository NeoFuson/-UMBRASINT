from __future__ import annotations

import json
from typing import Any


def json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def truncate(value: str, limit: int = 500) -> str:
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 1)] + "…"
