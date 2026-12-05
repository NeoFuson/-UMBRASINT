"""Keyless Hacker News public user profiles."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class HackerNewsProvider(BaseProvider):
    name: ClassVar[str] = "hackernews"
    display_name: ClassVar[str] = "Hacker News"
    description: ClassVar[str] = (
        "Free keyless public Hacker News profile metadata; submitted item bodies are not fetched."
    )
    documentation: ClassVar[str] = "https://github.com/HackerNews/API"
    homepage: ClassVar[str] = "https://news.ycombinator.com/"
    supported_targets: ClassVar[set[str]] = {"username"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 0.5
    healthcheck_url: ClassVar[str | None] = "https://hacker-news.firebaseio.com/v0/user/pg.json"
    limitations: ClassVar[dict[str, bool]] = {
        "identity_association_is_exact_username_only": True,
        "submitted_item_bodies_not_fetched": True,
        "no_result_not_safety": True,
        "free_keyless_endpoint": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "username":
            raise ProviderError("Hacker News only supports username targets", provider=self.name)
        url = f"https://hacker-news.firebaseio.com/v0/user/{quote(target.value, safe='')}.json"
        data = await self.http.get_json(
            url,
            provider=self.name,
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if data is None:
            return [
                EvidenceFactory().external(
                    entity_type="username",
                    entity_value=target.value,
                    data_type="hackernews_profile_lookup",
                    value={"status": "no_public_profile_returned"},
                    source="hackernews_api",
                    provider=self.name,
                    source_url=f"https://news.ycombinator.com/user?id={quote(target.value, safe='')}",
                    metadata={"no_result_not_safety": True},
                )
            ]
        if not isinstance(data, dict):
            raise ProviderError("Hacker News returned an unexpected document", provider=self.name)
        return self.normalize(target, data, url)

    def normalize(self, target: Target, data: dict[str, Any], source_url: str) -> list[Evidence]:
        submitted_raw = data.get("submitted")
        submitted: list[Any] = submitted_raw if isinstance(submitted_raw, list) else []
        return [
            EvidenceFactory().external(
                entity_type="username",
                entity_value=target.value,
                data_type="hackernews_profile",
                value={
                    "id": data.get("id"),
                    "created": _timestamp(data.get("created")),
                    "karma": data.get("karma"),
                    "about": _truncate(data.get("about"), 1000),
                    "submitted_count": len(submitted),
                    "submitted_sample": submitted[:20],
                },
                source="hackernews_api",
                provider=self.name,
                source_url=source_url,
                metadata={
                    "keyless": True,
                    "identity_association": "exact Hacker News username only; no cross-platform person association",
                    "submitted_item_bodies_not_fetched": True,
                },
            )
        ]


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, (int, float)) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _truncate(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"
