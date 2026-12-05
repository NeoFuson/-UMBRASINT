"""Have I Been Pwned breach exposure lookups; API key required."""

from __future__ import annotations

import re
from html import unescape
from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import Evidence, Target
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext

_TAG = re.compile(r"<[^>]+>")


def _plain_text(value: Any, limit: int = 1200) -> str:
    text = unescape(_TAG.sub(" ", str(value or "")))
    return " ".join(text.split())[:limit]


class HIBPProvider(BaseProvider):
    name: ClassVar[str] = "hibp"
    display_name: ClassVar[str] = "Have I Been Pwned"
    description: ClassVar[str] = (
        "Public breach exposure records for an email address. Requires an API key and "
        "never verifies mailbox ownership."
    )
    documentation: ClassVar[str] = "https://haveibeenpwned.com/API/v3"
    homepage: ClassVar[str] = "https://haveibeenpwned.com/"
    supported_targets: ClassVar[set[str]] = {"email"}
    requires_api_key: ClassVar[bool] = True
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 1.6
    healthcheck_url: ClassVar[str | None] = None
    limitations: ClassVar[dict[str, bool]] = {
        "no_result_not_safety": True,
        "breach_exposure_not_account_compromise": True,
        "mailbox_ownership_not_verified": True,
    }
    _api_root: ClassVar[str] = "https://haveibeenpwned.com/api/v3"

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    def auth_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if key := self.api_key:
            headers["hibp-api-key"] = key
        return headers

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type != "email":
            raise ProviderError("Have I Been Pwned only supports email targets", provider=self.name)
        url = f"{self._api_root}/breachedaccount/{quote(target.value, safe='@')}"
        result = await self.http.request(
            "GET",
            url,
            provider=self.name,
            headers=self.auth_headers(),
            params={"truncateResponse": "false"},
            allowed_statuses={200, 404},
            attempts=1,
            min_interval=self.min_interval,
            concurrency=1,
        )
        if result.status_code == 404:
            return [
                EvidenceFactory().external(
                    entity_type="email",
                    entity_value=target.value,
                    data_type="hibp_breach_lookup",
                    value={"status": "no_breaches_returned", "breach_count": 0},
                    source="haveibeenpwned_api_v3",
                    provider=self.name,
                    source_url="https://haveibeenpwned.com/",
                    metadata={
                        **self.limitations,
                        "http_status": 404,
                        "absence_not_safety": True,
                    },
                )
            ]
        data = result.json()
        if not isinstance(data, list):
            raise ProviderError(
                "Have I Been Pwned returned an unexpected document", provider=self.name
            )
        return self.normalize(target, data, context.max_items)

    def normalize(self, target: Target, rows: list[Any], limit: int) -> list[Evidence]:
        factory = EvidenceFactory()
        results: list[Evidence] = []
        for row in rows[:limit]:
            if not isinstance(row, dict):
                continue
            value = {
                "name": row.get("Name"),
                "title": row.get("Title"),
                "domain": row.get("Domain"),
                "breach_date": row.get("BreachDate"),
                "added_date": row.get("AddedDate"),
                "modified_date": row.get("ModifiedDate"),
                "pwn_count": row.get("PwnCount"),
                "data_classes": row.get("DataClasses") or [],
                "is_verified": row.get("IsVerified"),
                "is_fabricated": row.get("IsFabricated"),
                "is_sensitive": row.get("IsSensitive"),
                "is_retired": row.get("IsRetired"),
                "is_spam_list": row.get("IsSpamList"),
                "is_malware": row.get("IsMalware"),
                "description": _plain_text(row.get("Description")),
            }
            results.append(
                factory.external(
                    entity_type="email",
                    entity_value=target.value,
                    data_type="hibp_breach",
                    value=value,
                    source="haveibeenpwned_api_v3",
                    provider=self.name,
                    source_url=f"https://haveibeenpwned.com/PwnedWebsites#{value['name']}",
                    metadata={
                        **self.limitations,
                        "breach_record_is_public_dataset": True,
                        "password_or_secret_not_returned": True,
                    },
                )
            )
        return results
