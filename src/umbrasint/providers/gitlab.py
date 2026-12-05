"""Keyless GitLab public user and group lookups."""

from __future__ import annotations

from typing import Any, ClassVar

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import DataOrigin, Evidence, Target, VerificationStatus
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class GitLabProvider(BaseProvider):
    name: ClassVar[str] = "gitlab"
    display_name: ClassVar[str] = "GitLab"
    description: ClassVar[str] = (
        "Free keyless public GitLab user profiles and group search candidates."
    )
    documentation: ClassVar[str] = "https://docs.gitlab.com/ee/api/rest/"
    homepage: ClassVar[str] = "https://gitlab.com/"
    supported_targets: ClassVar[set[str]] = {"username", "organization"}
    requires_api_key: ClassVar[bool] = False
    active_submission: ClassVar[bool] = False
    min_interval: ClassVar[float] = 1.0
    healthcheck_url: ClassVar[str | None] = "https://gitlab.com/api/v4/users?username=gitlab"
    limitations: ClassVar[dict[str, bool]] = {
        "identity_association_is_exact_login_only": True,
        "group_search_is_candidate_only": True,
        "no_result_not_safety": True,
        "free_keyless_endpoint": True,
    }

    def get_metadata(self) -> dict[str, Any]:
        metadata = super().get_metadata()
        metadata.update(self.limitations)
        return metadata

    def auth_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if key := self.api_key:
            headers["PRIVATE-TOKEN"] = key
        return headers

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type == "username":
            return await self._collect_user(target)
        if target.type == "organization":
            return await self._search_groups(target, context)
        raise ProviderError("GitLab does not support this target", provider=self.name)

    async def _collect_user(self, target: Target) -> list[Evidence]:
        url = "https://gitlab.com/api/v4/users"
        data = await self.http.get_json(
            url,
            provider=self.name,
            headers=self.auth_headers(),
            params={"username": target.value},
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if not isinstance(data, list):
            raise ProviderError("GitLab user response is invalid", provider=self.name)
        return self.normalize_user(target, data)

    def normalize_user(self, target: Target, data: list[Any]) -> list[Evidence]:
        if not data:
            return [
                EvidenceFactory().external(
                    entity_type="username",
                    entity_value=target.value,
                    data_type="gitlab_profile_lookup",
                    value={"status": "no_public_profile_returned"},
                    source="gitlab_rest_api",
                    provider=self.name,
                    source_url="https://gitlab.com/",
                    metadata={
                        "no_result_not_safety": True,
                        "private_or_absent_profile_not_distinguishable": True,
                    },
                )
            ]
        profile = data[0] if isinstance(data[0], dict) else {}
        return [
            EvidenceFactory().external(
                entity_type="username",
                entity_value=target.value,
                data_type="gitlab_profile",
                value={
                    "id": profile.get("id"),
                    "username": profile.get("username"),
                    "name": profile.get("name"),
                    "state": profile.get("state"),
                    "locked": profile.get("locked"),
                    "public_email": profile.get("public_email"),
                    "web_url": profile.get("web_url"),
                    "created_at": profile.get("created_at"),
                    "bio": profile.get("bio"),
                    "location": profile.get("location"),
                    "organization": profile.get("organization"),
                    "job_title": profile.get("job_title"),
                },
                source="gitlab_rest_api",
                provider=self.name,
                source_url=profile.get("web_url") or "https://gitlab.com/",
                metadata={
                    "keyless": True,
                    "identity_association": "exact GitLab username only; no cross-platform person association",
                },
            )
        ]

    async def _search_groups(self, target: Target, context: CollectionContext) -> list[Evidence]:
        url = "https://gitlab.com/api/v4/groups"
        data = await self.http.get_json(
            url,
            provider=self.name,
            headers=self.auth_headers(),
            params={
                "search": target.value,
                "per_page": min(max(context.max_items, 1), 10),
            },
            min_interval=self.min_interval,
            concurrency=1,
            cache_ttl=3600,
        )
        if not isinstance(data, list):
            raise ProviderError("GitLab group search response is invalid", provider=self.name)
        return self.normalize_groups(target, data)

    def normalize_groups(self, target: Target, data: list[Any]) -> list[Evidence]:
        if not data:
            return [
                EvidenceFactory().external(
                    entity_type="organization",
                    entity_value=target.value,
                    data_type="gitlab_group_lookup",
                    value={"status": "no_group_returned"},
                    source="gitlab_rest_api",
                    provider=self.name,
                    source_url="https://gitlab.com/explore/groups",
                    metadata={"no_result_not_safety": True},
                )
            ]
        evidence = []
        for group in data[:10]:
            if not isinstance(group, dict) or not group.get("full_path"):
                continue
            evidence.append(
                EvidenceFactory().create(
                    entity_type="gitlab_group",
                    entity_value=str(group["full_path"]),
                    data_type="gitlab_group_candidate",
                    value={
                        "id": group.get("id"),
                        "name": group.get("name"),
                        "path": group.get("path"),
                        "full_path": group.get("full_path"),
                        "web_url": group.get("web_url"),
                        "visibility": group.get("visibility"),
                        "description": group.get("description"),
                    },
                    source="gitlab_rest_search",
                    provider=self.name,
                    source_url=group.get("web_url"),
                    confidence_rule="unverified",
                    verification_status=VerificationStatus.UNVERIFIED,
                    data_origin=DataOrigin.EXTERNAL_PROVIDER,
                    metadata={
                        "queried_organization": target.value,
                        "identity_association": "search candidate only; official affiliation is unverified",
                    },
                )
            )
        return evidence
