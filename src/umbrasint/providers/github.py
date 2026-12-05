"""Documented GitHub REST API public-profile and repository reads."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import quote

from umbrasint.core.exceptions import ProviderError
from umbrasint.core.models import DataOrigin, Evidence, Target, VerificationStatus
from umbrasint.evidence import EvidenceFactory
from umbrasint.providers.base import BaseProvider, CollectionContext


class GitHubProvider(BaseProvider):
    name = "github"
    display_name = "GitHub REST API"
    description = "Public profiles, organization candidates, and public repository metadata."
    documentation = "https://docs.github.com/en/rest"
    homepage = "https://github.com/"
    supported_targets: ClassVar[set[str]] = {"username", "organization"}
    healthcheck_url = "https://api.github.com/rate_limit"
    min_interval = 1.0

    def auth_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
        }
        if key := self.api_key:
            headers["Authorization"] = f"Bearer {key}"
        return headers

    async def collect(self, target: Target, context: CollectionContext) -> list[Evidence]:
        if target.type == "organization" and not context.options.get("github_exact"):
            return await self._search_organizations(target, context)
        route = "orgs" if target.type == "organization" else "users"
        base = f"https://api.github.com/{route}/{quote(target.value, safe='')}"
        result = await self.http.request(
            "GET",
            base,
            provider=self.name,
            headers=self.auth_headers(),
            allowed_statuses={200, 404},
            min_interval=self.min_interval,
            concurrency=1,
        )
        if result.status_code == 404:
            return [
                EvidenceFactory().external(
                    entity_type=target.type,
                    entity_value=target.value,
                    data_type="github_profile_lookup",
                    value={"status": "no_public_profile_returned", "http_status": 404},
                    source="github_rest_api",
                    provider=self.name,
                    source_url=base,
                    metadata={
                        "limitation": "A 404 can conceal private resources and does not prove that an account does not exist."
                    },
                )
            ]
        data = result.json()
        if not isinstance(data, dict) or not data.get("login"):
            raise ProviderError("GitHub profile response is invalid", provider=self.name)
        factory = EvidenceFactory()
        profile = self._profile(data)
        evidence = [
            factory.create(
                entity_type=target.type,
                entity_value=target.value,
                data_type="github_profile",
                value=profile,
                source="github_rest_api",
                provider=self.name,
                source_url=data.get("html_url") or base,
                confidence_rule="public_profile",
                verification_status=VerificationStatus.EXTERNALLY_REPORTED,
                data_origin=DataOrigin.EXTERNAL_PROVIDER,
                metadata={
                    "identity_association": "exact GitHub login only; no cross-platform person association",
                },
            )
        ]
        repos_url = data.get("repos_url")
        if isinstance(repos_url, str) and repos_url.startswith("https://api.github.com/"):
            repos = await self.http.get_json(
                repos_url,
                provider=self.name,
                headers=self.auth_headers(),
                params={"per_page": min(max(context.max_items, 1), 100), "sort": "updated"},
                min_interval=self.min_interval,
                concurrency=1,
            )
            if not isinstance(repos, list):
                raise ProviderError("GitHub repository response is invalid", provider=self.name)
            for repo in repos[: context.max_items]:
                if isinstance(repo, dict) and repo.get("full_name"):
                    evidence.append(self._repository(target, repo))
        return evidence

    async def _search_organizations(
        self, target: Target, context: CollectionContext
    ) -> list[Evidence]:
        url = "https://api.github.com/search/users"
        data = await self.http.get_json(
            url,
            provider=self.name,
            headers=self.auth_headers(),
            params={"q": f"{target.value} type:org", "per_page": min(context.max_items, 10)},
            min_interval=6.0,
            concurrency=1,
        )
        if not isinstance(data, dict) or not isinstance(data.get("items"), list):
            raise ProviderError(
                "GitHub organization search response is invalid", provider=self.name
            )
        results = []
        for item in data["items"][: min(context.max_items, 10)]:
            if not isinstance(item, dict) or not item.get("login"):
                continue
            results.append(
                EvidenceFactory().create(
                    entity_type="github_organization",
                    entity_value=str(item["login"]),
                    data_type="github_organization_candidate",
                    value={
                        "login": item.get("login"),
                        "id": item.get("id"),
                        "profile_url": item.get("html_url"),
                        "score": item.get("score"),
                    },
                    source="github_rest_search",
                    provider=self.name,
                    source_url=item.get("html_url"),
                    confidence_rule="unverified",
                    verification_status=VerificationStatus.UNVERIFIED,
                    data_origin=DataOrigin.EXTERNAL_PROVIDER,
                    metadata={
                        "queried_organization": target.value,
                        "identity_association": "search candidate only; official affiliation is unverified",
                        "incomplete_results": data.get("incomplete_results"),
                    },
                )
            )
        return results

    @staticmethod
    def _profile(data: dict[str, Any]) -> dict[str, Any]:
        return {
            "login": data.get("login"),
            "id": data.get("id"),
            "type": data.get("type"),
            "profile_url": data.get("html_url"),
            "public_repos": data.get("public_repos"),
            "created_at": data.get("created_at"),
            "updated_at": data.get("updated_at"),
        }

    def _repository(self, target: Target, data: dict[str, Any]) -> Evidence:
        return EvidenceFactory().external(
            entity_type="repository",
            entity_value=str(data["full_name"]),
            data_type="public_repository",
            value={
                "full_name": data.get("full_name"),
                "url": data.get("html_url"),
                "description": data.get("description"),
                "language": data.get("language"),
                "archived": data.get("archived"),
                "fork": data.get("fork"),
                "default_branch": data.get("default_branch"),
                "pushed_at": data.get("pushed_at"),
                "stargazers_count": data.get("stargazers_count"),
            },
            source="github_rest_api",
            provider=self.name,
            source_url=data.get("html_url"),
            confidence_rule="public_profile",
            metadata={
                "owner_login": target.value,
                "owner_type": target.type,
                "identity_association": "same GitHub owner login",
            },
        )
