from __future__ import annotations

from typing import ClassVar

from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.modules.domain.module import DomainModule
from umbrasint.providers.base import CollectionContext
from umbrasint.utils.validation import normalize_domain, normalize_organization, normalize_username


class OrganizationModule(BaseModule):
    name = "organization"
    target_type = "organization"
    default_providers: ClassVar[list[str]] = ["github", "gitlab"]

    def normalize(self, target: str) -> str:
        return normalize_organization(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.limitations.append(
            "Name-search candidates are not official affiliations. Supply an explicit domain/GitHub login only when independently known."
        )
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="Organization network collection is disabled in local-only mode",
                    code="local_only",
                )
            )
            return result
        providers = context.providers.for_target(target.type, self.selected(context))
        context.notify(
            "providers",
            "External organization queries: "
            + (", ".join(item.name for item in providers) or "none enabled"),
        )
        organization_target = target
        collection = context.collection
        if github_login := context.collection.options.get("organization_github"):
            organization_target = Target(
                type="organization", value=normalize_username(str(github_login))
            )
            collection = CollectionContext(
                investigation_id=context.collection.investigation_id,
                max_items=context.collection.max_items,
                active_submission_consent=context.collection.active_submission_consent,
                options={**context.collection.options, "github_exact": True},
                progress=context.collection.progress,
                provider_timeout=context.collection.provider_timeout,
                deadline=context.collection.deadline,
            )
        batch = await context.providers.collect_many(providers, organization_target, collection)
        result.evidence.extend(batch.evidence)
        result.issues.extend(batch.issues)
        result.provider_runs.extend(batch.runs)
        if domain := context.collection.options.get("organization_domain"):
            normalized = normalize_domain(str(domain))
            domain_result = await DomainModule().investigate(
                Target(type="domain", value=normalized), context
            )
            for item in domain_result.evidence:
                item.metadata.setdefault("organization_association", "user_provided")
                item.metadata.setdefault("queried_organization", target.value)
            result.evidence.extend(domain_result.evidence)
            result.issues.extend(domain_result.issues)
            result.provider_runs.extend(domain_result.provider_runs)
            result.limitations.extend(domain_result.limitations)
        return result
