"""Certificate intelligence for a domain: CT identities plus the live leaf."""

from __future__ import annotations

from typing import ClassVar

from umbrasint.core.exceptions import SafetyError
from umbrasint.core.models import Issue, ModuleResult, Target
from umbrasint.modules.base import BaseModule, ModuleContext
from umbrasint.modules.url.inspector import SafeWebInspector
from umbrasint.utils.validation import normalize_domain


class CertificateModule(BaseModule):
    """Inspect public certificate identities without contacting the target blindly.

    Certificate Transparency rows are historical observations. The live TLS
    leaf is collected through the same SSRF-guarded inspector used by the URL
    and domain modules, and it only proves what the endpoint presented at
    collection time.
    """

    name = "certificate"
    target_type = "domain"
    default_providers: ClassVar[list[str]] = ["crtsh"]

    def normalize(self, target: str) -> str:
        return normalize_domain(target)

    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        result = ModuleResult(module=self.name, target=target)
        result.limitations.extend(
            [
                "Certificate Transparency is a historical public log and is not exhaustive.",
                "A certificate naming a hostname does not prove the hostname currently resolves or belongs to the target.",
                "The live leaf certificate reflects one endpoint at collection time; revocation was not checked.",
            ]
        )
        if context.settings.privacy.local_only:
            result.issues.append(
                Issue(
                    source=self.name,
                    message="Certificate collection is disabled in local-only mode",
                    code="local_only",
                )
            )
            return result

        providers = context.providers.for_target(target.type, self.selected(context))
        context.notify(
            "providers",
            "Certificate Transparency queries: "
            + (", ".join(item.name for item in providers) or "none enabled"),
        )
        batch = await context.providers.collect_many(providers, target, context.collection)
        result.evidence.extend(batch.evidence)
        result.issues.extend(batch.issues)
        result.provider_runs.extend(batch.runs)

        if context.collection.options.get("inspect_tls", True):
            context.notify("tls", f"Observing live TLS leaf for {target.value}")
            try:
                async with SafeWebInspector(context.settings) as inspector:
                    inspection = await inspector.inspect(
                        f"https://{target.value}/", queried_domain=target.value
                    )
                leaf = [item for item in inspection.evidence if item.data_type == "tls_certificate"]
                result.evidence.extend(leaf)
                if not leaf:
                    result.issues.append(
                        Issue(
                            source="safe_tls",
                            message="No live leaf certificate was returned",
                            code="tls_no_certificate",
                        )
                    )
                result.issues.extend(
                    item for item in inspection.issues if item.code.startswith("tls")
                )
            except SafetyError as exc:
                result.issues.append(
                    Issue(source="safe_tls", message=exc.message, code="ssrf_blocked")
                )
            except Exception as exc:
                result.issues.append(
                    Issue(
                        source="safe_tls",
                        message=f"TLS observation failed: {type(exc).__name__}",
                        code="tls_error",
                    )
                )
        return result
