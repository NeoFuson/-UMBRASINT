"""Lazy provider discovery, selection, health, and failure isolation."""

from __future__ import annotations

import asyncio
import importlib
from dataclasses import dataclass, field
from typing import Any

from umbrasint.core.exceptions import ValidationError
from umbrasint.core.http import HttpService
from umbrasint.core.models import Evidence, Issue, ProviderRun, Target
from umbrasint.core.settings import Settings
from umbrasint.plugins import PluginManager, plugin_registry
from umbrasint.providers.base import BaseProvider, CollectionContext, ProviderOutcome
from umbrasint.security.credentials import CredentialStore

PROVIDER_CLASSES: dict[str, tuple[str, str]] = {
    "rdap": ("umbrasint.providers.rdap", "RDAPProvider"),
    "crtsh": ("umbrasint.providers.crtsh", "CrtShProvider"),
    "ripestat": ("umbrasint.providers.ripestat", "RIPEStatProvider"),
    "github": ("umbrasint.providers.github", "GitHubProvider"),
    "otx": ("umbrasint.providers.otx", "OTXProvider"),
    "abuseipdb": ("umbrasint.providers.abuseipdb", "AbuseIPDBProvider"),
    "virustotal": ("umbrasint.providers.virustotal", "VirusTotalProvider"),
    "urlscan": ("umbrasint.providers.urlscan", "URLScanProvider"),
    "shodan": ("umbrasint.providers.shodan", "ShodanProvider"),
    "urlhaus": ("umbrasint.providers.urlhaus", "URLhausProvider"),
    "threatfox": ("umbrasint.providers.threatfox", "ThreatFoxProvider"),
    "cisa_kev": ("umbrasint.providers.cisa_kev", "CisaKevProvider"),
    "wayback": ("umbrasint.providers.wayback", "WaybackProvider"),
    "commoncrawl": ("umbrasint.providers.commoncrawl", "CommonCrawlProvider"),
    "shodan_internetdb": (
        "umbrasint.providers.shodan_internetdb",
        "ShodanInternetDBProvider",
    ),
    "ipwhois": ("umbrasint.providers.ipwhois", "IPWhoisProvider"),
    "mnemonic": ("umbrasint.providers.mnemonic", "MnemonicPassiveDNSProvider"),
    "nvd": ("umbrasint.providers.nvd", "NVDProvider"),
    "epss": ("umbrasint.providers.epss", "EPSSProvider"),
    "osv": ("umbrasint.providers.osv", "OSVProvider"),
    "peeringdb": ("umbrasint.providers.peeringdb", "PeeringDBProvider"),
    "gitlab": ("umbrasint.providers.gitlab", "GitLabProvider"),
    "hackernews": ("umbrasint.providers.hackernews", "HackerNewsProvider"),
    "hackertarget": ("umbrasint.providers.hackertarget", "HackerTargetProvider"),
    "malwarebazaar": ("umbrasint.providers.malwarebazaar", "MalwareBazaarProvider"),
    "hibp": ("umbrasint.providers.hibp", "HIBPProvider"),
    "bgpview": ("umbrasint.providers.bgpview", "BGPViewProvider"),
}


@dataclass(slots=True)
class CollectionBatch:
    evidence: list[Evidence] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    runs: list[ProviderRun] = field(default_factory=list)

    def add(self, outcome: ProviderOutcome) -> None:
        self.evidence.extend(outcome.evidence)
        if outcome.issue:
            self.issues.append(outcome.issue)
        if outcome.run:
            self.runs.append(outcome.run)


class ProviderRegistry:
    def __init__(
        self,
        settings: Settings,
        http: HttpService,
        credentials: CredentialStore | None = None,
    ) -> None:
        self.settings = settings
        self.http = http
        self.credentials = credentials or CredentialStore()
        self._instances: dict[str, BaseProvider] = {}
        self.plugins = PluginManager(settings)
        self.plugins.load_enabled()

    def names(self) -> list[str]:
        return sorted({*PROVIDER_CLASSES, *plugin_registry.providers})

    def get(self, name: str) -> BaseProvider:
        if name not in self.names():
            raise ValidationError(
                f"Unknown provider: {name}",
                hint="Run 'umbra sources list' for available providers.",
            )
        if name not in self._instances:
            if name in PROVIDER_CLASSES:
                module_name, class_name = PROVIDER_CLASSES[name]
                provider_class = getattr(importlib.import_module(module_name), class_name)
            else:
                provider_class = plugin_registry.providers[name]
            self._instances[name] = provider_class(self.settings, self.http, self.credentials)
        return self._instances[name]

    def metadata(self) -> list[dict[str, Any]]:
        return [self.get(name).get_metadata() for name in self.names()]

    def for_target(
        self, target_type: str, requested: list[str] | None = None
    ) -> list[BaseProvider]:
        names = requested or self.names()
        unknown = set(names) - set(self.names())
        if unknown:
            raise ValidationError(f"Unknown providers: {', '.join(sorted(unknown))}")
        providers = [self.get(name) for name in names]
        return [
            provider
            for provider in providers
            if target_type in provider.supported_targets
            and (
                requested is not None
                or (provider.enabled and (not provider.requires_api_key or provider.api_key))
            )
        ]

    async def collect_many(
        self,
        providers: list[BaseProvider],
        target: Target,
        context: CollectionContext,
    ) -> CollectionBatch:
        progress = context.progress
        if progress and providers:
            progress("providers_planned", f"{len(providers)} providers queued")

        async def run_one(provider: BaseProvider) -> ProviderOutcome:
            if progress:
                progress("provider_started", provider.name)
            outcome = await provider.run(target, context)
            if progress:
                progress("provider_completed", provider.name)
            return outcome

        outcomes = await asyncio.gather(*(run_one(provider) for provider in providers))
        batch = CollectionBatch()
        for outcome in outcomes:
            batch.add(outcome)
        return batch

    async def healthchecks(self, requested: list[str] | None = None) -> list[dict[str, Any]]:
        providers = [self.get(name) for name in (requested or self.names())]
        results = await asyncio.gather(
            *(provider.healthcheck() for provider in providers), return_exceptions=True
        )
        normalized: list[dict[str, Any]] = []
        for provider, result in zip(providers, results, strict=True):
            if isinstance(result, BaseException):
                normalized.append(
                    {
                        "provider": provider.name,
                        "status": "failed",
                        "detail": f"Healthcheck error: {type(result).__name__}",
                    }
                )
            else:
                normalized.append(result)
        return normalized

    def circuit_status(self) -> dict[str, Any]:
        return {name: self.http.circuit_status(name) for name in self.names()}
