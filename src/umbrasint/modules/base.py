"""Consistent investigation module contract."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import ClassVar

from umbrasint.core.models import ModuleResult, Target
from umbrasint.core.settings import Settings
from umbrasint.modules.dns.collector import DNSCollector
from umbrasint.providers.base import CollectionContext
from umbrasint.providers.registry import ProviderRegistry

ProgressCallback = Callable[[str, str], None]


@dataclass(slots=True)
class ModuleContext:
    settings: Settings
    providers: ProviderRegistry
    dns: DNSCollector
    collection: CollectionContext
    selected_providers: list[str] | None = None
    progress: ProgressCallback | None = None

    def notify(self, event: str, message: str) -> None:
        if self.progress:
            self.progress(event, message)


class BaseModule(ABC):
    name: ClassVar[str]
    target_type: ClassVar[str]
    default_providers: ClassVar[list[str]] = []

    @abstractmethod
    def normalize(self, target: str) -> str:
        """Validate and normalize user input before creating an investigation."""

    @abstractmethod
    async def investigate(self, target: Target, context: ModuleContext) -> ModuleResult:
        """Collect independently testable, provenance-preserving results."""

    def selected(self, context: ModuleContext) -> list[str]:
        return context.selected_providers or self.default_providers
