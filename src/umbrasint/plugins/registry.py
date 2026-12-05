"""Explicit extension registry populated only by user-enabled installed plugins."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


class PluginRegistry:
    def __init__(self) -> None:
        self.providers: dict[str, type[Any]] = {}
        self.modules: dict[str, type[Any]] = {}
        self.report_formats: dict[str, Callable[..., Any]] = {}
        self.entity_parsers: dict[str, Callable[..., Any]] = {}
        self.correlation_rules: dict[str, Callable[..., Any]] = {}

    @staticmethod
    def _identifier(value: str) -> str:
        import re

        if not re.fullmatch(r"[a-z][a-z0-9_]{1,40}", value):
            raise ValueError("Extension identifiers must be lowercase and at most 41 characters")
        return value

    @staticmethod
    def _unique(registry: dict[str, Any], name: str, value: Any) -> None:
        if name in registry:
            raise ValueError(f"Duplicate plugin extension: {name}")
        registry[name] = value

    def register_provider(self, name: str, provider_class: type[Any]) -> None:
        self._unique(self.providers, self._identifier(name), provider_class)

    def register_module(self, name: str, module_class: type[Any]) -> None:
        self._unique(self.modules, self._identifier(name), module_class)

    def register_report_format(self, name: str, generator: Callable[..., Any]) -> None:
        self._unique(self.report_formats, self._identifier(name), generator)

    def register_entity_parser(self, name: str, parser: Callable[..., Any]) -> None:
        self._unique(self.entity_parsers, self._identifier(name), parser)

    def register_correlation_rule(self, name: str, rule: Callable[..., Any]) -> None:
        self._unique(self.correlation_rules, self._identifier(name), rule)


plugin_registry = PluginRegistry()
