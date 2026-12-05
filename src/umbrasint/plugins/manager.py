"""Installed-entry-point discovery with explicit enablement and error isolation."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import re
from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field

from umbrasint.core.settings import Settings
from umbrasint.plugins.registry import plugin_registry

ENTRY_POINT_GROUP = "umbrasint.plugins"
PLUGIN_API_VERSION = 1


class PluginMetadata(BaseModel):
    id: str
    name: str
    version: str
    api_version: int = PLUGIN_API_VERSION
    description: str = ""
    permissions: list[str] = Field(default_factory=list)
    required_dependencies: list[str] = Field(default_factory=list)
    configuration_schema: dict[str, Any] = Field(default_factory=dict)


class BasePlugin(ABC):
    metadata: PluginMetadata

    @abstractmethod
    def register(self, registry: Any) -> None:
        """Register concrete extensions; called only after explicit user enablement."""


class PluginManager:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._states: dict[str, dict[str, Any]] = {}

    @staticmethod
    def entry_points() -> list[Any]:
        points = importlib.metadata.entry_points(group=ENTRY_POINT_GROUP)
        return sorted(points, key=lambda item: item.name)

    def discover(self) -> list[dict[str, Any]]:
        enabled = set(self.settings.plugins.enabled)
        loaded_states = self.load_enabled()
        results = []
        for point in self.entry_points():
            state = loaded_states.get(point.name, {})
            results.append(
                {
                    "id": point.name,
                    "distribution": getattr(getattr(point, "dist", None), "name", "unknown"),
                    "distribution_version": getattr(
                        getattr(point, "dist", None), "version", "unknown"
                    ),
                    "entry_point": point.value,
                    "enabled": point.name in enabled,
                    "status": state.get(
                        "status", "disabled" if point.name not in enabled else "not_loaded"
                    ),
                    "detail": state.get("detail"),
                    "metadata": state.get("metadata"),
                }
            )
        return results

    def load_enabled(self) -> dict[str, dict[str, Any]]:
        for name in dict.fromkeys(self.settings.plugins.enabled):
            if name in self._states:
                continue
            if not re.fullmatch(r"[a-z][a-z0-9_]{1,40}", name):
                self._states[name] = {"status": "failed", "detail": "Invalid plugin identifier"}
                continue
            point = next((item for item in self.entry_points() if item.name == name), None)
            if point is None:
                self._states[name] = {
                    "status": "failed",
                    "detail": "Installed entry point not found",
                }
                continue
            try:
                plugin = point.load()
                if isinstance(plugin, type):
                    plugin = plugin()
                if not isinstance(plugin, BasePlugin):
                    raise TypeError("Entry point is not a BasePlugin instance")
                metadata = plugin.metadata
                if metadata.id != name or metadata.api_version != PLUGIN_API_VERSION:
                    raise ValueError("Plugin identifier or API version is incompatible")
                missing = [
                    dependency
                    for dependency in metadata.required_dependencies
                    if importlib.util.find_spec(dependency) is None
                ]
                if missing:
                    raise ImportError(f"Missing declared dependencies: {', '.join(missing)}")
                plugin.register(plugin_registry)
                self._states[name] = {
                    "status": "loaded",
                    "metadata": metadata.model_dump(mode="json"),
                    "permissions": metadata.permissions,
                }
            except Exception as exc:
                # Enabled third-party code is isolated from core startup and other plugins.
                self._states[name] = {
                    "status": "failed",
                    "detail": f"{type(exc).__name__}: plugin initialization failed",
                }
        return self._states
