import pytest

from umbrasint.core.settings import Settings
from umbrasint.plugins import PluginManager, PluginRegistry


def test_plugin_identifiers_and_duplicates_are_enforced() -> None:
    registry = PluginRegistry()
    registry.register_provider("example_provider", object)
    with pytest.raises(ValueError, match="Duplicate"):
        registry.register_provider("example_provider", object)
    with pytest.raises(ValueError, match="lowercase"):
        registry.register_module("Bad-Name", object)
    with pytest.raises(ValueError, match="lowercase"):
        registry.register_report_format("x", object)


def test_invalid_enabled_plugin_is_isolated() -> None:
    settings = Settings()
    settings.plugins.enabled = ["missing-plugin", "../escape"]
    manager = PluginManager(settings)
    states = manager.load_enabled()
    assert states["missing-plugin"]["status"] == "failed"
    assert states["../escape"]["status"] == "failed"
    assert "Invalid plugin identifier" in states["../escape"]["detail"]
