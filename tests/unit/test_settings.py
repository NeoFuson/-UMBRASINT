import tomllib
from pathlib import Path

import pytest

from umbrasint.core.exceptions import ConfigurationError
from umbrasint.core.settings import Profile, Settings, load_settings, save_settings, settings_toml


def test_configuration_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    settings = Settings()
    settings.general.profile = Profile.LITE
    settings.network.nameservers = ["1.1.1.1", "2606:4700:4700::1111"]
    settings.storage.database = str(tmp_path / "evidence.db")
    save_settings(settings, path)
    loaded = load_settings(path)
    assert loaded.general.profile is Profile.LITE
    assert loaded.network.nameservers == settings.network.nameservers
    assert loaded.limits().max_concurrency == 2
    assert loaded.database_path == tmp_path / "evidence.db"
    assert "key" not in path.read_text().lower()


def test_network_overrides_do_not_change_profile_safety_bounds() -> None:
    settings = Settings()
    settings.network.max_concurrency = 32
    settings.network.max_response_size = 1024
    assert settings.limits(Profile.LITE).max_concurrency == 32
    assert settings.limits(Profile.LITE).max_response_size == 1024


def test_unknown_configuration_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("[general]\nunknown = true\n")
    with pytest.raises(ConfigurationError):
        load_settings(path)


def test_serialized_configuration_is_valid_toml() -> None:
    parsed = tomllib.loads(settings_toml(Settings()))
    assert parsed["privacy"]["automatic_file_upload"] is False


def test_bgpview_is_disabled_by_default_but_can_be_enabled() -> None:
    settings = Settings()
    assert "bgpview" in settings.providers
    assert settings.providers["bgpview"] is False
    assert settings.provider_enabled("bgpview") is False

    settings.providers["bgpview"] = True
    assert settings.provider_enabled("bgpview") is True


def test_older_configuration_receives_new_provider_defaults(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        "[providers]\nrdap = true\ncrtsh = false\n",
        encoding="utf-8",
    )
    loaded = load_settings(path)
    assert loaded.providers["crtsh"] is False
    assert loaded.providers["nvd"] is True
    assert loaded.providers["shodan_internetdb"] is True
    assert loaded.providers["hackertarget"] is False
