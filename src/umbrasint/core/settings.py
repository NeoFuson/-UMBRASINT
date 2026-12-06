"""Validated TOML configuration and deterministic resource profiles."""

from __future__ import annotations

import os
import tomllib
from contextlib import suppress
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as PydanticValidationError

from umbrasint.core.exceptions import ConfigurationError
from umbrasint.core.platform import default_config_dir, default_data_dir, detect_platform


class Profile(StrEnum):
    LITE = "lite"
    BALANCED = "balanced"
    PERFORMANCE = "performance"


class ProfileLimits(BaseModel):
    max_concurrency: int
    timeout: float
    provider_timeout: float
    investigation_timeout: float
    max_response_size: int
    max_redirects: int
    max_dns_records: int
    max_subdomains: int
    cache_ttl: int
    max_graph_nodes: int


PROFILES: dict[Profile, ProfileLimits] = {
    Profile.LITE: ProfileLimits(
        max_concurrency=2,
        timeout=8,
        provider_timeout=15,
        investigation_timeout=90,
        max_response_size=1_048_576,
        max_redirects=2,
        max_dns_records=100,
        max_subdomains=100,
        cache_ttl=3600,
        max_graph_nodes=500,
    ),
    Profile.BALANCED: ProfileLimits(
        max_concurrency=5,
        timeout=12,
        provider_timeout=30,
        investigation_timeout=150,
        max_response_size=2_097_152,
        max_redirects=3,
        max_dns_records=300,
        max_subdomains=300,
        cache_ttl=21600,
        max_graph_nodes=2000,
    ),
    Profile.PERFORMANCE: ProfileLimits(
        max_concurrency=12,
        timeout=20,
        provider_timeout=45,
        investigation_timeout=240,
        max_response_size=8_388_608,
        max_redirects=5,
        max_dns_records=1000,
        max_subdomains=1000,
        cache_ttl=86400,
        max_graph_nodes=10000,
    ),
}


class GeneralSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: Profile = Field(default_factory=lambda: Profile(detect_platform().default_profile))
    language: str = "en"
    telemetry: bool = False


class StorageSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    database: str = Field(default_factory=lambda: str(default_data_dir() / "umbrasint.db"))


class NetworkSettings(BaseModel):
    """Optional overrides; omitted values follow the active performance profile."""

    model_config = ConfigDict(extra="forbid")

    timeout: float | None = Field(default=None, gt=0, le=120)
    provider_timeout: float | None = Field(default=None, gt=0, le=300)
    investigation_timeout: float | None = Field(default=None, gt=0, le=600)
    max_redirects: int | None = Field(default=None, ge=0, le=10)
    max_response_size: int | None = Field(default=None, ge=1024, le=33_554_432)
    max_concurrency: int | None = Field(default=None, ge=1, le=32)
    nameservers: list[str] = Field(default_factory=list)


DEFAULT_PROVIDERS: dict[str, bool] = {
    "rdap": True,
    "crtsh": True,
    "ripestat": True,
    "dns": True,
    "github": True,
    "urlhaus": False,
    "threatfox": False,
    "cisa_kev": True,
    "wayback": False,
    "commoncrawl": False,
    "otx": False,
    "abuseipdb": False,
    "virustotal": False,
    "urlscan": True,
    "shodan": False,
    "shodan_internetdb": True,
    "ipwhois": True,
    "mnemonic": True,
    "nvd": True,
    "epss": True,
    "osv": True,
    "peeringdb": True,
    "gitlab": True,
    "hackernews": True,
    "hackertarget": False,
    "malwarebazaar": True,
    "hibp": False,
    # Disabled by default: the public API host was unresolvable during the
    # 2026-12 audit. Keep the adapter available for explicit opt-in.
    "bgpview": False,
}


class PrivacySettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    local_only: bool = False
    require_external_submission_consent: bool = True
    automatic_file_upload: bool = False


class PluginsSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: list[str] = Field(default_factory=list)


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    general: GeneralSettings = Field(default_factory=GeneralSettings)
    storage: StorageSettings = Field(default_factory=StorageSettings)
    network: NetworkSettings = Field(default_factory=NetworkSettings)
    providers: dict[str, bool] = Field(default_factory=lambda: DEFAULT_PROVIDERS.copy())
    privacy: PrivacySettings = Field(default_factory=PrivacySettings)
    plugins: PluginsSettings = Field(default_factory=PluginsSettings)

    @property
    def database_path(self) -> Path:
        value = os.path.expandvars(self.storage.database)
        return Path(value).expanduser().resolve()

    def limits(self, profile: Profile | str | None = None) -> ProfileLimits:
        selected = Profile(profile or self.general.profile)
        base = PROFILES[selected]
        return base.model_copy(
            update={
                key: value
                for key in (
                    "timeout",
                    "provider_timeout",
                    "investigation_timeout",
                    "max_redirects",
                    "max_response_size",
                    "max_concurrency",
                )
                if (value := getattr(self.network, key)) is not None
            }
        )

    def provider_enabled(self, name: str) -> bool:
        return not self.privacy.local_only and self.providers.get(name, False)


class Runtime:
    """Paths and validated settings shared by CLI and web entry points."""

    def __init__(self, settings: Settings, config_path: Path) -> None:
        self.settings = settings
        self.config_path = config_path


def config_path() -> Path:
    return default_config_dir() / "config.toml"


def load_settings(path: Path | None = None) -> Settings:
    selected = path or config_path()
    if not selected.exists():
        return Settings()
    try:
        with selected.open("rb") as handle:
            raw = tomllib.load(handle)
        settings = Settings.model_validate(raw)
        # Add newly introduced providers to older configuration files without changing
        # explicit user choices for keys that already exist.
        for name, enabled in DEFAULT_PROVIDERS.items():
            settings.providers.setdefault(name, enabled)
        return settings
    except (OSError, tomllib.TOMLDecodeError, PydanticValidationError) as exc:
        raise ConfigurationError(
            f"Cannot load configuration: {exc}",
            hint=f"Fix or move {selected}, then run 'umbra doctor'.",
        ) from exc


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, StrEnum):
        return f'"{value.value}"'
    if isinstance(value, str):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise TypeError(f"Unsupported TOML value: {type(value).__name__}")


def settings_toml(settings: Settings) -> str:
    sections: list[tuple[str, dict[str, Any]]] = [
        ("general", settings.general.model_dump(mode="json")),
        ("storage", {"database": settings.storage.database}),
        (
            "network",
            {
                key: value
                for key, value in settings.network.model_dump(mode="json").items()
                if value is not None and (key != "nameservers" or value)
            },
        ),
        ("providers", settings.providers),
        ("privacy", settings.privacy.model_dump(mode="json")),
        ("plugins", {"enabled": settings.plugins.enabled}),
    ]
    lines = ["# UMBRASINT configuration. Credentials are stored separately.", ""]
    for name, values in sections:
        lines.append(f"[{name}]")
        lines.extend(f"{key} = {_toml_value(value)}" for key, value in values.items())
        lines.append("")
    return "\n".join(lines)


def save_settings(settings: Settings, path: Path | None = None) -> Path:
    selected = path or config_path()
    try:
        selected.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = selected.with_suffix(".tmp")
        temporary.write_text(settings_toml(settings), encoding="utf-8")
        with suppress(OSError):
            temporary.chmod(0o600)
        temporary.replace(selected)
        return selected
    except OSError as exc:
        raise ConfigurationError(f"Cannot save configuration: {exc}") from exc


def initialize_storage(settings: Settings) -> None:
    settings.database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
