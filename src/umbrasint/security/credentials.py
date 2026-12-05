"""Credential storage with environment, optional keyring, and 0600-file backends."""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from pathlib import Path

from umbrasint.core.exceptions import ConfigurationError, ValidationError
from umbrasint.core.platform import default_config_dir

_PROVIDER = re.compile(r"^[a-z][a-z0-9_]{1,40}$")


class CredentialStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_config_dir() / "secrets.toml"

    @staticmethod
    def validate_provider(provider: str) -> str:
        normalized = provider.strip().lower()
        if not _PROVIDER.fullmatch(normalized):
            raise ValidationError("Invalid provider identifier")
        return normalized

    @staticmethod
    def environment_name(provider: str) -> str:
        return f"UMBRASINT_{provider.upper()}_API_KEY"

    def _read_file(self) -> dict[str, str]:
        if not self.path.exists():
            return {}
        try:
            with self.path.open("rb") as handle:
                raw = tomllib.load(handle)
            return {str(k): str(v) for k, v in raw.get("credentials", {}).items()}
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigurationError(f"Cannot read credential store: {exc}") from exc

    def get(self, provider: str) -> str | None:
        provider = self.validate_provider(provider)
        if value := os.environ.get(self.environment_name(provider)):
            return value
        try:
            import keyring  # type: ignore[import-not-found]

            if value := keyring.get_password("umbrasint", provider):
                return value
        except (ImportError, Exception):
            # Backend availability varies especially on Termux; the local fallback is explicit.
            pass
        return self._read_file().get(provider)

    def set(self, provider: str, secret: str, *, prefer_keyring: bool = True) -> str:
        provider = self.validate_provider(provider)
        if not secret.strip():
            raise ValidationError("API key cannot be empty")
        if prefer_keyring:
            try:
                import keyring  # type: ignore[import-not-found]

                keyring.set_password("umbrasint", provider, secret.strip())
                return "keyring"
            except (ImportError, Exception):
                pass
        values = self._read_file()
        values[provider] = secret.strip()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        lines = ["# Restrictive local fallback; do not commit this file.", "[credentials]"]
        lines.extend(f"{key} = {json.dumps(value)}" for key, value in sorted(values.items()))
        temporary = self.path.with_suffix(".tmp")
        try:
            temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
            temporary.chmod(0o600)
            temporary.replace(self.path)
        except OSError as exc:
            raise ConfigurationError(f"Cannot save credential: {exc}") from exc
        return "local-file"

    def delete(self, provider: str) -> bool:
        provider = self.validate_provider(provider)
        removed = False
        try:
            import keyring  # type: ignore[import-not-found]

            keyring.delete_password("umbrasint", provider)
            removed = True
        except (ImportError, Exception):
            pass
        values = self._read_file()
        if provider in values:
            del values[provider]
            lines = ["# Restrictive local fallback; do not commit this file.", "[credentials]"]
            lines.extend(f"{key} = {json.dumps(value)}" for key, value in sorted(values.items()))
            self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.path.chmod(0o600)
            removed = True
        return removed

    def permissions_warning(self) -> str | None:
        if os.name == "nt" or not self.path.exists():
            return None
        mode = stat.S_IMODE(self.path.stat().st_mode)
        if mode & 0o077:
            return f"Credential file {self.path} is accessible by group/other users; run chmod 600."
        return None
