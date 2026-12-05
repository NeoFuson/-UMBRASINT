"""Small, side-effect-free platform and resource profile detection."""

from __future__ import annotations

import os
import platform
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class PlatformInfo:
    system: str
    release: str
    machine: str
    python: str
    termux: bool
    windows: bool
    default_profile: str


def is_termux() -> bool:
    prefix = os.environ.get("PREFIX", "")
    return "com.termux" in prefix or bool(os.environ.get("TERMUX_VERSION"))


def detect_platform() -> PlatformInfo:
    system = platform.system() or sys.platform
    termux = is_termux()
    return PlatformInfo(
        system=system,
        release=platform.release(),
        machine=platform.machine() or "unknown",
        python=platform.python_version(),
        termux=termux,
        windows=system == "Windows",
        default_profile="lite" if termux else "balanced",
    )


def platform_summary() -> dict[str, str | bool]:
    return asdict(detect_platform())


def default_config_dir() -> Path:
    if override := os.environ.get("UMBRASINT_CONFIG_DIR"):
        return Path(override).expanduser()
    home = Path.home()
    if platform.system() == "Windows":
        return Path(os.environ.get("APPDATA", home / "AppData/Roaming")) / "UMBRASINT"
    if platform.system() == "Darwin":
        return home / "Library/Application Support/umbrasint"
    return Path(os.environ.get("XDG_CONFIG_HOME", home / ".config")) / "umbrasint"


def default_data_dir() -> Path:
    if override := os.environ.get("UMBRASINT_DATA_DIR"):
        return Path(override).expanduser()
    home = Path.home()
    if platform.system() == "Windows":
        return Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local")) / "UMBRASINT"
    if platform.system() == "Darwin":
        return home / "Library/Application Support/umbrasint"
    return Path(os.environ.get("XDG_DATA_HOME", home / ".local/share")) / "umbrasint"
