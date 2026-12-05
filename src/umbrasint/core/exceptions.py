"""Application exceptions with stable, user-facing error semantics."""

from __future__ import annotations


class UmbraError(Exception):
    """Base exception for expected application failures."""

    exit_code = 1

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class ConfigurationError(UmbraError):
    exit_code = 2


class ValidationError(UmbraError):
    exit_code = 2


class SafetyError(ValidationError):
    exit_code = 3


class StorageError(UmbraError):
    exit_code = 4


class ProviderError(UmbraError):
    """A normalized provider failure; it must not fail unrelated providers."""

    exit_code = 5

    def __init__(
        self,
        message: str,
        *,
        provider: str,
        retryable: bool = False,
        status_code: int | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message, hint=hint)
        self.provider = provider
        self.retryable = retryable
        self.status_code = status_code


class ModuleError(UmbraError):
    exit_code = 6
