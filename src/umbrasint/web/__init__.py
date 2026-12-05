"""Optional local web interface sharing the CLI's core services."""

from umbrasint.web.security import WebGuard, is_loopback_host, validate_binding

__all__ = ["WebGuard", "is_loopback_host", "validate_binding"]
