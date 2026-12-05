"""Strict target parsing shared by all interfaces."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit, urlunsplit

from umbrasint.core.exceptions import ValidationError

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_USERNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?$")
_CONTROLS = re.compile(r"[\x00-\x1f\x7f]")
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)
_ASN = re.compile(r"^AS[0-9]{1,10}$", re.IGNORECASE)
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_PHONE = re.compile(r"^\+[0-9][0-9 ().-]{6,}$")


def normalize_domain(value: str) -> str:
    candidate = value.strip().rstrip(".").lower()
    if not candidate or len(candidate) > 253 or _CONTROLS.search(candidate):
        raise ValidationError("Invalid domain name")
    if any(char in candidate for char in "/@:\\"):
        raise ValidationError("Enter a domain name without a scheme, path, or credentials")
    try:
        ascii_domain = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError("Domain name is not valid IDNA") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not _LABEL.fullmatch(label) for label in labels):
        raise ValidationError("A fully qualified domain name with valid labels is required")
    return ascii_domain


def normalize_ip(value: str) -> str:
    try:
        return ipaddress.ip_address(value.strip()).compressed
    except ValueError as exc:
        raise ValidationError("Invalid IPv4 or IPv6 address") from exc


def normalize_email(value: str) -> str:
    candidate = value.strip()
    if len(candidate) > 254 or candidate.count("@") != 1 or _CONTROLS.search(candidate):
        raise ValidationError("Invalid email address syntax")
    local, domain = candidate.rsplit("@", 1)
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
    ):
        raise ValidationError("Invalid email local part")
    if any(char.isspace() for char in local):
        raise ValidationError("Invalid email local part")
    return f"{local}@{normalize_domain(domain)}"


def normalize_username(value: str) -> str:
    candidate = value.strip().lstrip("@")
    if not _USERNAME.fullmatch(candidate):
        raise ValidationError(
            "Username must be 1-64 characters using letters, digits, '.', '_' or '-'"
        )
    return candidate


def normalize_url(value: str) -> str:
    candidate = value.strip()
    if not candidate or _CONTROLS.search(candidate):
        raise ValidationError("Invalid URL")
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValidationError("Only HTTP and HTTPS URLs are supported")
        if parsed.username is not None or parsed.password is not None:
            raise ValidationError("URLs containing credentials are not accepted")
        hostname = parsed.hostname
        if not hostname:
            raise ValidationError("URL hostname is required")
        try:
            ip = ipaddress.ip_address(hostname)
            host = ip.compressed
            rendered_host = f"[{host}]" if ip.version == 6 else host
        except ValueError:
            host = normalize_domain(hostname)
            rendered_host = host
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            raise ValidationError("Invalid URL port")
        default_port = (parsed.scheme.lower() == "http" and port == 80) or (
            parsed.scheme.lower() == "https" and port == 443
        )
        netloc = rendered_host if port is None or default_port else f"{rendered_host}:{port}"
        path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~%")
        return urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))
    except ValueError as exc:
        if isinstance(exc, ValidationError):
            raise
        raise ValidationError(f"Malformed URL: {exc}") from exc


def normalize_organization(value: str) -> str:
    candidate = " ".join(value.strip().split())
    if not 2 <= len(candidate) <= 200 or _CONTROLS.search(candidate):
        raise ValidationError("Organization name must contain 2-200 printable characters")
    return candidate


def normalize_entity(entity_type: str, value: str) -> str:
    from umbrasint.plugins.registry import plugin_registry

    if parser := plugin_registry.entity_parsers.get(entity_type):
        return str(parser(value)).strip()
    if entity_type in {"domain", "subdomain", "hostname", "reverse_dns"}:
        return value.strip().rstrip(".").casefold()
    if entity_type in {"ip", "asn"}:
        return value.strip().upper() if entity_type == "asn" else normalize_ip(value)
    if entity_type == "username":
        return value.casefold()
    if entity_type == "email":
        local, _, domain = value.partition("@")
        return f"{local}@{domain.casefold()}"
    if entity_type in {"hash", "md5", "sha1", "sha256", "sha512"}:
        return normalize_hash(value)
    if entity_type == "phone":
        return re.sub(r"[^+0-9]", "", value.strip())
    if entity_type in {"organization", "registrar", "network"}:
        return " ".join(value.casefold().split())
    return value.strip()


def hash_algorithm(value: str) -> str | None:
    """Return the algorithm implied by a hexadecimal digest length, if recognized."""
    candidate = value.strip()
    if not re.fullmatch(r"[0-9a-fA-F]+", candidate):
        return None
    return _HASH_LENGTHS.get(len(candidate))


def normalize_hash(value: str) -> str:
    candidate = value.strip().lower()
    if hash_algorithm(candidate) is None:
        raise ValidationError(
            "Hash must be hexadecimal with 32 (MD5), 40 (SHA-1), 64 (SHA-256), "
            "or 128 (SHA-512) characters"
        )
    return candidate


@dataclass(frozen=True, slots=True)
class IndicatorDetection:
    """A normalized interpretation of a single user-supplied indicator."""

    module: str
    target_type: str
    value: str
    label: str
    reason: str
    alternatives: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, object]:
        return {
            "module": self.module,
            "target_type": self.target_type,
            "value": self.value,
            "label": self.label,
            "reason": self.reason,
            "alternatives": list(self.alternatives),
        }


def detect_indicator(value: str) -> IndicatorDetection:
    """Detect the most likely module for a single indicator without network access.

    Ambiguous inputs are normalized with the most specific safe interpretation and
    report alternatives so an interface can offer an explicit override.
    """
    text = value.strip()
    if not text:
        raise ValidationError("Enter a target to investigate")
    if len(text) > 2048 or _CONTROLS.search(text):
        raise ValidationError("Target is too long or contains control characters")
    lowered = text.lower()

    if lowered.startswith(("http://", "https://")):
        return IndicatorDetection("url", "url", normalize_url(text), "URL", "HTTP or HTTPS URL")
    if "@" in text and not text.startswith("@"):
        return IndicatorDetection(
            "email", "email", normalize_email(text), "Email", "address with a valid domain"
        )
    if _CVE.fullmatch(text):
        return IndicatorDetection("cve", "cve", text.upper(), "CVE", "vulnerability identifier")
    algorithm = hash_algorithm(text)
    if algorithm:
        return IndicatorDetection(
            "hash", "hash", text.lower(), f"{algorithm.upper()} hash", "hexadecimal digest"
        )
    if _ASN.fullmatch(text):
        number = int(text[2:])
        if number > 4_294_967_295:
            raise ValidationError("ASN is outside the 32-bit autonomous-system range")
        return IndicatorDetection("asn", "asn", f"AS{number}", "ASN", "autonomous-system number")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        address = None
    if address is not None:
        return IndicatorDetection(
            "ip",
            "ip",
            address.compressed,
            f"IPv{address.version} address",
            "valid IP address",
        )
    if _PHONE.fullmatch(text):
        return IndicatorDetection(
            "phone",
            "phone",
            re.sub(r"[^+0-9]", "", text),
            "Phone",
            "international number beginning with +",
        )
    if "." in text and " " not in text and not text.endswith("."):
        try:
            domain = normalize_domain(text)
        except ValidationError:
            pass
        else:
            alternatives: tuple[str, ...] = ()
            try:
                normalize_username(text)
            except ValidationError:
                pass
            else:
                alternatives = ("username",)
            return IndicatorDetection(
                "domain",
                "domain",
                domain,
                "Domain",
                "fully qualified domain name",
                alternatives,
            )
    try:
        username = normalize_username(text)
    except ValidationError as exc:
        raise ValidationError(
            "Could not determine the indicator type",
            hint="Use an explicit module for unusual targets.",
        ) from exc
    return IndicatorDetection(
        "username", "username", username, "Username", "account or profile name"
    )
