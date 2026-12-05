import pytest

from umbrasint.core.exceptions import ValidationError
from umbrasint.utils.validation import (
    normalize_domain,
    normalize_email,
    normalize_ip,
    normalize_url,
    normalize_username,
)


def test_domain_idna_and_ip_normalization() -> None:
    assert normalize_domain("Exämple.COM.") == "xn--exmple-cua.com"
    assert normalize_ip("2001:0db8::1") == "2001:db8::1"


@pytest.mark.parametrize("value", ["localhost", "example.com/path", "-bad.example", "a..example"])
def test_invalid_domains(value: str) -> None:
    with pytest.raises(ValidationError):
        normalize_domain(value)


def test_email_and_username_validation() -> None:
    assert normalize_email("Analyst@Example.COM") == "Analyst@example.com"
    assert normalize_username("@example-user") == "example-user"
    with pytest.raises(ValidationError):
        normalize_email("a@@example.com")


def test_url_normalization_rejects_credentials_and_fragments() -> None:
    assert normalize_url("HTTPS://Example.COM:443/a#fragment") == "https://example.com/a"
    with pytest.raises(ValidationError):
        normalize_url("https://user:secret@example.com/")
    with pytest.raises(ValidationError):
        normalize_url("file:///etc/passwd")
