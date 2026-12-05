import pytest

from umbrasint.core.exceptions import ValidationError
from umbrasint.utils.validation import (
    detect_indicator,
    hash_algorithm,
    normalize_entity,
    normalize_hash,
)


@pytest.mark.parametrize(
    ("value", "module", "normalized", "alternatives"),
    [
        ("https://Example.com/a#fragment", "url", "https://example.com/a", ()),
        ("Analyst@Example.COM", "email", "Analyst@example.com", ()),
        ("cve-2024-3094", "cve", "CVE-2024-3094", ()),
        ("as15169", "asn", "AS15169", ()),
        ("2001:0db8::1", "ip", "2001:db8::1", ()),
        ("+1 (415) 555-0100", "phone", "+14155550100", ()),
        ("example.com", "domain", "example.com", ("username",)),
        ("@example-user", "username", "example-user", ()),
        (
            "44D88612FEA8A8F36DE82E1278ABB02F",
            "hash",
            "44d88612fea8a8f36de82e1278abb02f",
            (),
        ),
    ],
)
def test_detect_indicator_returns_module_and_normalized_value(
    value: str,
    module: str,
    normalized: str,
    alternatives: tuple[str, ...],
) -> None:
    detection = detect_indicator(value)
    assert detection.module == module
    assert detection.value == normalized
    assert detection.target_type == module
    assert detection.alternatives == alternatives
    assert detection.label


def test_detect_indicator_rejects_empty_and_unparseable_values() -> None:
    with pytest.raises(ValidationError):
        detect_indicator("   ")
    with pytest.raises(ValidationError) as error:
        detect_indicator("not a valid indicator!")
    assert "Could not determine" in error.value.message


def test_hash_algorithm_and_normalization_cover_supported_lengths() -> None:
    assert hash_algorithm("a" * 32) == "md5"
    assert hash_algorithm("b" * 40) == "sha1"
    assert hash_algorithm("c" * 64) == "sha256"
    assert hash_algorithm("d" * 128) == "sha512"
    assert hash_algorithm("z" * 32) is None
    assert hash_algorithm("a" * 33) is None
    assert normalize_hash("A" * 64) == "a" * 64
    with pytest.raises(ValidationError):
        normalize_hash("a" * 33)


def test_hash_and_phone_entity_normalization() -> None:
    assert normalize_entity("sha256", "A" * 64) == "a" * 64
    assert normalize_entity("phone", "+1 (415) 555-0100") == "+14155550100"
