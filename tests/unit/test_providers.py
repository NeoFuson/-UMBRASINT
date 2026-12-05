from umbrasint.core.http import HttpService
from umbrasint.core.models import Target
from umbrasint.core.settings import Settings
from umbrasint.providers.crtsh import CrtShProvider
from umbrasint.providers.rdap import RDAPProvider
from umbrasint.providers.ripestat import RIPEStatProvider
from umbrasint.security.credentials import CredentialStore


def provider(cls, settings=None):
    settings = settings or Settings()
    return cls(settings, HttpService(settings.limits()), CredentialStore())


def test_rdap_normalization_preserves_registration_provenance() -> None:
    target = Target(type="domain", value="example.com")
    data = {
        "objectClassName": "domain",
        "handle": "EXAMPLE",
        "ldhName": "EXAMPLE.COM",
        "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
            }
        ],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.COM."}],
        "secureDNS": {"delegationSigned": True},
    }
    items = provider(RDAPProvider).normalize(target, data, "https://rdap.test/domain/example.com")
    assert [item.data_type for item in items] == [
        "registration",
        "registrar",
        "registration_nameserver",
        "rdap_secure_dns",
    ]
    assert all(item.provider == "rdap" for item in items)
    assert all(item.confidence == 0.95 for item in items)


def test_crtsh_deduplicates_and_excludes_unrelated_names() -> None:
    rows = [
        {"id": 1, "name_value": "WWW.EXAMPLE.COM\n*.example.com\nunrelated.invalid"},
        {"id": 2, "name_value": "www.example.com", "not_before": "2025-01-01"},
        {"id": 3, "name_value": "bad..example.com"},
    ]
    target = Target(type="domain", value="example.com")
    items = provider(CrtShProvider).normalize(target, rows, 100)
    names = {item.entity_value for item in items}
    assert "www.example.com" in names
    assert "example.com" in names
    assert "unrelated.invalid" not in names
    assert all(item.data_type == "certificate_identity" for item in items)


def test_ripestat_normalization() -> None:
    item = provider(RIPEStatProvider).normalize(
        Target(type="ip", value="1.1.1.1"),
        {"prefix": "1.1.1.0/24", "asns": ["13335"]},
        "https://stat.ripe.net/",
    )[0]
    assert item.value["asns"] == ["13335"]
    assert item.verification_status.value == "externally_reported"
