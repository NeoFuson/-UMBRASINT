from types import SimpleNamespace

import dns.flags
import dns.resolver
import pytest

from umbrasint.core.settings import Settings
from umbrasint.modules.dns.collector import DNSCollector


class FakeResolver:
    lifetime = 1
    nameservers = ()

    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.queries = []

    async def resolve(self, name, record_type, **kwargs):
        self.queries.append((name, record_type))
        if self.error:
            raise self.error
        return self.response


class FakeRRset:
    ttl = 60

    def __init__(self, records):
        self.records = records

    def __iter__(self):
        return iter(self.records)


def response_for(rdata, record_type="PTR"):
    return SimpleNamespace(
        rrset=FakeRRset(rdata),
        response=SimpleNamespace(flags=dns.flags.AD),
    )


@pytest.mark.asyncio
async def test_reverse_lookup_uses_standard_reverse_name() -> None:
    rdata = SimpleNamespace(target="one.one.one.one.")
    resolver = FakeResolver(response_for([rdata]))
    collector = DNSCollector(Settings(), resolver=resolver)
    result = await collector.reverse("1.1.1.1")
    assert resolver.queries[0][0] == "1.1.1.1.in-addr.arpa."
    assert result.records[0]["target"] == "one.one.one.one"
    assert result.authenticated_data is True


@pytest.mark.asyncio
async def test_nxdomain_is_not_an_outage() -> None:
    resolver = FakeResolver(error=dns.resolver.NXDOMAIN())
    result = await DNSCollector(Settings(), resolver=resolver).resolve("missing.example", "A")
    assert result.status == "nxdomain"
    assert result.error is None


def test_txt_and_address_normalization() -> None:
    txt = SimpleNamespace(strings=(b"v=spf1 ", b"-all"))
    address = SimpleNamespace(address="2001:0db8::1")
    assert DNSCollector._normalize_record("TXT", txt, 30)["value"] == "v=spf1 -all"
    assert DNSCollector._normalize_record("AAAA", address, 30)["value"] == "2001:db8::1"
