from __future__ import annotations

import pytest

from umbrasint.core.exceptions import ValidationError
from umbrasint.core.http import HttpService
from umbrasint.core.models import DataOrigin, Target, VerificationStatus
from umbrasint.core.settings import Settings
from umbrasint.modules.base import ModuleContext
from umbrasint.modules.hash.module import HashModule
from umbrasint.modules.phone.module import PhoneModule
from umbrasint.providers.base import CollectionContext
from umbrasint.providers.registry import ProviderRegistry


def context(settings: Settings, http: HttpService) -> ModuleContext:
    return ModuleContext(
        settings=settings,
        providers=ProviderRegistry(settings, http),
        dns=None,  # type: ignore[arg-type]
        collection=CollectionContext(),
    )


async def test_phone_module_normalizes_and_reports_offline_metadata() -> None:
    pytest.importorskip("phonenumbers")
    module = PhoneModule()
    assert module.normalize("+1 (415) 555-0100") == "+14155550100"

    settings = Settings()
    async with HttpService(settings.limits()) as http:
        result = await module.investigate(
            Target(type="phone", value="+14155550100"),
            context(settings, http),
        )
    assert [item.data_type for item in result.evidence] == [
        "phone_number",
        "phone_carrier_metadata",
    ]
    formatting = result.evidence[0]
    assert formatting.value["e164"] == "+14155550100"
    assert formatting.value["region"] == "US"
    assert formatting.value["valid"] is True
    assert formatting.verification_status is VerificationStatus.USER_PROVIDED
    assert formatting.data_origin is DataOrigin.USER_PROVIDED
    assert formatting.metadata["live_hlr_lookup"] is False
    assert result.evidence[1].metadata["ownership_claim"] is False
    assert any("No call" in item for item in result.limitations)


def test_phone_module_rejects_non_international_input() -> None:
    pytest.importorskip("phonenumbers")
    module = PhoneModule()
    with pytest.raises(ValidationError) as error:
        module.normalize("4155550100")
    assert "international" in error.value.message


async def test_hash_module_stays_local_without_external_consent() -> None:
    module = HashModule()
    digest = "44D88612FEA8A8F36DE82E1278ABB02F"
    assert module.normalize(digest) == digest.lower()

    settings = Settings()
    settings.privacy.local_only = True
    async with HttpService(settings.limits()) as http:
        result = await module.investigate(
            Target(type="hash", value=digest.lower()),
            context(settings, http),
        )
    assert len(result.evidence) == 1
    record = result.evidence[0]
    assert record.data_type == "hash_identifier"
    assert record.value["algorithm"] == "md5"
    assert record.data_origin is DataOrigin.USER_PROVIDED
    assert record.metadata["computed_locally"] is True
    assert any("local-only" in item for item in result.limitations)
    assert result.provider_runs == []


async def test_certificate_module_is_registered_and_respects_local_only() -> None:
    from umbrasint.core.orchestrator import Orchestrator
    from umbrasint.modules.certificate.module import CertificateModule

    assert "certificate" in Orchestrator.available_modules()
    assert Orchestrator.module_class("certificate") is CertificateModule

    settings = Settings()
    settings.privacy.local_only = True
    async with HttpService(settings.limits()) as http:
        result = await CertificateModule().investigate(
            Target(type="domain", value="example.com"),
            context(settings, http),
        )
    assert result.evidence == []
    assert any(issue.code == "local_only" for issue in result.issues)
    assert any("not exhaustive" in item for item in result.limitations)
    assert any("revocation was not checked" in item for item in result.limitations)


async def test_subdomain_module_is_registered_and_respects_local_only() -> None:
    from umbrasint.core.orchestrator import Orchestrator
    from umbrasint.modules.subdomain.module import SubdomainModule

    assert "subdomain" in Orchestrator.available_modules()
    assert Orchestrator.module_class("subdomain") is SubdomainModule

    settings = Settings()
    settings.privacy.local_only = True
    async with HttpService(settings.limits()) as http:
        result = await SubdomainModule().investigate(
            Target(type="domain", value="example.com"),
            context(settings, http),
        )
    assert result.evidence == []
    assert any(issue.code == "local_only" for issue in result.issues)
    assert any("No brute force" in item for item in result.limitations)


def test_subdomain_candidates_are_bounded_to_the_queried_domain() -> None:
    from umbrasint.evidence import EvidenceFactory
    from umbrasint.modules.subdomain.module import SubdomainModule

    factory = EvidenceFactory()
    evidence = [
        factory.observed(
            entity_type="subdomain",
            entity_value="api.example.com",
            data_type="certificate_name",
            value={},
            source="crtsh",
            provider="crtsh",
        ),
        factory.observed(
            entity_type="subdomain",
            entity_value="API.example.com.",
            data_type="certificate_name",
            value={},
            source="crtsh",
            provider="crtsh",
        ),
        factory.observed(
            entity_type="domain",
            entity_value="example.com",
            data_type="certificate_name",
            value={},
            source="crtsh",
            provider="crtsh",
        ),
        factory.observed(
            entity_type="domain",
            entity_value="notexample.com",
            data_type="certificate_name",
            value={},
            source="crtsh",
            provider="crtsh",
        ),
        factory.observed(
            entity_type="domain",
            entity_value="other.org",
            data_type="hackertarget_host",
            value={"hostname": "mail.example.com"},
            source="hackertarget",
            provider="hackertarget",
        ),
        factory.observed(
            entity_type="domain",
            entity_value="other.org",
            data_type="hackertarget_host",
            value={"hostname": "mail.other.org"},
            source="hackertarget",
            provider="hackertarget",
        ),
    ]
    candidates = SubdomainModule._candidates("example.com", evidence)
    assert candidates == ["api.example.com", "mail.example.com"]
