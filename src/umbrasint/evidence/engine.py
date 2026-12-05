"""Evidence factory enforcing explicit provenance and documented confidence."""

from __future__ import annotations

from typing import Any

from umbrasint.core.models import (
    DataOrigin,
    Evidence,
    VerificationStatus,
    confidence_for,
)


class EvidenceFactory:
    def create(
        self,
        *,
        entity_type: str,
        entity_value: str,
        data_type: str,
        value: Any,
        source: str,
        provider: str,
        confidence_rule: str,
        verification_status: VerificationStatus,
        data_origin: DataOrigin,
        source_url: str | None = None,
        metadata: dict[str, Any] | None = None,
        investigation_id: str = "",
    ) -> Evidence:
        return Evidence(
            investigation_id=investigation_id,
            entity_type=entity_type,
            entity_value=entity_value,
            data_type=data_type,
            value=value,
            source=source,
            source_url=source_url,
            provider=provider,
            confidence=confidence_for(confidence_rule),
            verification_status=verification_status,
            data_origin=data_origin,
            metadata=metadata or {},
        )

    def observed(
        self,
        *,
        entity_type: str,
        entity_value: str,
        data_type: str,
        value: Any,
        source: str,
        provider: str = "local",
        source_url: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Evidence:
        return self.create(
            entity_type=entity_type,
            entity_value=entity_value,
            data_type=data_type,
            value=value,
            source=source,
            provider=provider,
            source_url=source_url,
            confidence_rule="direct_observation",
            verification_status=VerificationStatus.OBSERVED,
            data_origin=DataOrigin.OBSERVED,
            metadata=metadata,
        )

    def external(
        self,
        *,
        entity_type: str,
        entity_value: str,
        data_type: str,
        value: Any,
        source: str,
        provider: str,
        source_url: str | None = None,
        metadata: dict[str, Any] | None = None,
        confidence_rule: str = "provider_report",
        historical: bool = False,
    ) -> Evidence:
        return self.create(
            entity_type=entity_type,
            entity_value=entity_value,
            data_type=data_type,
            value=value,
            source=source,
            provider=provider,
            source_url=source_url,
            confidence_rule="historical_record" if historical else confidence_rule,
            verification_status=(
                VerificationStatus.HISTORICAL
                if historical
                else VerificationStatus.EXTERNALLY_REPORTED
            ),
            data_origin=DataOrigin.ARCHIVE if historical else DataOrigin.EXTERNAL_PROVIDER,
            metadata=metadata,
        )
