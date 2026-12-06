"""Typed evidence, entity, investigation, and module contracts."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from umbrasint.utils.time import utcnow


def new_id() -> str:
    return str(uuid4())


class VerificationStatus(StrEnum):
    OBSERVED = "observed"
    USER_PROVIDED = "user_provided"
    EXTERNALLY_REPORTED = "externally_reported"
    INFERRED = "inferred"
    HISTORICAL = "historical"
    UNVERIFIED = "unverified"
    CONFLICTING = "conflicting"


class DataOrigin(StrEnum):
    OBSERVED = "observed"
    USER_PROVIDED = "user_provided"
    EXTERNAL_PROVIDER = "external_provider"
    INFERENCE = "inference"
    ARCHIVE = "archive"
    UNKNOWN = "unknown"


class InvestigationStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    PARTIAL_TIMEOUT = "partial_timeout"
    TIMED_OUT = "timed_out"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Target(BaseModel):
    type: str
    value: str


class Investigation(BaseModel):
    id: str = Field(default_factory=new_id)
    name: str
    target_type: str
    target_value: str
    status: InvestigationStatus = InvestigationStatus.PENDING
    profile: str
    created_at: datetime = Field(default_factory=utcnow)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class Entity(BaseModel):
    id: str = Field(default_factory=new_id)
    investigation_id: str
    type: str
    value: str
    normalized_value: str
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    metadata: dict[str, Any] = Field(default_factory=dict)


class Evidence(BaseModel):
    """One attributable observation; reputation is never proof of maliciousness."""

    model_config = ConfigDict(validate_assignment=True)

    id: str = Field(default_factory=new_id)
    investigation_id: str = ""
    entity_id: str | None = None
    entity_type: str
    entity_value: str
    data_type: str
    value: Any
    source: str
    source_url: str | None = None
    provider: str
    collected_at: datetime = Field(default_factory=utcnow)
    confidence: float = Field(ge=0.0, le=1.0)
    verification_status: VerificationStatus
    data_origin: DataOrigin
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("entity_value", "data_type", "source", "provider")
    @classmethod
    def non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value.strip()


class Relationship(BaseModel):
    id: str = Field(default_factory=new_id)
    investigation_id: str = ""
    source_entity_id: str
    target_entity_id: str
    relationship_type: str
    evidence_id: str
    confidence: float = Field(ge=0.0, le=1.0)
    created_at: datetime = Field(default_factory=utcnow)


class Issue(BaseModel):
    source: str
    message: str
    code: str = "error"
    retryable: bool = False


class ProviderRun(BaseModel):
    provider: str
    target: str
    status: Literal["completed", "failed", "skipped", "rate_limited", "timed_out"]
    started_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None
    error: str | None = None
    request_count: int = 0
    retry_count: int = 0
    duration_ms: float | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ModuleResult(BaseModel):
    module: str
    target: Target
    evidence: list[Evidence] = Field(default_factory=list)
    issues: list[Issue] = Field(default_factory=list)
    provider_runs: list[ProviderRun] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None
    limitations: list[str] = Field(default_factory=list)


CONFIDENCE_RULES: dict[str, float] = {
    "direct_observation": 0.98,
    "registration_record": 0.95,
    "local_file": 1.0,
    "provider_report": 0.70,
    "historical_record": 0.65,
    "public_profile": 0.80,
    "username_identity": 0.20,
    "inference": 0.40,
    "unverified": 0.25,
}


def confidence_for(rule: str) -> float:
    try:
        return CONFIDENCE_RULES[rule]
    except KeyError as exc:
        raise ValueError(f"Unknown confidence rule: {rule}") from exc
