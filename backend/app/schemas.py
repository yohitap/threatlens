
"""
ThreatLens API schemas.

Pydantic models validate incoming API requests
and control the structure of outgoing responses.

These schemas do not replace authorization,
database constraints, or evidence verification.
"""

from datetime import datetime, timezone
from enum import Enum
from ipaddress import ip_address
from typing import Any, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)


# =========================================================
# Shared configuration
# =========================================================

class APIModel(BaseModel):
    model_config = ConfigDict(
        from_attributes=True,
        extra="forbid",
        str_strip_whitespace=True,
    )


class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentState(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    REVIEW = "review"
    CLOSED = "closed"


class InvestigationState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class InvestigationVerdict(str, Enum):
    MALICIOUS = "malicious"
    BENIGN = "benign"
    INCONCLUSIVE = "inconclusive"


class EvidenceClassification(str, Enum):
    OBSERVED = "observed"
    INFERENCE = "inference"
    UNKNOWN = "unknown"


class ClaimVerification(str, Enum):
    SUPPORTED = "supported"
    UNSUPPORTED = "unsupported"
    CONTRADICTED = "contradicted"
    UNVERIFIED = "unverified"


def validate_utc_timestamp(value: datetime) -> datetime:
    """
    Require timezone-aware timestamps and normalize to UTC.
    """
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(
            "Timestamp must include timezone information"
        )

    return value.astimezone(timezone.utc)


# =========================================================
# 1. Log source schemas
# =========================================================

class LogSourceResponse(APIModel):
    id: UUID
    filename: str
    file_format: str
    sha256_hash: str = Field(
        min_length=64,
        max_length=64,
        pattern=r"^[a-fA-F0-9]{64}$",
    )
    file_size_bytes: int = Field(ge=0)
    imported_at: datetime


class LogIngestionResult(APIModel):
    source: LogSourceResponse

    total_records: int = Field(ge=0)
    imported_records: int = Field(ge=0)
    rejected_records: int = Field(ge=0)

    errors: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_record_counts(self):
        if (
            self.imported_records + self.rejected_records
            != self.total_records
        ):
            raise ValueError(
                "Imported and rejected records must equal total"
            )
        return self


# =========================================================
# 2. Security event schemas
# =========================================================

class SecurityEventCreate(APIModel):
    timestamp: datetime
    event_type: str = Field(min_length=1, max_length=100)

    username: str | None = Field(
        default=None,
        max_length=255,
    )

    source_ip: str | None = None

    hostname: str | None = Field(
        default=None,
        max_length=255,
    )

    action: str | None = Field(
        default=None,
        max_length=100,
    )

    resource: str | None = Field(
        default=None,
        max_length=2048,
    )

    raw_data: dict[str, Any]

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, value: datetime):
        return validate_utc_timestamp(value)

    @field_validator("source_ip")
    @classmethod
    def validate_ip(cls, value: str | None):
        if value is None:
            return None

        try:
            return str(ip_address(value))
        except ValueError as exc:
            raise ValueError(
                "Invalid IPv4 or IPv6 address"
            ) from exc


class SecurityEventResponse(SecurityEventCreate):
    id: UUID
    source_id: UUID
    source_record_number: int = Field(ge=1)
    created_at: datetime


class SecurityEventPublicResponse(APIModel):
    """
    Restricted response for ordinary API consumers.

    Raw log content is intentionally excluded.
    """
    id: UUID
    timestamp: datetime
    event_type: str
    action: str | None = None

    username_masked: str | None = None
    source_ip_masked: str | None = None

    evidence_available: bool = True


# =========================================================
# 3. Incident schemas
# =========================================================

class IncidentCreate(APIModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field(min_length=1)

    severity: SeverityLevel = SeverityLevel.MEDIUM

    detection_rule_id: str = Field(
        min_length=1,
        max_length=100,
    )


class IncidentUpdate(APIModel):
    status: IncidentState | None = None
    assigned_to: str | None = Field(
        default=None,
        max_length=255,
    )


class IncidentResponse(IncidentCreate):
    id: UUID
    status: IncidentState
    assigned_to: str | None = None
    created_at: datetime
    updated_at: datetime


# =========================================================
# 4. Evidence schemas
# =========================================================

class EvidenceLinkCreate(APIModel):
    event_id: UUID

    evidence_label: str = Field(
        min_length=2,
        max_length=30,
    )

    relevance: str = Field(
        min_length=1,
        max_length=2000,
    )


class EvidenceResponse(EvidenceLinkCreate):
    id: UUID
    incident_id: UUID
    added_at: datetime


class EvidenceClaim(APIModel):
    """
    A claim made during an investigation.

    Claims are not automatically considered verified.
    """
    claim_id: str = Field(
        min_length=1,
        max_length=100,
    )

    statement: str = Field(
        min_length=1,
        max_length=4000,
    )

    classification: EvidenceClassification

    supporting_evidence_ids: list[UUID] = Field(
        default_factory=list,
    )

    verification_status: ClaimVerification = (
        ClaimVerification.UNVERIFIED
    )

    @model_validator(mode="after")
    def check_claim_structure(self):
        if (
            self.classification
            == EvidenceClassification.OBSERVED
            and not self.supporting_evidence_ids
        ):
            raise ValueError(
                "Observed claims require evidence references"
            )

        if (
            self.verification_status
            == ClaimVerification.SUPPORTED
            and not self.supporting_evidence_ids
        ):
            raise ValueError(
                "Supported claims require evidence references"
            )

        return self


# =========================================================
# 5. Investigation schemas
# =========================================================

class InvestigationCreate(APIModel):
    incident_id: UUID


class InvestigationAssessment(APIModel):
    outcome: InvestigationVerdict = (
        InvestigationVerdict.INCONCLUSIVE
    )

    severity: SeverityLevel | None = None

    confidence_score: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
    )

    summary: str = Field(
        min_length=1,
        max_length=10000,
    )

    hypotheses: list[str] = Field(
        default_factory=list,
    )

    missing_evidence: list[str] = Field(
        default_factory=list,
    )

    contradictions: list[str] = Field(
        default_factory=list,
    )

    claims: list[EvidenceClaim] = Field(
        default_factory=list,
    )


class InvestigationResponse(APIModel):
    id: UUID
    incident_id: UUID

    status: InvestigationState
    outcome: InvestigationVerdict

    severity_assessment: SeverityLevel | None = None

    confidence_score: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
    )

    summary: str | None = None

    hypotheses: list[Any] = Field(default_factory=list)
    missing_evidence: list[Any] = Field(default_factory=list)
    contradictions: list[Any] = Field(default_factory=list)

    verified: bool

    started_at: datetime
    completed_at: datetime | None = None


# =========================================================
# 6. Agent investigation steps
# =========================================================

class AgentStepCreate(APIModel):
    step_number: int = Field(ge=1)

    step_type: Literal[
        "planning",
        "tool_call",
        "tool_result",
        "analysis",
        "verification",
        "final_assessment",
    ]

    tool_name: str | None = Field(
        default=None,
        max_length=100,
    )

    input_data: dict[str, Any] | None = None
    output_data: dict[str, Any] | None = None

    evidence_ids: list[UUID] = Field(
        default_factory=list,
    )

    explanation: str | None = Field(
        default=None,
        max_length=10000,
    )

    @model_validator(mode="after")
    def validate_tool_step(self):
        if self.step_type in ("tool_call", "tool_result"):
            if not self.tool_name:
                raise ValueError(
                    "Tool steps must specify tool_name"
                )

        return self


class AgentStepResponse(AgentStepCreate):
    id: UUID
    investigation_id: UUID
    created_at: datetime


# =========================================================
# 7. Self-audit schemas
# =========================================================

class ClaimAuditResult(APIModel):
    claim_id: str

    status: ClaimVerification

    valid_evidence_ids: list[UUID] = Field(
        default_factory=list,
    )

    invalid_evidence_ids: list[UUID] = Field(
        default_factory=list,
    )

    explanation: str


class InvestigationAuditResponse(APIModel):
    investigation_id: UUID

    total_claims: int = Field(ge=0)
    supported_claims: int = Field(ge=0)
    unsupported_claims: int = Field(ge=0)
    contradicted_claims: int = Field(ge=0)
    unverified_claims: int = Field(ge=0)

    evidence_coverage: float = Field(
        ge=0.0,
        le=1.0,
    )

    results: list[ClaimAuditResult] = Field(
        default_factory=list,
    )

    @model_validator(mode="after")
    def validate_audit_totals(self):
        counted = (
            self.supported_claims
            + self.unsupported_claims
            + self.contradicted_claims
            + self.unverified_claims
        )

        if counted != self.total_claims:
            raise ValueError(
                "Claim audit counts do not match total"
            )

        return self


# =========================================================
# 8. Case management
# =========================================================

class CaseNoteCreate(APIModel):
    content: str = Field(
        min_length=1,
        max_length=10000,
    )


class CaseNoteResponse(CaseNoteCreate):
    id: UUID
    incident_id: UUID
    author: str
    created_at: datetime


# =========================================================
# 9. Privacy and AI requests
# =========================================================

class PrivacyMode(str, Enum):
    LOCAL = "local"
    EXTERNAL = "external"


class InvestigationRunRequest(APIModel):
    privacy_mode: PrivacyMode = PrivacyMode.LOCAL

    external_ai_consent: bool = False

    @model_validator(mode="after")
    def check_consent(self):
        if (
            self.privacy_mode == PrivacyMode.EXTERNAL
            and not self.external_ai_consent
        ):
            raise ValueError(
                "External AI mode requires explicit consent"
            )

        return self


# =========================================================
# 10. Generic API responses
# =========================================================

class MessageResponse(APIModel):
    message: str


class HealthResponse(APIModel):
    status: Literal["healthy", "degraded"]
    application: str
    version: str
    database_connected: bool
