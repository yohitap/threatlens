from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import (
    Boolean, DateTime, Float, ForeignKey,
    Index, Integer, JSON, String, Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utc_now():
    return datetime.now(timezone.utc)


def new_id():
    return str(uuid4())


class LogSource(Base):
    __tablename__ = "log_sources"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    filename: Mapped[str] = mapped_column(String(255))
    file_format: Mapped[str] = mapped_column(String(20))
    sha256_hash: Mapped[str] = mapped_column(String(64))
    storage_path: Mapped[str] = mapped_column(Text)
    file_size_bytes: Mapped[int] = mapped_column(Integer)
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    events: Mapped[list["SecurityEvent"]] = relationship(
        back_populates="source"
    )


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    source_id: Mapped[str] = mapped_column(
        ForeignKey("log_sources.id"), nullable=False
    )
    source_record_number: Mapped[int] = mapped_column(Integer)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    event_type: Mapped[str] = mapped_column(String(100))
    username: Mapped[str | None] = mapped_column(String(255))
    source_ip: Mapped[str | None] = mapped_column(String(45))
    hostname: Mapped[str | None] = mapped_column(String(255))
    action: Mapped[str | None] = mapped_column(String(100))
    resource: Mapped[str | None] = mapped_column(Text)
    raw_data: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    source: Mapped["LogSource"] = relationship(
        back_populates="events"
    )
    evidence_links: Mapped[list["IncidentEvidence"]] = relationship(
        back_populates="event"
    )

    __table_args__ = (
        UniqueConstraint(
            "source_id", "source_record_number",
            name="uq_source_record"
        ),
        Index("ix_event_timestamp", "timestamp"),
        Index("ix_event_source_ip", "source_ip"),
        Index("ix_event_username", "username"),
    )


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(
        String(20), default="medium"
    )
    status: Mapped[str] = mapped_column(
        String(30), default="open"
    )
    detection_rule_id: Mapped[str] = mapped_column(String(100))
    assigned_to: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now
    )

    evidence: Mapped[list["IncidentEvidence"]] = relationship(
        back_populates="incident"
    )
    investigations: Mapped[list["Investigation"]] = relationship(
        back_populates="incident"
    )
    notes: Mapped[list["CaseNote"]] = relationship(
        back_populates="incident"
    )


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id"), nullable=False
    )
    event_id: Mapped[str] = mapped_column(
        ForeignKey("security_events.id"), nullable=False
    )
    evidence_label: Mapped[str] = mapped_column(String(30))
    relevance: Mapped[str] = mapped_column(Text)
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    incident: Mapped["Incident"] = relationship(
        back_populates="evidence"
    )
    event: Mapped["SecurityEvent"] = relationship(
        back_populates="evidence_links"
    )

    __table_args__ = (
        UniqueConstraint(
            "incident_id", "event_id",
            name="uq_incident_event"
        ),
        UniqueConstraint(
            "incident_id", "evidence_label",
            name="uq_incident_evidence_label"
        ),
    )


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id"), nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(30), default="pending"
    )
    outcome: Mapped[str] = mapped_column(
        String(30), default="inconclusive"
    )
    severity_assessment: Mapped[str | None] = mapped_column(
        String(20)
    )
    confidence_score: Mapped[float | None] = mapped_column(Float)
    summary: Mapped[str | None] = mapped_column(Text)
    hypotheses: Mapped[list] = mapped_column(
        JSON, default=list
    )
    missing_evidence: Mapped[list] = mapped_column(
        JSON, default=list
    )
    contradictions: Mapped[list] = mapped_column(
        JSON, default=list
    )
    verified: Mapped[bool] = mapped_column(
        Boolean, default=False
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )

    incident: Mapped["Incident"] = relationship(
        back_populates="investigations"
    )
    steps: Mapped[list["InvestigationStep"]] = relationship(
        back_populates="investigation",
        order_by="InvestigationStep.step_number"
    )


class InvestigationStep(Base):
    __tablename__ = "investigation_steps"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("investigations.id"), nullable=False
    )
    step_number: Mapped[int] = mapped_column(Integer)
    step_type: Mapped[str] = mapped_column(String(50))
    tool_name: Mapped[str | None] = mapped_column(String(100))
    input_data: Mapped[dict | None] = mapped_column(JSON)
    output_data: Mapped[dict | None] = mapped_column(JSON)
    evidence_ids: Mapped[list] = mapped_column(
        JSON, default=list
    )
    explanation: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    investigation: Mapped["Investigation"] = relationship(
        back_populates="steps"
    )

    __table_args__ = (
        UniqueConstraint(
            "investigation_id", "step_number",
            name="uq_investigation_step"
        ),
    )


class AuditEntry(Base):
    __tablename__ = "audit_entries"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    sequence_number: Mapped[int] = mapped_column(
        Integer, unique=True
    )
    actor: Mapped[str] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(100))
    target_type: Mapped[str] = mapped_column(String(100))
    target_id: Mapped[str] = mapped_column(String(36))
    details: Mapped[dict] = mapped_column(
        JSON, default=dict
    )
    previous_hash: Mapped[str | None] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class CaseNote(Base):
    __tablename__ = "case_notes"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id"), nullable=False
    )
    author: Mapped[str] = mapped_column(String(255))
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    incident: Mapped["Incident"] = relationship(
        back_populates="notes"
    )
