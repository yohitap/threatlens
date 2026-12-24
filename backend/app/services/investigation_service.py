"""
Deterministic, evidence-grounded investigation service.

No LLM calls are made in this module.
"""

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models import (
    Incident,
    IncidentEvidence,
    Investigation,
    InvestigationStep,
)
from app.services.evidence_service import EvidenceService


class InvestigationError(Exception):
    pass


class InvestigationNotFound(InvestigationError):
    pass


def normalize_uuid(value: str) -> str:
    try:
        return str(UUID(str(value)))
    except (ValueError, TypeError) as exc:
        raise InvestigationError(
            "Invalid UUID"
        ) from exc


class InvestigationService:
    def __init__(self, db: Session):
        self.db = db
        self.evidence_service = EvidenceService(db)

    def get_investigation(self, investigation_id: str):
        normalized = normalize_uuid(investigation_id)

        investigation = self.db.get(
            Investigation,
            normalized,
        )

        if investigation is None:
            raise InvestigationNotFound(
                "Investigation not found"
            )

        return investigation

    def start_investigation(self, incident_id: str) -> dict:
        incident_id = normalize_uuid(incident_id)

        incident = self.db.get(Incident, incident_id)

        if incident is None:
            raise InvestigationNotFound(
                "Incident not found"
            )

        links = self.db.scalars(
            select(IncidentEvidence)
            .options(
                selectinload(IncidentEvidence.event)
            )
            .where(
                IncidentEvidence.incident_id == incident_id
            )
            .order_by(
                IncidentEvidence.evidence_label
            )
        ).all()

        if not links:
            raise InvestigationError(
                "Incident has no linked evidence"
            )

        investigation = Investigation(
            incident_id=incident_id,
            status="running",
            outcome="inconclusive",
            verified=False,
        )

        self.db.add(investigation)
        self.db.flush()

        step_number = 0

        def record_step(
            step_type: str,
            explanation: str,
            evidence_ids: list[str],
            output_data: dict | None = None,
        ):
            nonlocal step_number
            step_number += 1

            step = InvestigationStep(
                investigation_id=investigation.id,
                step_number=step_number,
                step_type=step_type,
                explanation=explanation,
                evidence_ids=evidence_ids,
                output_data=output_data,
            )

            self.db.add(step)

        try:
            record_step(
                step_type="planning",
                explanation=(
                    "Inspect incident evidence and verify "
                    "the integrity of referenced log sources."
                ),
                evidence_ids=[],
            )

            source_checks = {}
            valid_links = []
            invalid_links = []

            for link in links:
                event = link.event
                source_id = event.source_id

                if source_id not in source_checks:
                    source_checks[source_id] = (
                        self.evidence_service.verify_source(
                            source_id
                        )
                    )

                integrity = source_checks[source_id]

                if integrity["verified"]:
                    valid_links.append(link)
                else:
                    invalid_links.append(link)

            record_step(
                step_type="verification",
                explanation=(
                    "Verified original source-file hashes "
                    "for incident evidence."
                ),
                evidence_ids=[
                    link.id for link in links
                ],
                output_data={
                    "sources_checked": len(source_checks),
                    "valid_evidence_count": len(valid_links),
                    "invalid_evidence_count": len(invalid_links),
                    "source_checks": source_checks,
                },
            )

            claims = []
            missing_evidence = []
            contradictions = []

            if invalid_links:
                missing_evidence.append(
                    "Some source files failed integrity "
                    "verification; affected evidence "
                    "cannot be trusted."
                )

            if valid_links:
                claims.append({
                    "claim_id": "C001",
                    "statement": (
                        f"{len(valid_links)} incident-linked "
                        "events reference source files "
                        "whose hashes match their "
                        "registered fingerprints."
                    ),
                    "classification": "observed",
                    "supporting_evidence_ids": [
                        link.id for link in valid_links
                    ],
                    "verification_status": "unverified",
                })

            failed_events = [
                link for link in valid_links
                if (
                    link.event.event_type.lower()
                    in {
                        "login_failed",
                        "failed_login",
                        "authentication_failed",
                    }
                    or (
                        (link.event.action or "").lower()
                        in {"failed", "failure", "denied"}
                    )
                )
            ]

            if failed_events:
                claims.append({
                    "claim_id": "C002",
                    "statement": (
                        f"{len(failed_events)} linked events "
                        "represent failed authentication "
                        "attempts."
                    ),
                    "classification": "observed",
                    "supporting_evidence_ids": [
                        link.id for link in failed_events
                    ],
                    "verification_status": "unverified",
                })

            # A rule match alone does not establish
            # malicious intent or successful compromise.
            missing_evidence.extend([
                "No independent evidence of attacker intent.",
                "No verified evidence of account compromise.",
            ])

            if not valid_links:
                summary = (
                    "Investigation inconclusive: no "
                    "integrity-verified evidence available."
                )
            else:
                summary = (
                    f"Reviewed {len(valid_links)} "
                    "integrity-verified evidence references. "
                    "Suspicious authentication activity "
                    "requires analyst review. "
                    "Malicious intent is not established."
                )

            record_step(
                step_type="analysis",
                explanation=(
                    "Produced a bounded assessment using "
                    "only linked event records."
                ),
                evidence_ids=[
                    link.id for link in valid_links
                ],
                output_data={
                    "claims": claims,
                    "missing_evidence": missing_evidence,
                    "contradictions": contradictions,
                },
            )

            investigation.outcome = "inconclusive"
            investigation.summary = summary
            investigation.hypotheses = [
                "Possible password guessing activity",
                "Possible legitimate repeated login failures",
            ]
            investigation.missing_evidence = missing_evidence
            investigation.contradictions = contradictions
            investigation.severity_assessment = incident.severity

            # Confidence remains unset: we have not
            # implemented a calibrated scoring model.
            investigation.confidence_score = None
            investigation.verified = False
            investigation.status = "completed"
            investigation.completed_at = datetime.now(
                timezone.utc
            )

            record_step(
                step_type="final_assessment",
                explanation=summary,
                evidence_ids=[
                    link.id for link in valid_links
                ],
                output_data={
                    "outcome": "inconclusive",
                    "claims": claims,
                    "requires_self_audit": True,
                },
            )

            self.db.commit()

            return {
                "investigation_id": investigation.id,
                "incident_id": incident_id,
                "status": investigation.status,
                "outcome": investigation.outcome,
                "summary": summary,
                "verified": False,
                "claims": claims,
                "missing_evidence": missing_evidence,
                "contradictions": contradictions,
                "steps_recorded": step_number,
            }

        except Exception:
            self.db.rollback()
            raise
