from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db import get_db
from app.services.investigation_service import (
    InvestigationError,
    InvestigationNotFound,
    InvestigationService,
)
from app.services.self_audit_service import SelfAuditService
from app.services.replay_service import ReplayService


router = APIRouter(
    prefix="/api/v1/investigations",
    tags=["Investigations"],
)


def translate_error(exc: InvestigationError):
    if isinstance(exc, InvestigationNotFound):
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    raise HTTPException(
        status_code=400,
        detail=str(exc),
    ) from exc


@router.post("/incidents/{incident_id}", status_code=201)
def create_investigation(
    incident_id: str,
    db: Session = Depends(get_db),
):
    try:
        return InvestigationService(
            db
        ).start_investigation(incident_id)
    except InvestigationError as exc:
        translate_error(exc)


@router.get("/{investigation_id}")
def get_investigation(
    investigation_id: str,
    db: Session = Depends(get_db),
):
    try:
        investigation = InvestigationService(
            db
        ).get_investigation(investigation_id)

        return {
            "id": investigation.id,
            "incident_id": investigation.incident_id,
            "status": investigation.status,
            "outcome": investigation.outcome,
            "summary": investigation.summary,
            "confidence_score": (
                investigation.confidence_score
            ),
            "severity_assessment": (
                investigation.severity_assessment
            ),
            "hypotheses": investigation.hypotheses,
            "missing_evidence": (
                investigation.missing_evidence
            ),
            "contradictions": investigation.contradictions,
            "verified": investigation.verified,
        }
    except InvestigationError as exc:
        translate_error(exc)


@router.get("/{investigation_id}/audit")
def audit_investigation(
    investigation_id: str,
    db: Session = Depends(get_db),
):
    try:
        return SelfAuditService(db).audit(
            investigation_id
        )
    except InvestigationError as exc:
        translate_error(exc)


@router.get("/{investigation_id}/replay")
def replay_investigation(
    investigation_id: str,
    db: Session = Depends(get_db),
):
    try:
        return ReplayService(db).replay(
            investigation_id
        )
    except InvestigationError as exc:
        translate_error(exc)
