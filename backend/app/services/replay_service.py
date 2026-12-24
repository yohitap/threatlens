"""
Read-only replay of recorded investigation steps.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import InvestigationStep
from app.services.investigation_service import (
    InvestigationService,
)


class ReplayService:
    def __init__(self, db: Session):
        self.db = db
        self.investigations = InvestigationService(db)

    def replay(self, investigation_id: str) -> dict:
        investigation = (
            self.investigations.get_investigation(
                investigation_id
            )
        )

        steps = self.db.scalars(
            select(InvestigationStep)
            .where(
                InvestigationStep.investigation_id
                == investigation.id
            )
            .order_by(
                InvestigationStep.step_number
            )
        ).all()

        return {
            "investigation_id": investigation.id,
            "incident_id": investigation.incident_id,
            "outcome": investigation.outcome,
            "status": investigation.status,
            "replay_type": "recorded_steps",
            "total_steps": len(steps),
            "steps": [
                {
                    "step_number": step.step_number,
                    "step_type": step.step_type,
                    "tool_name": step.tool_name,
                    "explanation": step.explanation,
                    "evidence_ids": step.evidence_ids,
                    "input_data": step.input_data,
                    "output_data": step.output_data,
                    "created_at": (
                        step.created_at.isoformat()
                    ),
                }
                for step in steps
            ],
        }
