"""
ThreatLens investigation self-audit.

Checks evidence references and source integrity.
This is a bounded validator, not semantic proof
of every natural-language statement.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    IncidentEvidence,
    InvestigationStep,
)
from app.services.evidence_service import EvidenceService
from app.services.investigation_service import (
    InvestigationService,
)


class SelfAuditService:
    def __init__(self, db: Session):
        self.db = db
        self.evidence = EvidenceService(db)
        self.investigations = InvestigationService(db)

    def audit(self, investigation_id: str) -> dict:
        investigation = (
            self.investigations.get_investigation(
                investigation_id
            )
        )

        final_step = self.db.scalar(
            select(InvestigationStep)
            .where(
                InvestigationStep.investigation_id
                == investigation.id,
                InvestigationStep.step_type
                == "final_assessment",
            )
            .order_by(
                InvestigationStep.step_number.desc()
            )
            .limit(1)
        )

        if final_step is None:
            return {
                "investigation_id": investigation.id,
                "total_claims": 0,
                "supported_claims": 0,
                "unsupported_claims": 0,
                "contradicted_claims": 0,
                "unverified_claims": 0,
                "evidence_coverage": 0.0,
                "results": [],
                "audit_passed": False,
                "reason": "No final assessment exists",
            }

        claims = (final_step.output_data or {}).get(
            "claims", []
        )

        incident_links = self.db.scalars(
            select(IncidentEvidence).where(
                IncidentEvidence.incident_id
                == investigation.incident_id
            )
        ).all()

        evidence_map = {
            link.id: link for link in incident_links
        }

        source_cache = {}
        results = []

        counts = {
            "supported": 0,
            "unsupported": 0,
            "contradicted": 0,
            "unverified": 0,
        }

        for claim in claims:
            claim_id = claim.get("claim_id", "")
            statement = claim.get("statement", "")
            classification = claim.get(
                "classification", "unknown"
            )

            referenced = claim.get(
                "supporting_evidence_ids", []
            )

            valid_ids = []
            invalid_ids = []

            for evidence_id in referenced:
                link = evidence_map.get(evidence_id)

                if link is None:
                    invalid_ids.append(evidence_id)
                    continue

                source_id = link.event.source_id

                if source_id not in source_cache:
                    source_cache[source_id] = (
                        self.evidence.verify_source(
                            source_id
                        )
                    )

                if source_cache[source_id]["verified"]:
                    valid_ids.append(evidence_id)
                else:
                    invalid_ids.append(evidence_id)

            if not referenced or invalid_ids:
                status = "unsupported"
                explanation = (
                    "Missing, invalid, or integrity-failed "
                    "evidence references."
                )

            elif classification != "observed":
                status = "unverified"
                explanation = (
                    "Inference or unknown claim cannot "
                    "be confirmed from references alone."
                )

            elif claim_id == "C002":
                # Specialized validation for the known
                # failed-authentication claim.
                failed_values = {
                    "login_failed",
                    "failed_login",
                    "authentication_failed",
                    "failed",
                    "failure",
                    "denied",
                }

                links = [
                    evidence_map[eid]
                    for eid in valid_ids
                ]

                all_failed = all(
                    link.event.event_type.lower()
                    in failed_values
                    or (
                        (link.event.action or "").lower()
                        in failed_values
                    )
                    for link in links
                )

                if not all_failed:
                    status = "contradicted"
                    explanation = (
                        "Referenced events include records "
                        "that are not failed authentications."
                    )
                else:
                    status = "supported"
                    explanation = (
                        "Referenced events match the "
                        "failed-authentication predicate."
                    )

            elif claim_id == "C001":
                # C001 is a narrowly defined integrity
                # claim, not a claim of source authenticity.
                status = "supported"
                explanation = (
                    "All referenced source files match "
                    "their registered fingerprints."
                )

            else:
                status = "unverified"
                explanation = (
                    "No semantic validator is registered "
                    "for this claim."
                )

            counts[status] += 1

            results.append({
                "claim_id": claim_id,
                "status": status,
                "valid_evidence_ids": valid_ids,
                "invalid_evidence_ids": invalid_ids,
                "explanation": explanation,
                "statement": statement,
            })

        total = len(claims)

        coverage = (
            counts["supported"] / total
            if total else 0.0
        )

        audit_passed = (
            total > 0
            and counts["supported"] == total
        )

        # Deliberately do not set
        # investigation.verified = True here.
        # A passing bounded check is not a complete
        # independent verification of an investigation.

        return {
            "investigation_id": investigation.id,
            "total_claims": total,
            "supported_claims": counts["supported"],
            "unsupported_claims": counts["unsupported"],
            "contradicted_claims": counts["contradicted"],
            "unverified_claims": counts["unverified"],
            "evidence_coverage": round(coverage, 4),
            "results": results,
            "audit_passed": audit_passed,
            "reason": (
                "All claims passed registered checks"
                if audit_passed
                else "One or more claims require review"
            ),
        }
