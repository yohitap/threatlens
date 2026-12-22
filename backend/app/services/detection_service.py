from collections import defaultdict
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    Incident,
    IncidentEvidence,
    SecurityEvent,
)


RULE_ID = "TL-AUTH-001"

FAILURE_VALUES = {
    "failed",
    "failure",
    "login_failed",
    "failed_login",
    "authentication_failed",
    "denied",
    "invalid_password",
}


class DetectionService:
    def __init__(self, db: Session):
        self.db = db
        self.settings = get_settings()

    @staticmethod
    def is_failed_login(event: SecurityEvent) -> bool:
        event_type = (event.event_type or "").lower()
        action = (event.action or "").lower()

        return (
            event_type in FAILURE_VALUES
            or action in FAILURE_VALUES
        )

    def detect_brute_force(self) -> list[dict]:
        threshold = self.settings.brute_force_threshold
        window = timedelta(
            minutes=self.settings.brute_force_window_minutes
        )

        events = self.db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.source_ip.is_not(None))
            .order_by(SecurityEvent.timestamp, SecurityEvent.id)
        ).all()

        groups = defaultdict(list)

        for event in events:
            if self.is_failed_login(event):
                groups[event.source_ip].append(event)

        findings = []

        for source_ip, ip_events in groups.items():
            # Sliding window: O(n) per source IP.
            left = 0
            detected_event_ids = set()

            for right, event in enumerate(ip_events):
                while (
                    event.timestamp - ip_events[left].timestamp
                    > window
                ):
                    left += 1

                window_events = ip_events[left:right + 1]

                if len(window_events) < threshold:
                    continue

                # Avoid reporting overlapping windows as
                # separate incidents within one scan.
                if any(
                    item.id in detected_event_ids
                    for item in window_events
                ):
                    continue

                for item in window_events:
                    detected_event_ids.add(item.id)

                findings.append({
                    "rule_id": RULE_ID,
                    "source_ip": source_ip,
                    "event_ids": [
                        item.id for item in window_events
                    ],
                    "event_count": len(window_events),
                    "first_seen": (
                        window_events[0].timestamp.isoformat()
                    ),
                    "last_seen": (
                        window_events[-1].timestamp.isoformat()
                    ),
                    "severity": (
                        "high"
                        if len(window_events) >= threshold * 2
                        else "medium"
                    ),
                })

        return findings

    def create_incidents(self) -> dict:
        findings = self.detect_brute_force()

        created = []

        try:
            for finding in findings:
                # Check whether this event group has
                # already been linked to a matching incident.
                existing = self.db.scalar(
                    select(Incident.id)
                    .join(IncidentEvidence)
                    .where(
                        Incident.detection_rule_id == RULE_ID,
                        IncidentEvidence.event_id.in_(
                            finding["event_ids"]
                        ),
                    )
                    .limit(1)
                )

                if existing:
                    continue

                incident = Incident(
                    title=(
                        "Repeated authentication failures "
                        f"from {finding['source_ip']}"
                    ),
                    description=(
                        f"{finding['event_count']} failed "
                        "authentication events were observed "
                        "within the configured detection window."
                    ),
                    severity=finding["severity"],
                    status="open",
                    detection_rule_id=RULE_ID,
                )

                self.db.add(incident)
                self.db.flush()

                for number, event_id in enumerate(
                    finding["event_ids"], start=1
                ):
                    self.db.add(
                        IncidentEvidence(
                            incident_id=incident.id,
                            event_id=event_id,
                            evidence_label=f"E{number:03d}",
                            relevance=(
                                "Failed authentication event "
                                "supporting detection rule "
                                f"{RULE_ID}"
                            ),
                        )
                    )

                created.append({
                    "incident_id": incident.id,
                    **finding,
                })

            self.db.commit()

            return {
                "findings": len(findings),
                "incidents_created": len(created),
                "created": created,
            }

        except Exception:
            self.db.rollback()
            raise
