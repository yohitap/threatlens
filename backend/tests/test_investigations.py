from datetime import datetime, timedelta, timezone

from app.models import SecurityEvent
from app.services.evidence_service import EvidenceService
from app.services.detection_service import DetectionService
from app.services.investigation_service import InvestigationService
from app.services.self_audit_service import SelfAuditService
from app.services.replay_service import ReplayService


def test_investigation_audit_and_replay(
    db,
    evidence_settings,
):
    evidence = EvidenceService(db)

    source = evidence.store_original_file(
        filename="auth.json",
        content=b'{"events":[]}',
        file_format="json",
    )

    start = datetime(
        2026, 12, 22, 10, 0,
        tzinfo=timezone.utc,
    )

    for index in range(5):
        db.add(
            SecurityEvent(
                source_id=source.id,
                source_record_number=index + 1,
                timestamp=start + timedelta(
                    seconds=index * 20
                ),
                event_type="login_failed",
                username="test-user",
                source_ip="192.0.2.10",
                action="failed",
                raw_data={
                    "event_type": "login_failed",
                    "action": "failed",
                },
            )
        )

    db.commit()

    detection = DetectionService(db)
    detection_result = detection.create_incidents()

    assert detection_result["incidents_created"] == 1

    incident_id = detection_result["created"][0][
        "incident_id"
    ]

    investigation = InvestigationService(
        db
    ).start_investigation(incident_id)

    assert investigation["status"] == "completed"
    assert investigation["outcome"] == "inconclusive"
    assert investigation["verified"] is False
    assert investigation["steps_recorded"] == 4

    investigation_id = investigation[
        "investigation_id"
    ]

    audit = SelfAuditService(db).audit(
        investigation_id
    )

    assert audit["total_claims"] == 2
    assert audit["supported_claims"] == 2
    assert audit["unsupported_claims"] == 0
    assert audit["audit_passed"] is True

    replay = ReplayService(db).replay(
        investigation_id
    )

    assert replay["total_steps"] == 4

    assert [
        step["step_number"]
        for step in replay["steps"]
    ] == [1, 2, 3, 4]

    assert replay["steps"][-1][
        "step_type"
    ] == "final_assessment"
