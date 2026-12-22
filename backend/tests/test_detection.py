from datetime import datetime, timedelta, timezone

from app.models import SecurityEvent
from app.services.detection_service import DetectionService
from app.services.evidence_service import EvidenceService


def test_brute_force_detection(db, evidence_settings):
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
                action="failed",
                source_ip="192.0.2.10",
                username="test-user",
                raw_data={
                    "event_type": "login_failed"
                },
            )
        )

    db.commit()

    service = DetectionService(db)

    result = service.create_incidents()

    assert result["incidents_created"] == 1
    assert result["created"][0]["event_count"] == 5

    # Running detection again should not create
    # a duplicate incident for the same evidence.
    second = service.create_incidents()

    assert second["incidents_created"] == 0
