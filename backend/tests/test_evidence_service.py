import hashlib

from app.services.evidence_service import EvidenceService


def test_sha256_hash():
    content = b"ThreatLens evidence"

    expected = hashlib.sha256(content).hexdigest()

    assert EvidenceService.calculate_sha256(
        content
    ) == expected


def test_store_and_verify(db, evidence_settings):
    service = EvidenceService(db)

    source = service.store_original_file(
        filename="authentication.json",
        content=b'{"events":[]}',
        file_format="json",
    )

    db.commit()

    result = service.verify_source(source.id)

    assert result["verified"] is True
    assert result["actual_hash"] == source.sha256_hash


def test_detect_tampered_file(db, evidence_settings):
    service = EvidenceService(db)

    source = service.store_original_file(
        filename="auth.json",
        content=b'{"events":[]}',
        file_format="json",
    )

    db.commit()

    from pathlib import Path

    Path(source.storage_path).write_bytes(
        b"modified evidence"
    )

    result = service.verify_source(source.id)

    assert result["verified"] is False
    assert result["reason"] == "Evidence mismatch"
