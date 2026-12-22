
import hashlib

from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db import Base
from app.models import LogSource
from app.services.evidence_service import EvidenceService


def test_sha256_hash():
    data = b"ThreatLens evidence"

    expected = hashlib.sha256(data).hexdigest()

    assert (
        EvidenceService.calculate_sha256(data)
        == expected
    )


def test_file_sha256(tmp_path: Path):
    path = tmp_path / "sample.log"
    content = b"login failed\nlogin successful\n"

    path.write_bytes(content)

    expected = hashlib.sha256(content).hexdigest()

    assert (
        EvidenceService.calculate_file_sha256(path)
        == expected
    )
