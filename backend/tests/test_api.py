import json

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.db import get_db
from app.main import app
from app.models import SecurityEvent


def test_health_endpoint():
    client = TestClient(app)

    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["application"] == "ThreatLens"


def test_upload_json(db, evidence_settings):
    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db

    try:
        client = TestClient(app)

        payload = {
            "events": [
                {
                    "timestamp": "2026-12-22T10:00:00Z",
                    "event_type": "login_failed",
                    "username": "test-user",
                    "source_ip": "192.0.2.10",
                    "action": "failed",
                }
            ]
        }

        response = client.post(
            "/api/v1/logs/upload",
            files={
                "file": (
                    "auth.json",
                    json.dumps(payload).encode(),
                    "application/json",
                )
            },
        )

        assert response.status_code == 201, response.text
        assert response.json()["imported_records"] == 1

        count = db.scalar(
            select(func.count()).select_from(SecurityEvent)
        )

        assert count == 1

    finally:
        app.dependency_overrides.clear()
