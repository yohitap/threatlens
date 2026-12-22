import pytest

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.db import Base
import app.models  # noqa: F401


@pytest.fixture
def db(tmp_path):
    database_path = tmp_path / "test.db"

    engine = create_engine(
        f"sqlite:///{database_path}",
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)

    with Session(
        engine,
        autoflush=False,
        expire_on_commit=False,
    ) as session:
        yield session
        session.rollback()

    engine.dispose()


@pytest.fixture
def evidence_settings(tmp_path, monkeypatch):
    from app.config import get_settings
    import app.services.evidence_service as module

    settings = get_settings().model_copy(
        update={
            "evidence_storage_dir": (
                tmp_path / "evidence"
            )
        }
    )

    monkeypatch.setattr(
        module,
        "get_settings",
        lambda: settings,
    )

    return settings
