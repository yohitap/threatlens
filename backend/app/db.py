from collections.abc import Generator
from functools import lru_cache
from pathlib import Path

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.engine.url import make_url
from sqlalchemy.orm import (
    DeclarativeBase,
    Session,
    sessionmaker,
)

from app.config import get_settings


class Base(DeclarativeBase):
    pass


@lru_cache
def get_engine() -> Engine:
    settings = get_settings()
    settings.prepare_directories()

    url = make_url(settings.database_url)
    connect_args = {}

    if url.get_backend_name() == "sqlite":
        database = url.database

        if database and database != ":memory:":
            Path(database).parent.mkdir(
                parents=True,
                exist_ok=True,
            )

        connect_args = {
            "check_same_thread": False,
            "timeout": 30,
        }

    engine = create_engine(
        settings.database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        echo=settings.debug,
    )

    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def configure_sqlite(connection, _):
            cursor = connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA busy_timeout=30000")
            finally:
                cursor.close()

    return engine


@lru_cache
def get_session_factory() -> sessionmaker[Session]:
    return sessionmaker(
        bind=get_engine(),
        autoflush=False,
        expire_on_commit=False,
    )


def get_db() -> Generator[Session, None, None]:
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


def init_db() -> None:
    import app.models  # noqa: F401

    get_settings().prepare_directories()
    Base.metadata.create_all(bind=get_engine())


def check_database_connection() -> bool:
    with get_engine().connect() as connection:
        return connection.execute(
            text("SELECT 1")
        ).scalar_one() == 1


def close_database() -> None:
    if get_engine.cache_info().currsize:
        get_engine().dispose()
