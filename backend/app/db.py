
from collections.abc import Generator
from functools import lru_cache

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Session,
    sessionmaker,
)

from app.config import get_settings


class Base(DeclarativeBase):
    """
    Base class for all ThreatLens database models.

    Every ORM model will inherit from this class.
    """
    pass


@lru_cache
def get_engine() -> Engine:
    """
    Create and cache the SQLAlchemy engine.

    SQLite is used for local development.
    PostgreSQL can be configured through DATABASE_URL.
    """
    settings = get_settings()
    settings.prepare_directories()

    connect_args = {}

    if settings.database_url.startswith("sqlite:"):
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
        def configure_sqlite(dbapi_connection, _):
            cursor = dbapi_connection.cursor()

            try:
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA busy_timeout=30000")
            finally:
                cursor.close()

    return engine


@lru_cache
def get_session_factory() -> sessionmaker[Session]:
    """
    Create a reusable SQLAlchemy session factory.
    """
    return sessionmaker(
        bind=get_engine(),
        autoflush=False,
        expire_on_commit=False,
    )


def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency that provides a database session.

    Example:

        def endpoint(db: Session = Depends(get_db)):
            ...

    Each request receives its own session.
    The session is closed after the request.
    """
    session = get_session_factory()()

    try:
        yield session
    finally:
        session.close()


def init_db() -> None:
    """
    Initialize local database tables.

    Models must be imported before create_all()
    so SQLAlchemy can discover their definitions.

    This function will be completed after
    app/models.py is implemented.
    """
    settings = get_settings()
    settings.prepare_directories()

    import app.models

    # Import model classes before creating tables.
    # Uncomment after File 3 is implemented:
    #
    # import app.models  # noqa: F401

    Base.metadata.create_all(bind=get_engine())


def check_database_connection() -> bool:
    """
    Execute a lightweight database connectivity check.

    Returns True when the database responds.
    Raises an exception when connection fails.
    """
    with get_engine().connect() as connection:
        result = connection.execute(text("SELECT 1"))
        return result.scalar_one() == 1


def close_database() -> None:
    """
    Dispose of database connections.

    Intended for application shutdown.
    """
    if get_engine.cache_info().currsize:
        get_engine().dispose()
