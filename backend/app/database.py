"""PostgreSQL database engine and session management."""

from collections.abc import Generator

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings, normalize_database_url


class Base(DeclarativeBase):
    """Base class for future SQLAlchemy ORM models."""


def create_db_engine(database_url: str | None = None) -> Engine | None:
    """Create a SQLAlchemy engine if a database URL is configured.

    Returns None when DATABASE_URL is unset so credentials are never hardcoded.
    """
    if database_url is None:
        settings = get_settings()
        if settings.database_url is None:
            return None
        resolved_url = normalize_database_url(settings.database_url.get_secret_value())
    else:
        resolved_url = normalize_database_url(database_url)

    return create_engine(
        resolved_url,
        pool_pre_ping=True,
        pool_recycle=300,
    )


engine: Engine | None = create_db_engine()
SessionLocal: sessionmaker[Session] | None = (
    sessionmaker(autocommit=False, autoflush=False, bind=engine)
    if engine is not None
    else None
)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session for request handlers.

    Raises:
        RuntimeError: If DATABASE_URL has not been configured.
    """
    if SessionLocal is None:
        raise RuntimeError(
            "Database is not configured. Set DATABASE_URL in your environment."
        )

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_database_status(db_engine: Engine | None = None) -> str:
    """Check PostgreSQL connectivity without exposing connection details."""
    target_engine = db_engine if db_engine is not None else engine
    if target_engine is None:
        return "not_configured"

    try:
        with target_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return "connected"
    except SQLAlchemyError:
        return "unavailable"
