"""Pytest fixtures using an isolated SQLite in-memory test database."""

from collections.abc import Generator

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 - Ensure all tables exist in Base.metadata
from app.config import get_settings
from app.database import Base, get_db
from app.main import app as fastapi_app
from app.security.rate_limit import password_reset_rate_limiter


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Provide a fresh, isolated SQLite in-memory session per test."""
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(test_engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine,
    )

    Base.metadata.create_all(bind=test_engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


@pytest.fixture
def client(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to SQLite, tmp storage, and test JWT settings."""
    storage_dir = tmp_path / "private_storage"
    monkeypatch.setenv(
        "JWT_SECRET_KEY",
        "test-only-jwt-secret-key-at-least-32-bytes-long",
    )
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("COOKIE_SAMESITE", "lax")
    monkeypatch.setenv("PRIVATE_STORAGE_DIR", str(storage_dir))
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "")
    monkeypatch.setenv("SMTP_USERNAME", "")
    monkeypatch.setenv("SMTP_PASSWORD", "")
    monkeypatch.setenv("REDIS_URL", "")
    get_settings.cache_clear()

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    fastapi_app.dependency_overrides[get_db] = _override_get_db
    password_reset_rate_limiter.clear()
    try:
        with TestClient(fastapi_app, base_url="https://testserver") as test_client:
            yield test_client
    finally:
        fastapi_app.dependency_overrides.clear()
        password_reset_rate_limiter.clear()
        get_settings.cache_clear()
