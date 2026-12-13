"""Tests for the GET /health endpoint and PostgreSQL URL normalization."""

from fastapi.testclient import TestClient
import pytest

from app import database as database_module
from app.config import Settings, normalize_database_url
from app.main import app


def test_health_endpoint_returns_ok() -> None:
    """GET /health should return HTTP 200 and a valid status payload."""
    client = TestClient(app)

    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "TrustVault"
    assert isinstance(payload["environment"], str)
    assert payload["database"] in {"not_configured", "connected", "unavailable"}


def test_normalize_database_url_for_render_neon_and_local() -> None:
    """Normalize PostgreSQL URLs to psycopg 3, ensure Neon SSL, and keep local compat."""
    # Render / legacy postgres:// URI with Neon SSL parameters
    assert (
        normalize_database_url(
            "postgres://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require"
        )
        == "postgresql+psycopg://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require"
    )

    # Neon host without explicit sslmode automatically gets sslmode=require
    assert (
        normalize_database_url(
            "postgresql://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb"
        )
        == "postgresql+psycopg://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require"
    )

    # Bare postgresql:// or pg8000+sslmode switches to psycopg 3 cleanly
    assert (
        normalize_database_url("postgresql://user:pass@localhost:5432/trustvault")
        == "postgresql+psycopg://user:pass@localhost:5432/trustvault"
    )
    assert (
        normalize_database_url(
            "postgresql+pg8000://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require"
        )
        == "postgresql+psycopg://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require"
    )

    # Local pg8000 URL without SSL stays compatible
    assert (
        normalize_database_url(
            "postgresql+pg8000://user:pass@localhost:5432/trustvault"
        )
        == "postgresql+pg8000://user:pass@localhost:5432/trustvault"
    )

    # Non-PostgreSQL dialects are rejected
    with pytest.raises(ValueError, match="PostgreSQL"):
        normalize_database_url("mysql://user:pass@localhost:3306/trustvault")

    # Settings validates and stores normalized psycopg URL in SecretStr
    cfg = Settings(
        database_url="postgresql://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require"
    )
    assert cfg.database_url is not None
    assert cfg.database_url.get_secret_value().startswith("postgresql+psycopg://")


def test_create_db_engine_passes_normalized_psycopg_url_and_pool_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """create_db_engine forwards normalized psycopg URL and Neon-safe pool options."""
    captured: list[tuple[str, dict]] = []

    def _fake_create_engine(url: str, **kwargs):
        captured.append((url, kwargs))
        return object()

    monkeypatch.setattr(database_module, "create_engine", _fake_create_engine)
    database_module.create_db_engine(
        "postgres://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb"
    )

    assert len(captured) == 1
    passed_url, passed_kwargs = captured[0]
    assert (
        passed_url
        == "postgresql+psycopg://user:pass@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require"
    )
    assert passed_kwargs == {"pool_pre_ping": True, "pool_recycle": 300}
