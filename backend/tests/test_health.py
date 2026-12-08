"""Tests for the GET /health endpoint."""

from fastapi.testclient import TestClient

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
