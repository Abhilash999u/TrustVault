"""Schemas for health-check responses."""

from typing import Literal

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Response payload for GET /health."""

    status: Literal["ok"]
    service: str
    environment: str
    database: Literal["not_configured", "connected", "unavailable"]
