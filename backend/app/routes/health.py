"""Health-check API routes."""

from fastapi import APIRouter, status

from app.config import get_settings
from app.database import check_database_status
from app.schemas.health import HealthResponse

router = APIRouter(tags=["health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Service health check",
)
def health_check() -> HealthResponse:
    """Return service liveness and safe database connectivity status."""
    settings = get_settings()
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        environment=settings.app_env,
        database=check_database_status(),
    )
