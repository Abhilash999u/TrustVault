"""TrustVault FastAPI application entry point."""

from fastapi import FastAPI

from app.config import get_settings
from app.routes import health


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    is_production = settings.app_env.lower() == "production"

    application = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        docs_url=None if is_production else "/docs",
        redoc_url=None if is_production else "/redoc",
        openapi_url=None if is_production else "/openapi.json",
    )

    application.include_router(health.router)
    return application


app = create_app()
