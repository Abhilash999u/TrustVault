"""Alembic environment configuration for TrustVault."""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection

from app.config import get_settings
from app.database import Base, engine
import app.models  # noqa: F401 - Ensure all ORM models are registered on Base.metadata


# Alembic configuration
config = context.config

# Configure logging
if config.config_file_name is not None:
    fileConfig(config.config_file_name)


# Import SQLAlchemy metadata
target_metadata = Base.metadata


def get_database_url() -> str:
    """Get database URL from application settings."""

    settings = get_settings()

    if settings.database_url is None:
        raise RuntimeError(
            "DATABASE_URL is not configured. "
            "Set it in backend/.env before running migrations."
        )

    return settings.database_url.get_secret_value()


def run_migrations_offline() -> None:
    """Run migrations without an active database connection."""

    context.configure(
        url=get_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations using the SQLAlchemy engine."""

    if engine is None:
        raise RuntimeError(
            "Database engine is not configured. "
            "Check DATABASE_URL in backend/.env."
        )

    with engine.connect() as connection:
        configure_migrations(connection)

        with context.begin_transaction():
            context.run_migrations()


def configure_migrations(connection: Connection) -> None:
    """Configure Alembic with the active database connection."""

    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
