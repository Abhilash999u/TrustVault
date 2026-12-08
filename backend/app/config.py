"""Application configuration loaded from environment variables."""

from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the TrustVault backend.

    Values are read from environment variables or a local `.env` file.
    Secrets and database credentials must never be hardcoded here.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = Field(default="TrustVault")
    app_env: str = Field(default="development")
    debug: bool = Field(default=False)

    # Optional at startup so the app and health checks can run before
    # a PostgreSQL instance is provisioned, without hardcoding credentials.
    database_url: SecretStr | None = Field(default=None)

    # Private storage location for future document features (non-public).
    private_storage_dir: str = Field(default="../private_storage")

    @field_validator("database_url", mode="before")
    @classmethod
    def normalize_empty_database_url(cls, value: object) -> object:
        """Treat an empty DATABASE_URL string as unset."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("database_url")
    @classmethod
    def validate_postgres_scheme(cls, value: SecretStr | None) -> SecretStr | None:
        """Ensure configured database URLs target PostgreSQL."""
        if value is not None:
            raw_url = value.get_secret_value().strip()
            if not raw_url.startswith("postgresql"):
                raise ValueError(
                    "DATABASE_URL must use a PostgreSQL dialect (e.g. postgresql+psycopg://...)."
                )
        return value


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
