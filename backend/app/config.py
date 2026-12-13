"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_PSYCOPG_NORMALIZED_SCHEMES = {
    "postgres",
    "postgresql",
    "postgresql+psycopg",
    "postgresql+psycopg2",
}


def normalize_database_url(raw_url: str) -> str:
    """Normalize PostgreSQL URLs to use psycopg 3 and ensure SSL on Neon hosts.

    - Rewrites `postgres://`, `postgresql://`, and `postgresql+psycopg2://` to
      `postgresql+psycopg://` so SQLAlchemy uses psycopg 3.
    - Rewrites `postgresql+pg8000://` to `postgresql+psycopg://` when Neon or
      explicit `sslmode` parameters are present (pg8000 rejects `sslmode`),
      while preserving local `postgresql+pg8000://localhost...` compatibility.
    - Automatically appends `sslmode=require` for `*.neon.tech` hosts if absent.
    """
    cleaned = raw_url.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    query_keys = {k.lower() for k, _ in query_items}
    is_neon = host == "neon.tech" or host.endswith(".neon.tech")

    if scheme in _PSYCOPG_NORMALIZED_SCHEMES:
        target_scheme = "postgresql+psycopg"
    elif scheme == "postgresql+pg8000":
        target_scheme = (
            "postgresql+psycopg"
            if ("sslmode" in query_keys or is_neon)
            else "postgresql+pg8000"
        )
    else:
        raise ValueError(
            "DATABASE_URL must use a PostgreSQL dialect (e.g. postgresql://... or postgresql+psycopg://...)."
        )

    if is_neon and "sslmode" not in query_keys:
        query_items.append(("sslmode", "require"))

    normalized_query = urlencode(query_items)
    return urlunsplit(
        (target_scheme, parsed.netloc, parsed.path, normalized_query, parsed.fragment)
    )


BACKEND_DIR = Path(__file__).resolve().parents[1]
DEFAULT_ENV_FILE = BACKEND_DIR / ".env"


class Settings(BaseSettings):
    """Runtime settings for the TrustVault backend.

    Values are read from environment variables or `backend/.env`.
    Secrets and database credentials must never be hardcoded here.
    """

    model_config = SettingsConfigDict(
        env_file=DEFAULT_ENV_FILE,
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

    # JWT authentication settings (never hardcode a fallback secret key)
    jwt_secret_key: SecretStr | None = Field(default=None)
    jwt_algorithm: Literal["HS256"] = Field(default="HS256")
    access_token_expire_minutes: int = Field(default=15, ge=1, le=1440)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=90)

    # Cookie and CSRF security settings
    cookie_secure: bool = Field(default=True)
    cookie_samesite: Literal["lax", "strict", "none"] = Field(default="lax")
    refresh_cookie_name: str = Field(default="refresh_token")
    csrf_cookie_name: str = Field(default="csrf_token")

    # Allowed frontend origins for CORS with credentials
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]
    )

    # Private storage location for future document features (non-public).
    private_storage_dir: str = Field(default="../private_storage")
    max_upload_size_bytes: int = Field(
        default=10 * 1024 * 1024,
        ge=1,
        le=100 * 1024 * 1024,
    )

    # Password reset, shared rate limiting & SMTP delivery configuration
    frontend_base_url: str = Field(default="http://localhost:5173")
    password_reset_token_expire_minutes: int = Field(default=15, ge=1, le=60)
    login_rate_limit_max_requests: int = Field(default=10, ge=1, le=200)
    login_rate_limit_window_seconds: int = Field(default=300, ge=30, le=86400)
    register_rate_limit_max_requests: int = Field(default=5, ge=1, le=100)
    register_rate_limit_window_seconds: int = Field(default=900, ge=60, le=86400)
    password_reset_rate_limit_max_requests: int = Field(default=5, ge=1, le=100)
    password_reset_rate_limit_window_seconds: int = Field(
        default=900, ge=60, le=86400
    )
    redis_url: SecretStr | None = Field(default=None)
    trusted_proxy_ips: list[str] = Field(default_factory=list)
    smtp_host: str | None = Field(default=None)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = Field(default=None)
    smtp_password: SecretStr | None = Field(default=None)
    smtp_from_email: str | None = Field(default=None)
    smtp_use_tls: bool = Field(default=True)
    smtp_use_ssl: bool = Field(default=False)

    @field_validator(
        "database_url",
        "jwt_secret_key",
        "redis_url",
        "smtp_host",
        "smtp_username",
        "smtp_password",
        "smtp_from_email",
        mode="before",
    )
    @classmethod
    def normalize_empty_secrets(cls, value: object) -> object:
        """Treat empty secret/config strings as unset."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("frontend_base_url")
    @classmethod
    def validate_frontend_base_url(cls, value: str) -> str:
        """Ensure FRONTEND_BASE_URL is a valid HTTP(S) origin without trailing slash."""
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("FRONTEND_BASE_URL must start with http:// or https://.")
        return cleaned

    @field_validator("database_url")
    @classmethod
    def validate_postgres_scheme(cls, value: SecretStr | None) -> SecretStr | None:
        """Ensure configured database URLs target PostgreSQL and normalize driver."""
        if value is not None:
            normalized = normalize_database_url(value.get_secret_value())
            return SecretStr(normalized)
        return value

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret_key(cls, value: SecretStr | None) -> SecretStr | None:
        """Require at least 32 characters for HS256 signing secrets."""
        if value is not None and len(value.get_secret_value().strip()) < 32:
            raise ValueError(
                "JWT_SECRET_KEY must be at least 32 characters long."
            )
        return value

    @field_validator("redis_url")
    @classmethod
    def validate_redis_scheme(cls, value: SecretStr | None) -> SecretStr | None:
        """Ensure configured Redis URLs use redis:// or rediss://."""
        if value is not None:
            raw_url = value.get_secret_value().strip()
            if not raw_url.startswith(("redis://", "rediss://")):
                raise ValueError(
                    "REDIS_URL must start with redis:// or rediss://."
                )
        return value

    @model_validator(mode="after")
    def validate_smtp_transport_flags(self) -> "Settings":
        """Reject mutually incompatible SMTP TLS and SSL transport settings."""
        if self.smtp_use_tls and self.smtp_use_ssl:
            raise ValueError(
                "SMTP_USE_TLS and SMTP_USE_SSL cannot both be enabled simultaneously."
            )
        return self


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
