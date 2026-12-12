"""JWT access token, opaque refresh token, and CSRF token helpers."""

from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Any
import uuid

import jwt

from app.config import get_settings


class TokenValidationError(Exception):
    """Raised when an access token is missing, malformed, or expired."""

    def __init__(self, message: str, *, reason: str = "invalid_token") -> None:
        super().__init__(message)
        self.reason = reason


def _require_jwt_secret() -> str:
    """Return the configured JWT signing secret or fail safely if unset."""
    settings = get_settings()
    if settings.jwt_secret_key is None:
        raise RuntimeError(
            "JWT_SECRET_KEY is not configured. Set it in backend/.env."
        )
    return settings.jwt_secret_key.get_secret_value()


def create_access_token(
    user_id: uuid.UUID,
    username: str,
    token_version: int = 1,
) -> tuple[str, int]:
    """Create a short-lived HS256 JWT access token for a user.

    Returns:
        A tuple of `(encoded_jwt, expires_in_seconds)`.
    """
    settings = get_settings()
    secret = _require_jwt_secret()

    now = datetime.now(timezone.utc)
    expires_delta = timedelta(minutes=settings.access_token_expire_minutes)
    expires_at = now + expires_delta

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "username": username,
        "type": "access",
        "tv": token_version,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": expires_at,
    }

    token = jwt.encode(payload, secret, algorithm=settings.jwt_algorithm)
    return token, int(expires_delta.total_seconds())


def decode_access_token(token: str) -> dict[str, Any]:
    """Verify and decode a JWT access token."""
    settings = get_settings()
    secret = _require_jwt_secret()

    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "type"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenValidationError(
            "Invalid or expired access token.",
            reason="expired_token",
        ) from exc
    except jwt.PyJWTError as exc:
        raise TokenValidationError(
            "Invalid or expired access token.",
            reason="invalid_token",
        ) from exc

    if payload.get("type") != "access":
        raise TokenValidationError(
            "Invalid token type.",
            reason="invalid_token_type",
        )

    try:
        uuid.UUID(str(payload["sub"]))
    except (KeyError, ValueError, TypeError) as exc:
        raise TokenValidationError(
            "Invalid token subject.",
            reason="invalid_subject",
        ) from exc

    return payload


def generate_refresh_token() -> str:
    """Generate a cryptographically random opaque refresh token."""
    return secrets.token_urlsafe(48)


def hash_refresh_token(raw_token: str) -> str:
    """Hash a refresh token with SHA-256 before storing or querying in PostgreSQL."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_csrf_token() -> str:
    """Generate a cryptographically random double-submit CSRF token."""
    return secrets.token_urlsafe(32)
