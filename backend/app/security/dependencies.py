"""FastAPI security dependencies for JWT authentication and CSRF verification."""

import secrets
import uuid

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.security.tokens import (
    TokenValidationError,
    decode_access_token,
    hash_refresh_token,
)
from app.services.audit_service import commit_audit_event

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate the request via Bearer JWT access token and return the user."""
    auth_headers = {"WWW-Authenticate": "Bearer"}

    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers=auth_headers,
        )

    try:
        payload = decode_access_token(credentials.credentials)
    except TokenValidationError as exc:
        # Normal 15-minute token expiry happens routinely before silent frontend
        # refresh; only log non-expiry token failures to avoid duplicate noise.
        if exc.reason != "expired_token":
            commit_audit_event(
                db,
                action="jwt_auth_failed",
                status="failure",
                actor_user_id=None,
                details={
                    "reason": exc.reason,
                    "method": request.method,
                    "path": request.url.path,
                },
                rollback_pending=True,
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers=auth_headers,
        ) from exc

    user_id = uuid.UUID(str(payload["sub"]))
    user = db.get(User, user_id)
    if user is None:
        commit_audit_event(
            db,
            action="jwt_auth_failed",
            status="failure",
            actor_user_id=None,
            details={
                "reason": "user_not_found",
                "method": request.method,
                "path": request.url.path,
            },
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user no longer exists.",
            headers=auth_headers,
        )

    if not user.is_active:
        commit_audit_event(
            db,
            action="jwt_auth_failed",
            status="failure",
            actor_user_id=user.id,
            details={
                "reason": "inactive_user",
                "method": request.method,
                "path": request.url.path,
            },
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive.",
        )

    token_version = payload.get("tv")
    if (
        isinstance(token_version, bool)
        or not isinstance(token_version, int)
        or token_version != user.token_version
    ):
        commit_audit_event(
            db,
            action="jwt_auth_failed",
            status="failure",
            actor_user_id=user.id,
            details={
                "reason": "token_version_mismatch",
                "method": request.method,
                "path": request.url.path,
            },
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token is no longer valid.",
            headers=auth_headers,
        )

    return user


def verify_csrf(
    request: Request,
    db: Session = Depends(get_db),
) -> None:
    """Verify the double-submit CSRF cookie and X-CSRF-Token request header."""
    settings = get_settings()
    cookie_token = request.cookies.get(settings.csrf_cookie_name)
    header_token = request.headers.get("X-CSRF-Token")

    if not cookie_token:
        failure_reason = "missing_csrf_cookie"
    elif not header_token:
        failure_reason = "missing_csrf_header"
    elif not secrets.compare_digest(cookie_token, header_token):
        failure_reason = "csrf_token_mismatch"
    else:
        return

    actor_user_id: uuid.UUID | None = None
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    if raw_refresh:
        actor_user_id = db.scalar(
            select(RefreshToken.user_id).where(
                RefreshToken.token_hash == hash_refresh_token(raw_refresh)
            )
        )

    commit_audit_event(
        db,
        action="csrf_validation_failed",
        status="failure",
        actor_user_id=actor_user_id,
        details={
            "reason": failure_reason,
            "path": request.url.path,
        },
        rollback_pending=True,
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="CSRF validation failed.",
    )
