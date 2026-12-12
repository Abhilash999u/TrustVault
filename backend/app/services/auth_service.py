"""Authentication business logic and atomic refresh token rotation."""

from datetime import datetime, timedelta, timezone

from fastapi import BackgroundTasks, HTTPException, status
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import secrets

from app.config import get_settings
from app.models.password_reset_token import PasswordResetToken
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    RegisterRequest,
    ResetPasswordRequest,
)
from app.security.passwords import (
    hash_password,
    needs_rehash,
    validate_strong_password,
    verify_dummy_password,
    verify_password,
)
from app.security.rate_limit import auth_rate_limiter
from app.security.tokens import (
    create_access_token,
    generate_refresh_token,
    hash_refresh_token,
)
from app.services.audit_service import commit_audit_event, stage_audit_event
from app.services.email_service import is_smtp_configured, send_password_reset_email


def _redis_url_str() -> str | None:
    """Return raw Redis URL string when configured."""
    settings = get_settings()
    return (
        settings.redis_url.get_secret_value()
        if settings.redis_url is not None
        else None
    )


def _as_utc(dt: datetime) -> datetime:
    """Normalize naive datetimes (e.g. from SQLite) to UTC-aware datetimes."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def register_user(
    db: Session,
    payload: RegisterRequest,
    *,
    client_ip: str = "unknown",
) -> User:
    """Create a new user after rate limiting and case-insensitive uniqueness checks."""
    settings = get_settings()
    redis_url = _redis_url_str()
    if not auth_rate_limiter.is_allowed(
        f"register_ip:{client_ip}",
        max_requests=settings.register_rate_limit_max_requests,
        window_seconds=settings.register_rate_limit_window_seconds,
        redis_url=redis_url,
    ):
        commit_audit_event(
            db,
            action="register_rate_limited",
            status="failure",
            actor_user_id=None,
            details={"reason": "rate_limit_exceeded", "endpoint": "register"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts. Please try again later.",
        )

    normalized_email = payload.email.lower()
    normalized_username = payload.username.strip()

    existing = db.scalar(
        select(User).where(
            or_(
                func.lower(User.email) == normalized_email,
                func.lower(User.username) == normalized_username.lower(),
            )
        )
    )
    if existing is not None:
        if existing.email.lower() == normalized_email:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This username is already taken.",
        )

    user = User(
        username=normalized_username,
        email=normalized_email,
        hashed_password=hash_password(payload.password),
    )

    try:
        db.add(user)
        db.commit()
        db.refresh(user)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email or username already exists.",
        ) from exc

    return user


def authenticate_user(
    db: Session,
    payload: LoginRequest,
    *,
    client_ip: str = "unknown",
) -> tuple[User, str, str, int]:
    """Authenticate a user by email and password and issue access + refresh tokens."""
    settings = get_settings()
    normalized_email = payload.email.lower()
    redis_url = _redis_url_str()

    ip_allowed = auth_rate_limiter.is_allowed(
        f"login_ip:{client_ip}",
        max_requests=settings.login_rate_limit_max_requests,
        window_seconds=settings.login_rate_limit_window_seconds,
        redis_url=redis_url,
    )
    email_allowed = auth_rate_limiter.is_allowed(
        f"login_email:{normalized_email}",
        max_requests=settings.login_rate_limit_max_requests,
        window_seconds=settings.login_rate_limit_window_seconds,
        redis_url=redis_url,
    )
    if not ip_allowed or not email_allowed:
        commit_audit_event(
            db,
            action="login_rate_limited",
            status="failure",
            actor_user_id=None,
            details={"reason": "rate_limit_exceeded", "endpoint": "login"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
        )

    user = db.scalar(
        select(User).where(func.lower(User.email) == normalized_email)
    )
    if user is None:
        verify_dummy_password(payload.password)
        commit_audit_event(
            db,
            action="login_failed",
            status="failure",
            actor_user_id=None,
            details={"reason": "invalid_credentials"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not verify_password(payload.password, user.hashed_password):
        commit_audit_event(
            db,
            action="login_failed",
            status="failure",
            actor_user_id=user.id,
            details={"reason": "invalid_credentials"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        commit_audit_event(
            db,
            action="login_failed",
            status="failure",
            actor_user_id=user.id,
            details={"reason": "inactive_account"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive.",
        )

    if needs_rehash(user.hashed_password):
        user.hashed_password = hash_password(payload.password)

    raw_refresh_token = generate_refresh_token()
    refresh_record = RefreshToken(
        user_id=user.id,
        token_hash=hash_refresh_token(raw_refresh_token),
        expires_at=datetime.now(timezone.utc)
        + timedelta(days=settings.refresh_token_expire_days),
    )
    access_token, expires_in = create_access_token(
        user.id,
        user.username,
        token_version=user.token_version,
    )

    try:
        db.add(refresh_record)
        stage_audit_event(
            db,
            action="login_success",
            status="success",
            actor_user_id=user.id,
            details={"method": "email_password"},
        )
        db.commit()
    except Exception:
        db.rollback()
        raise

    return user, access_token, raw_refresh_token, expires_in


def rotate_refresh_token(
    db: Session, raw_refresh_token: str
) -> tuple[str, str, int]:
    """Atomically revoke the presented refresh token and issue a fresh token pair.

    If a previously revoked refresh token is presented again (indicating possible
    token theft), all active refresh tokens for that user are immediately revoked.
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    token_hash = hash_refresh_token(raw_refresh_token)

    token_record = db.scalar(
        select(RefreshToken)
        .where(RefreshToken.token_hash == token_hash)
        .with_for_update()
    )
    if token_record is None:
        commit_audit_event(
            db,
            action="refresh_failed",
            status="failure",
            actor_user_id=None,
            details={"reason": "invalid_refresh_token"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
        )

    if token_record.revoked:
        # Reuse detection: revoke all active sessions for this user, log the
        # security event, and persist before returning 401.
        db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.user_id == token_record.user_id,
                RefreshToken.revoked.is_(False),
            )
            .values(revoked=True)
        )
        stage_audit_event(
            db,
            action="refresh_token_reuse_detected",
            status="failure",
            actor_user_id=token_record.user_id,
            details={"reason": "revoked_refresh_token_reused"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked.",
        )

    if _as_utc(token_record.expires_at) <= now:
        token_record.revoked = True
        stage_audit_event(
            db,
            action="refresh_failed",
            status="failure",
            actor_user_id=token_record.user_id,
            details={"reason": "expired_refresh_token"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has expired.",
        )

    user = db.get(User, token_record.user_id)
    if user is None or not user.is_active:
        token_record.revoked = True
        stage_audit_event(
            db,
            action="refresh_failed",
            status="failure",
            actor_user_id=user.id if user is not None else None,
            details={"reason": "inactive_user" if user is not None else "user_not_found"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is unavailable.",
        )

    new_raw_refresh = generate_refresh_token()
    new_refresh_record = RefreshToken(
        user_id=user.id,
        token_hash=hash_refresh_token(new_raw_refresh),
        expires_at=now + timedelta(days=settings.refresh_token_expire_days),
    )
    access_token, expires_in = create_access_token(
        user.id,
        user.username,
        token_version=user.token_version,
    )

    try:
        token_record.revoked = True
        db.add(new_refresh_record)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return access_token, new_raw_refresh, expires_in


def revoke_refresh_token(db: Session, raw_refresh_token: str) -> None:
    """Revoke an active refresh token on logout and record a single audit event."""
    token_hash = hash_refresh_token(raw_refresh_token)
    token_record = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    )
    if token_record is not None and not token_record.revoked:
        token_record.revoked = True
        stage_audit_event(
            db,
            action="logout",
            status="success",
            actor_user_id=token_record.user_id,
            details={"method": "cookie_revocation"},
        )
        db.commit()


def request_password_reset(
    db: Session,
    payload: ForgotPasswordRequest,
    *,
    client_ip: str = "unknown",
    background_tasks: BackgroundTasks | None = None,
) -> None:
    """Create a single-use reset token and dispatch email safely without enumeration.

    Always finishes with identical external behavior regardless of account existence.
    """
    settings = get_settings()
    normalized_email = payload.email.lower()
    redis_url = _redis_url_str()

    ip_allowed = auth_rate_limiter.is_allowed(
        f"forgot_ip:{client_ip}",
        max_requests=settings.password_reset_rate_limit_max_requests,
        window_seconds=settings.password_reset_rate_limit_window_seconds,
        redis_url=redis_url,
    )
    email_allowed = auth_rate_limiter.is_allowed(
        f"forgot_email:{normalized_email}",
        max_requests=settings.password_reset_rate_limit_max_requests,
        window_seconds=settings.password_reset_rate_limit_window_seconds,
        redis_url=redis_url,
    )
    if not ip_allowed or not email_allowed:
        commit_audit_event(
            db,
            action="password_reset_rate_limited",
            status="failure",
            actor_user_id=None,
            details={"reason": "rate_limit_exceeded", "endpoint": "forgot_password"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password reset requests. Please try again later.",
        )

    user = db.scalar(
        select(User).where(func.lower(User.email) == normalized_email)
    )
    if user is None or not user.is_active:
        # Match baseline hashing work and avoid network side channels.
        hash_refresh_token(secrets.token_urlsafe(48))
        return

    now = datetime.now(timezone.utc)
    raw_token = secrets.token_urlsafe(48)
    token_hash = hash_refresh_token(raw_token)
    expires_at = now + timedelta(
        minutes=settings.password_reset_token_expire_minutes
    )

    reset_url = f"{settings.frontend_base_url}/reset-password?token={raw_token}"

    # When SMTP is configured and a FastAPI BackgroundTasks queue is provided,
    # persist the token and queue SMTP sending asynchronously so response timing
    # stays uniform and request workers are never blocked by remote SMTP latency.
    if background_tasks is not None and is_smtp_configured():
        try:
            db.execute(
                update(PasswordResetToken)
                .where(
                    PasswordResetToken.user_id == user.id,
                    PasswordResetToken.used.is_(False),
                )
                .values(used=True, used_at=now)
            )
            db.add(
                PasswordResetToken(
                    user_id=user.id,
                    token_hash=token_hash,
                    expires_at=expires_at,
                )
            )
            stage_audit_event(
                db,
                action="password_reset_requested",
                status="success",
                actor_user_id=user.id,
                details={"delivery": "smtp_queued"},
            )
            db.commit()
        except Exception:
            db.rollback()
            raise

        background_tasks.add_task(send_password_reset_email, user.email, reset_url)
        return

    delivered = send_password_reset_email(user.email, reset_url)

    try:
        if delivered:
            # Invalidate prior unused tokens for this user so only the latest link works.
            db.execute(
                update(PasswordResetToken)
                .where(
                    PasswordResetToken.user_id == user.id,
                    PasswordResetToken.used.is_(False),
                )
                .values(used=True, used_at=now)
            )
            db.add(
                PasswordResetToken(
                    user_id=user.id,
                    token_hash=token_hash,
                    expires_at=expires_at,
                )
            )
            stage_audit_event(
                db,
                action="password_reset_requested",
                status="success",
                actor_user_id=user.id,
                details={"delivery": "smtp"},
            )
        else:
            stage_audit_event(
                db,
                action="password_reset_requested",
                status="failure",
                actor_user_id=user.id,
                details={"reason": "email_delivery_unavailable"},
            )
        db.commit()
    except Exception:
        db.rollback()
        raise


def reset_password_with_token(
    db: Session,
    payload: ResetPasswordRequest,
    *,
    client_ip: str = "unknown",
) -> None:
    """Verify single-use reset token, update Argon2id hash, and revoke all sessions."""
    settings = get_settings()
    if not auth_rate_limiter.is_allowed(
        f"reset_ip:{client_ip}",
        max_requests=settings.password_reset_rate_limit_max_requests * 2,
        window_seconds=settings.password_reset_rate_limit_window_seconds,
        redis_url=_redis_url_str(),
    ):
        commit_audit_event(
            db,
            action="password_reset_rate_limited",
            status="failure",
            actor_user_id=None,
            details={"reason": "rate_limit_exceeded", "endpoint": "reset_password"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password reset attempts. Please try again later.",
        )

    now = datetime.now(timezone.utc)
    token_hash = hash_refresh_token(payload.token)
    reset_record = db.scalar(
        select(PasswordResetToken)
        .where(PasswordResetToken.token_hash == token_hash)
        .with_for_update()
    )

    if reset_record is None:
        commit_audit_event(
            db,
            action="password_reset_failed",
            status="failure",
            actor_user_id=None,
            details={"reason": "invalid_reset_token"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired password reset token.",
        )

    if reset_record.used:
        commit_audit_event(
            db,
            action="password_reset_failed",
            status="failure",
            actor_user_id=reset_record.user_id,
            details={"reason": "reset_token_already_used"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired password reset token.",
        )

    if _as_utc(reset_record.expires_at) <= now:
        reset_record.used = True
        reset_record.used_at = now
        stage_audit_event(
            db,
            action="password_reset_failed",
            status="failure",
            actor_user_id=reset_record.user_id,
            details={"reason": "reset_token_expired"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired password reset token.",
        )

    user = db.get(User, reset_record.user_id)
    if user is None or not user.is_active:
        reset_record.used = True
        reset_record.used_at = now
        stage_audit_event(
            db,
            action="password_reset_failed",
            status="failure",
            actor_user_id=user.id if user is not None else None,
            details={"reason": "account_unavailable"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired password reset token.",
        )

    try:
        validate_strong_password(
            payload.new_password,
            username=user.username,
            email=user.email,
        )
    except ValueError as exc:
        commit_audit_event(
            db,
            action="password_reset_failed",
            status="failure",
            actor_user_id=user.id,
            details={"reason": "weak_password"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    try:
        user.hashed_password = hash_password(payload.new_password)
        user.token_version += 1
        reset_record.used = True
        reset_record.used_at = now
        db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.user_id == user.id,
                RefreshToken.revoked.is_(False),
            )
            .values(revoked=True)
        )
        stage_audit_event(
            db,
            action="password_reset_completed",
            status="success",
            actor_user_id=user.id,
            details={"sessions_revoked": True, "access_tokens_invalidated": True},
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
