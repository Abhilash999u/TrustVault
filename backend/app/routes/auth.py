"""Authentication API routes."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.user import User
from app.schemas.auth import (
    AccessTokenResponse,
    ForgotPasswordRequest,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    ResetPasswordRequest,
    UserResponse,
)
from app.security.dependencies import get_current_user, verify_csrf
from app.security.rate_limit import extract_client_ip
from app.security.tokens import generate_csrf_token
from app.services.audit_service import commit_audit_event
from app.services.auth_service import (
    authenticate_user,
    register_user,
    request_password_reset,
    reset_password_with_token,
    revoke_refresh_token,
    rotate_refresh_token,
)

router = APIRouter(prefix="/auth", tags=["authentication"])


def _set_auth_cookies(response: Response, refresh_token: str) -> None:
    """Attach HttpOnly refresh cookie and readable double-submit CSRF cookie."""
    settings = get_settings()
    max_age = settings.refresh_token_expire_days * 24 * 60 * 60

    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=refresh_token,
        max_age=max_age,
        path="/auth",
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=generate_csrf_token(),
        max_age=max_age,
        path="/",
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )


def _clear_auth_cookies(response: Response) -> None:
    """Clear refresh and CSRF cookies on logout."""
    settings = get_settings()
    response.delete_cookie(
        key=settings.refresh_cookie_name,
        path="/auth",
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )
    response.delete_cookie(
        key=settings.csrf_cookie_name,
        path="/",
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    """Register a new user with Argon2id password hashing."""
    client_ip = extract_client_ip(request, get_settings().trusted_proxy_ips)
    return register_user(db, payload, client_ip=client_ip)


@router.post(
    "/login",
    response_model=AccessTokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Log in with email and password",
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AccessTokenResponse:
    """Verify credentials, return a short-lived JWT access token, and set cookies."""
    client_ip = extract_client_ip(request, get_settings().trusted_proxy_ips)
    _, access_token, raw_refresh_token, expires_in = authenticate_user(
        db, payload, client_ip=client_ip
    )
    _set_auth_cookies(response, raw_refresh_token)
    return AccessTokenResponse(access_token=access_token, expires_in=expires_in)


@router.post(
    "/refresh",
    response_model=AccessTokenResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_csrf)],
    summary="Rotate refresh token and issue a new access token",
)
def refresh(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AccessTokenResponse:
    """Validate CSRF + HttpOnly refresh cookie, rotate token, and issue a new JWT."""
    settings = get_settings()
    raw_refresh_token = request.cookies.get(settings.refresh_cookie_name)
    if not raw_refresh_token:
        commit_audit_event(
            db,
            action="refresh_failed",
            status="failure",
            actor_user_id=None,
            details={"reason": "missing_refresh_cookie"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token cookie is missing.",
        )

    access_token, new_refresh_token, expires_in = rotate_refresh_token(
        db, raw_refresh_token
    )
    _set_auth_cookies(response, new_refresh_token)
    return AccessTokenResponse(access_token=access_token, expires_in=expires_in)


@router.post(
    "/logout",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_csrf)],
    summary="Log out and revoke the active refresh token",
)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke the refresh token in PostgreSQL and clear authentication cookies."""
    settings = get_settings()
    raw_refresh_token = request.cookies.get(settings.refresh_cookie_name)
    if raw_refresh_token:
        revoke_refresh_token(db, raw_refresh_token)

    _clear_auth_cookies(response)
    return MessageResponse(message="Successfully logged out.")


@router.get(
    "/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Get the currently authenticated user",
)
def read_current_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """Return safe profile details for the authenticated user."""
    return current_user


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Request a password reset email",
)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Initiate password recovery without revealing whether the email exists."""
    client_ip = extract_client_ip(request, get_settings().trusted_proxy_ips)
    request_password_reset(
        db,
        payload,
        client_ip=client_ip,
        background_tasks=background_tasks,
    )
    return MessageResponse(
        message=(
            "If an eligible account with that email exists, a password reset link "
            "has been sent."
        )
    )


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Reset password using a single-use token",
)
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Validate reset token + strong password, update hash, and revoke sessions."""
    client_ip = extract_client_ip(request, get_settings().trusted_proxy_ips)
    reset_password_with_token(db, payload, client_ip=client_ip)
    return MessageResponse(
        message="Password has been reset successfully. Please sign in with your new password."
    )
