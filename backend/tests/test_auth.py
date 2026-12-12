"""Automated tests for TrustVault authentication endpoints and security rules."""

from datetime import datetime, timedelta, timezone
import ssl

from fastapi.testclient import TestClient
import jwt
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.models.audit_log import AuditLog
from app.models.password_reset_token import PasswordResetToken
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.security.rate_limit import SharedRateLimiter, extract_client_ip
from app.security.tokens import hash_refresh_token


def _register_user(
    client: TestClient,
    username: str = "alice_dev",
    email: str = "alice@example.com",
    password: str = "StrongPass123!",
):
    return client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": password},
    )


def _login_user(
    client: TestClient,
    email: str = "alice@example.com",
    password: str = "StrongPass123!",
):
    return client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )


def test_register_success_hashes_password_with_argon2id(
    client: TestClient,
    db_session: Session,
) -> None:
    """Registration creates a user, hashes with Argon2id, and hides password hash."""
    response = _register_user(
        client,
        username="Alice_Dev",
        email="Alice@Example.com",
        password="StrongPass123!",
    )

    assert response.status_code == 201
    data = response.json()
    assert data["username"] == "Alice_Dev"
    assert data["email"] == "alice@example.com"
    assert data["is_active"] is True
    assert "hashed_password" not in data
    assert "password" not in data

    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    assert user.hashed_password.startswith("$argon2id$")
    assert user.hashed_password != "StrongPass123!"


def test_register_prevents_duplicate_email_case_insensitive(
    client: TestClient,
) -> None:
    """Duplicate emails are rejected regardless of casing."""
    first = _register_user(client, username="user_one", email="alice@example.com")
    assert first.status_code == 201

    second = _register_user(client, username="user_two", email="ALICE@Example.COM")
    assert second.status_code == 409


def test_register_prevents_duplicate_username_case_insensitive(
    client: TestClient,
) -> None:
    """Duplicate usernames are rejected regardless of casing."""
    first = _register_user(client, username="AliceVault", email="one@example.com")
    assert first.status_code == 201

    second = _register_user(client, username="alicevault", email="two@example.com")
    assert second.status_code == 409


def test_register_rejects_invalid_inputs(client: TestClient) -> None:
    """Invalid email, username characters, or short/blank passwords return 422."""
    bad_email = _register_user(client, email="not-an-email")
    assert bad_email.status_code == 422

    bad_username = _register_user(client, username="bad user!", email="a@example.com")
    assert bad_username.status_code == 422

    blank_password = _register_user(
        client, username="valid_user", email="b@example.com", password="        "
    )
    assert blank_password.status_code == 422


def test_login_sets_secure_httponly_cookies_and_hashes_refresh_token(
    client: TestClient,
    db_session: Session,
) -> None:
    """Login returns HS256 JWT, sets HttpOnly/Secure/SameSite cookie, stores only hash."""
    assert _register_user(client).status_code == 201

    response = _login_user(client, email="ALICE@EXAMPLE.COM")
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 15 * 60
    assert "access_token" in body
    assert "refresh_token" not in body

    settings = get_settings()
    header = jwt.get_unverified_header(body["access_token"])
    assert header["alg"] == "HS256"
    claims = jwt.decode(
        body["access_token"],
        settings.jwt_secret_key.get_secret_value(),
        algorithms=["HS256"],
    )
    assert claims["type"] == "access"
    assert claims["exp"] - claims["iat"] == 15 * 60
    assert "jti" in claims

    raw_refresh = client.cookies.get("refresh_token")
    csrf_cookie = client.cookies.get("csrf_token")
    assert raw_refresh is not None
    assert csrf_cookie is not None

    set_cookie_headers = response.headers.get_list("set-cookie")
    refresh_cookie_header = next(
        header for header in set_cookie_headers if header.startswith("refresh_token=")
    )
    lowered = refresh_cookie_header.lower()
    assert "httponly" in lowered
    assert "secure" in lowered
    assert "samesite=lax" in lowered
    assert "path=/auth" in lowered

    stored_token = db_session.scalar(select(RefreshToken))
    assert stored_token is not None
    assert stored_token.token_hash != raw_refresh
    assert stored_token.token_hash == hash_refresh_token(raw_refresh)
    assert stored_token.revoked is False


def test_login_rejects_invalid_credentials(client: TestClient) -> None:
    """Wrong password and unknown email both return 401 Unauthorized."""
    assert _register_user(client).status_code == 201

    wrong_pw = _login_user(client, password="WrongPassword123!")
    assert wrong_pw.status_code == 401

    unknown_email = _login_user(client, email="nobody@example.com")
    assert unknown_email.status_code == 401


def test_protected_me_route_requires_valid_jwt(client: TestClient) -> None:
    """GET /auth/me accepts valid JWTs and rejects missing, invalid, or expired ones."""
    assert _register_user(client).status_code == 201
    login_resp = _login_user(client)
    access_token = login_resp.json()["access_token"]

    # Missing token
    assert client.get("/auth/me").status_code == 401

    # Tampered/invalid token
    assert (
        client.get(
            "/auth/me",
            headers={"Authorization": "Bearer invalid.jwt.token"},
        ).status_code
        == 401
    )

    # Expired token
    settings = get_settings()
    expired_payload = {
        "sub": "00000000-0000-0000-0000-000000000001",
        "username": "alice_dev",
        "type": "access",
        "iat": datetime.now(timezone.utc) - timedelta(minutes=30),
        "exp": datetime.now(timezone.utc) - timedelta(minutes=15),
    }
    expired_token = jwt.encode(
        expired_payload,
        settings.jwt_secret_key.get_secret_value(),
        algorithm="HS256",
    )
    assert (
        client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {expired_token}"},
        ).status_code
        == 401
    )

    # Valid token
    me_resp = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me_resp.status_code == 200
    me_data = me_resp.json()
    assert me_data["email"] == "alice@example.com"
    assert me_data["username"] == "alice_dev"
    assert "hashed_password" not in me_data


def test_refresh_and_logout_enforce_csrf_protection(client: TestClient) -> None:
    """Cookie-authenticated endpoints reject missing or mismatched X-CSRF-Token."""
    assert _register_user(client).status_code == 201
    assert _login_user(client).status_code == 200

    assert client.post("/auth/refresh").status_code == 403
    assert (
        client.post(
            "/auth/refresh",
            headers={"X-CSRF-Token": "wrong-csrf-token"},
        ).status_code
        == 403
    )

    assert client.post("/auth/logout").status_code == 403
    assert (
        client.post(
            "/auth/logout",
            headers={"X-CSRF-Token": "wrong-csrf-token"},
        ).status_code
        == 403
    )

    # Missing csrf_token cookie must still fail even if X-CSRF-Token header is sent.
    client.cookies.delete("csrf_token")
    assert (
        client.post(
            "/auth/refresh",
            headers={"X-CSRF-Token": "forged-header-only"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/auth/logout",
            headers={"X-CSRF-Token": "forged-header-only"},
        ).status_code
        == 403
    )


def test_refresh_token_rotation_and_reuse_detection(
    client: TestClient,
    db_session: Session,
) -> None:
    """Refresh rotates tokens atomically and revokes all sessions on token reuse."""
    assert _register_user(client).status_code == 201
    assert _login_user(client).status_code == 200

    first_refresh = client.cookies.get("refresh_token")
    first_csrf = client.cookies.get("csrf_token")
    assert first_refresh and first_csrf

    # Open a second active session for the same user to verify global revocation on reuse.
    assert _login_user(client).status_code == 200
    sibling_refresh = client.cookies.get("refresh_token")
    assert sibling_refresh and sibling_refresh != first_refresh

    client.cookies.clear()
    client.cookies.set("refresh_token", first_refresh, domain="testserver.local", path="/auth")
    client.cookies.set("csrf_token", first_csrf, domain="testserver.local", path="/")
    refresh_resp = client.post(
        "/auth/refresh",
        headers={"X-CSRF-Token": first_csrf},
    )
    assert refresh_resp.status_code == 200
    assert "access_token" in refresh_resp.json()
    assert "refresh_token" not in refresh_resp.json()

    refresh_set_cookies = refresh_resp.headers.get_list("set-cookie")
    rotated_cookie_header = next(
        h for h in refresh_set_cookies if h.startswith("refresh_token=")
    ).lower()
    assert "httponly" in rotated_cookie_header
    assert "secure" in rotated_cookie_header
    assert "samesite=lax" in rotated_cookie_header
    assert "path=/auth" in rotated_cookie_header

    second_refresh = refresh_resp.cookies.get("refresh_token")
    second_csrf = refresh_resp.cookies.get("csrf_token")
    assert second_refresh is not None and second_refresh != first_refresh
    assert second_csrf is not None

    first_row = db_session.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(first_refresh)
        )
    )
    second_row = db_session.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(second_refresh)
        )
    )
    assert first_row is not None and first_row.revoked is True
    assert second_row is not None and second_row.revoked is False

    # Replaying the old (already rotated) refresh token must fail AND revoke ALL
    # active tokens for that user (both second_refresh and sibling_refresh).
    client.cookies.clear()
    client.cookies.set("refresh_token", first_refresh, domain="testserver.local", path="/auth")
    client.cookies.set("csrf_token", second_csrf, domain="testserver.local", path="/")
    replay_resp = client.post(
        "/auth/refresh",
        headers={"X-CSRF-Token": second_csrf},
    )
    assert replay_resp.status_code == 401

    db_session.expire_all()
    second_row_after = db_session.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(second_refresh)
        )
    )
    sibling_row_after = db_session.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(sibling_refresh)
        )
    )
    assert second_row_after is not None and second_row_after.revoked is True
    assert sibling_row_after is not None and sibling_row_after.revoked is True

    # The stolen/sibling token must now also be rejected.
    client.cookies.clear()
    client.cookies.set("refresh_token", second_refresh, domain="testserver.local", path="/auth")
    client.cookies.set("csrf_token", second_csrf, domain="testserver.local", path="/")
    blocked_resp = client.post(
        "/auth/refresh",
        headers={"X-CSRF-Token": second_csrf},
    )
    assert blocked_resp.status_code == 401


def test_expired_refresh_token_is_rejected_and_revoked(
    client: TestClient,
    db_session: Session,
) -> None:
    """Expired refresh tokens are rejected with 401 and marked revoked."""
    assert _register_user(client).status_code == 201
    assert _login_user(client).status_code == 200

    refresh_token = client.cookies.get("refresh_token")
    csrf_token = client.cookies.get("csrf_token")
    assert refresh_token and csrf_token

    token_row = db_session.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(refresh_token)
        )
    )
    assert token_row is not None
    token_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()

    resp = client.post(
        "/auth/refresh",
        headers={"X-CSRF-Token": csrf_token},
    )
    assert resp.status_code == 401

    db_session.expire_all()
    refreshed_row = db_session.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(refresh_token)
        )
    )
    assert refreshed_row is not None and refreshed_row.revoked is True


def test_logout_revokes_refresh_token_and_clears_cookies(
    client: TestClient,
    db_session: Session,
) -> None:
    """Logout revokes the refresh token in DB, clears cookies, and blocks reuse."""
    assert _register_user(client).status_code == 201
    assert _login_user(client).status_code == 200

    refresh_token = client.cookies.get("refresh_token")
    csrf_token = client.cookies.get("csrf_token")
    assert refresh_token and csrf_token

    logout_resp = client.post(
        "/auth/logout",
        headers={"X-CSRF-Token": csrf_token},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json()["message"] == "Successfully logged out."

    set_cookies = [h.lower() for h in logout_resp.headers.get_list("set-cookie")]
    refresh_clear = next(h for h in set_cookies if h.startswith("refresh_token="))
    csrf_clear = next(h for h in set_cookies if h.startswith("csrf_token="))
    assert "max-age=0" in refresh_clear and "path=/auth" in refresh_clear
    assert "max-age=0" in csrf_clear and "path=/" in csrf_clear
    assert client.cookies.get("refresh_token") is None
    assert client.cookies.get("csrf_token") is None

    token_row = db_session.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(refresh_token)
        )
    )
    assert token_row is not None and token_row.revoked is True

    # Even if an attacker replays the captured token + CSRF pair, it is rejected.
    client.cookies.set("refresh_token", refresh_token)
    client.cookies.set("csrf_token", csrf_token)
    reuse_after_logout = client.post(
        "/auth/refresh",
        headers={"X-CSRF-Token": csrf_token},
    )
    assert reuse_after_logout.status_code == 401


def test_inactive_user_cannot_login_or_access_protected_routes(
    client: TestClient,
    db_session: Session,
) -> None:
    """Deactivated users are blocked from logging in and using existing JWTs."""
    assert _register_user(client).status_code == 201
    login_resp = _login_user(client)
    assert login_resp.status_code == 200
    access_token = login_resp.json()["access_token"]

    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    user.is_active = False
    db_session.commit()

    assert _login_user(client).status_code == 403
    assert (
        client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {access_token}"},
        ).status_code
        == 403
    )


def test_register_enforces_strong_password_policy(client: TestClient) -> None:
    """Registration rejects weak, common, personal-info, or mismatched passwords."""
    weak_passwords = [
        "Short1!",            # < 12 characters
        "alllowercase123!",   # missing uppercase
        "ALLUPPERCASE123!",   # missing lowercase
        "NoDigitsHere!@#",    # missing digit
        "NoSpecialChar123",   # missing special character
        "TrustVault2026!",    # common password in blocklist
        "AliceVault999!A",    # contains username token "alice"
    ]
    for bad_pw in weak_passwords:
        resp = client.post(
            "/auth/register",
            json={
                "username": "alice_vault",
                "email": "alice_vault@example.com",
                "password": bad_pw,
                "confirm_password": bad_pw,
            },
        )
        assert resp.status_code == 422, f"Expected 422 for password {bad_pw!r}"

    mismatch_resp = client.post(
        "/auth/register",
        json={
            "username": "alice_vault",
            "email": "alice_vault@example.com",
            "password": "ValidVault#2026!",
            "confirm_password": "DifferentVault#2026!",
        },
    )
    assert mismatch_resp.status_code == 422


def test_forgot_password_generic_response_and_unconfigured_smtp_fails_safely(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Forgot-password returns identical generic 200 responses and leaks no token without SMTP."""
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "")
    get_settings.cache_clear()

    assert _register_user(client, username="alice_dev", email="alice@example.com").status_code == 201

    existing_resp = client.post(
        "/auth/forgot-password",
        json={"email": "alice@example.com"},
    )
    missing_resp = client.post(
        "/auth/forgot-password",
        json={"email": "nobody@example.com"},
    )

    assert existing_resp.status_code == 200
    assert missing_resp.status_code == 200
    assert existing_resp.json() == missing_resp.json()
    assert "token" not in existing_resp.text.lower() or "reset" in existing_resp.text.lower()
    assert "http://" not in existing_resp.text and "https://" not in existing_resp.text
    assert db_session.scalars(select(PasswordResetToken)).all() == []


def test_password_reset_full_flow_single_use_and_session_revocation(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reset validates strength, hashes Argon2id, enforces single-use, and revokes sessions."""
    assert _register_user(client, username="alice_dev", email="alice@example.com").status_code == 201
    assert _login_user(client, email="alice@example.com").status_code == 200

    # Create a second active session so we verify all refresh tokens are revoked.
    assert _login_user(client, email="alice@example.com").status_code == 200
    active_tokens = db_session.scalars(
        select(RefreshToken).where(RefreshToken.revoked.is_(False))
    ).all()
    assert len(active_tokens) == 2

    sent_links: list[tuple[str, str]] = []

    def _fake_send(recipient: str, reset_url: str) -> bool:
        sent_links.append((recipient, reset_url))
        return True

    monkeypatch.setattr("app.services.auth_service.send_password_reset_email", _fake_send)
    monkeypatch.setenv("FRONTEND_BASE_URL", "https://vault.example.org")
    get_settings.cache_clear()

    forgot_resp = client.post(
        "/auth/forgot-password",
        json={"email": "ALICE@Example.com"},
        headers={"Host": "attacker.invalid"},
    )
    assert forgot_resp.status_code == 200
    assert len(sent_links) == 1
    recipient, reset_url = sent_links[0]
    assert recipient == "alice@example.com"
    assert reset_url.startswith("https://vault.example.org/reset-password?token=")
    assert "attacker.invalid" not in reset_url

    raw_token = reset_url.split("token=", 1)[1]
    token_row = db_session.scalar(select(PasswordResetToken))
    assert token_row is not None
    assert token_row.token_hash == hash_refresh_token(raw_token)
    assert token_row.token_hash != raw_token
    assert token_row.used is False

    # Weak new password or mismatched confirmation is rejected before consuming token.
    weak_reset = client.post(
        "/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "weak",
            "confirm_password": "weak",
        },
    )
    assert weak_reset.status_code == 422
    db_session.refresh(token_row)
    assert token_row.used is False

    mismatch_reset = client.post(
        "/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "BrandNew#Vault2026!",
            "confirm_password": "Mismatch#Vault2026!",
        },
    )
    assert mismatch_reset.status_code == 422

    # Valid reset succeeds, updates Argon2id hash, marks token used, revokes sessions.
    new_pw = "BrandNew#Vault2026!"
    reset_resp = client.post(
        "/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": new_pw,
            "confirm_password": new_pw,
        },
    )
    assert reset_resp.status_code == 200

    db_session.expire_all()
    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None and user.hashed_password.startswith("$argon2id$")

    token_row = db_session.scalar(select(PasswordResetToken))
    assert token_row is not None and token_row.used is True and token_row.used_at is not None

    remaining_active = db_session.scalars(
        select(RefreshToken).where(
            RefreshToken.user_id == user.id,
            RefreshToken.revoked.is_(False),
        )
    ).all()
    assert remaining_active == []

    # Old password fails; new password works.
    assert _login_user(client, password="StrongPass123!").status_code == 401
    assert _login_user(client, password=new_pw).status_code == 200

    # Single-use enforcement: replay of same token is rejected.
    replay_resp = client.post(
        "/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "Another#Vault2026!",
            "confirm_password": "Another#Vault2026!",
        },
    )
    assert replay_resp.status_code == 400


def test_password_reset_rejects_expired_invalid_and_superseded_tokens(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Superseded, expired, and unknown reset tokens are rejected."""
    assert _register_user(client).status_code == 201
    issued_tokens: list[str] = []

    def _capture_send(_recipient: str, reset_url: str) -> bool:
        issued_tokens.append(reset_url.split("token=", 1)[1])
        return True

    monkeypatch.setattr("app.services.auth_service.send_password_reset_email", _capture_send)

    assert client.post("/auth/forgot-password", json={"email": "alice@example.com"}).status_code == 200
    assert client.post("/auth/forgot-password", json={"email": "alice@example.com"}).status_code == 200
    assert len(issued_tokens) == 2

    first_token, second_token = issued_tokens
    # First token was invalidated when second token was issued.
    superseded_resp = client.post(
        "/auth/reset-password",
        json={
            "token": first_token,
            "new_password": "Updated#Vault2026!",
            "confirm_password": "Updated#Vault2026!",
        },
    )
    assert superseded_resp.status_code == 400

    # Expire second token manually.
    second_row = db_session.scalar(
        select(PasswordResetToken).where(
            PasswordResetToken.token_hash == hash_refresh_token(second_token)
        )
    )
    assert second_row is not None
    second_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()

    expired_resp = client.post(
        "/auth/reset-password",
        json={
            "token": second_token,
            "new_password": "Updated#Vault2026!",
            "confirm_password": "Updated#Vault2026!",
        },
    )
    assert expired_resp.status_code == 400

    unknown_resp = client.post(
        "/auth/reset-password",
        json={
            "token": "not-a-valid-password-reset-token-value",
            "new_password": "Updated#Vault2026!",
            "confirm_password": "Updated#Vault2026!",
        },
    )
    assert unknown_resp.status_code == 400


def test_forgot_password_rate_limiting(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Excessive forgot-password requests trigger HTTP 429 rate limiting."""
    monkeypatch.setattr(
        "app.services.auth_service.send_password_reset_email",
        lambda *_args, **_kwargs: False,
    )
    for _ in range(5):
        resp = client.post(
            "/auth/forgot-password",
            json={"email": "ratelimit@example.com"},
        )
        assert resp.status_code == 200

    blocked = client.post(
        "/auth/forgot-password",
        json={"email": "ratelimit@example.com"},
    )
    assert blocked.status_code == 429


def test_login_and_register_rate_limiting_proxy_ip_and_redis_fallback(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforce rate limits on login/register, trust proxies only when configured, and support Redis."""
    # 1. Proxy IP handling: ignore X-Forwarded-For unless peer is a trusted proxy CIDR.
    class _FakeClient:
        def __init__(self, host: str) -> None:
            self.host = host

    class _FakeRequest:
        def __init__(self, host: str, headers: dict[str, str] | None = None) -> None:
            self.client = _FakeClient(host)
            self.headers = headers or {}

    spoofed_req = _FakeRequest("198.51.100.10", {"X-Forwarded-For": "203.0.113.5"})
    assert extract_client_ip(spoofed_req, ["10.0.0.0/8"]) == "198.51.100.10"

    proxied_req = _FakeRequest(
        "10.0.1.5",
        {"X-Forwarded-For": "203.0.113.9, 10.0.2.8"},
    )
    assert extract_client_ip(proxied_req, ["10.0.0.0/8"]) == "203.0.113.9"

    # 2. SharedRateLimiter uses Redis eval when healthy and falls back on Redis failure.
    limiter = SharedRateLimiter()
    eval_calls: list[tuple] = []

    class _MockRedis:
        def eval(self, *args):
            eval_calls.append(args)
            return 1 if len(eval_calls) == 1 else 0

    assert limiter.is_allowed("k", max_requests=1, window_seconds=60, redis_client=_MockRedis()) is True
    assert limiter.is_allowed("k", max_requests=1, window_seconds=60, redis_client=_MockRedis()) is False
    assert len(eval_calls) == 2

    class _FailingRedis:
        def eval(self, *_args):
            raise ConnectionError("redis down")

    assert limiter.is_allowed("fb", max_requests=1, window_seconds=60, redis_client=_FailingRedis()) is True
    assert limiter.is_allowed("fb", max_requests=1, window_seconds=60, redis_client=_FailingRedis()) is False

    # 3. Registration rate limit (HTTP 429)
    monkeypatch.setenv("REGISTER_RATE_LIMIT_MAX_REQUESTS", "2")
    monkeypatch.setenv("LOGIN_RATE_LIMIT_MAX_REQUESTS", "2")
    get_settings.cache_clear()

    assert _register_user(client, username="u_one", email="u1@example.com").status_code == 201
    assert _register_user(client, username="u_two", email="u2@example.com").status_code == 201
    reg_blocked = _register_user(client, username="u_three", email="u3@example.com")
    assert reg_blocked.status_code == 429

    # 4. Login rate limit (HTTP 429)
    assert _login_user(client, email="u1@example.com", password="WrongPassword!1").status_code == 401
    assert _login_user(client, email="u1@example.com", password="WrongPassword!1").status_code == 401
    login_blocked = _login_user(client, email="u1@example.com", password="StrongPass123!")
    assert login_blocked.status_code == 429

    rate_events = db_session.scalars(
        select(AuditLog).where(
            AuditLog.action.in_(["register_rate_limited", "login_rate_limited"])
        )
    ).all()
    assert {ev.action for ev in rate_events} == {"register_rate_limited", "login_rate_limited"}


def test_password_reset_invalidates_existing_access_tokens_via_token_version(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Password reset increments token_version so previously issued JWTs fail immediately."""
    assert _register_user(client, username="alice_dev", email="alice@example.com").status_code == 201
    login_resp = _login_user(client, email="alice@example.com")
    assert login_resp.status_code == 200
    old_access_token = login_resp.json()["access_token"]

    assert (
        client.get("/auth/me", headers={"Authorization": f"Bearer {old_access_token}"}).status_code
        == 200
    )

    sent_links: list[str] = []
    monkeypatch.setattr(
        "app.services.auth_service.send_password_reset_email",
        lambda _to, url: sent_links.append(url) or True,
    )
    assert client.post("/auth/forgot-password", json={"email": "alice@example.com"}).status_code == 200
    raw_token = sent_links[0].split("token=", 1)[1]

    new_pw = "Rotated#Vault2026!"
    assert (
        client.post(
            "/auth/reset-password",
            json={"token": raw_token, "new_password": new_pw, "confirm_password": new_pw},
        ).status_code
        == 200
    )

    # Prior JWT must be rejected immediately (not waiting 15 minutes for exp).
    rejected = client.get("/auth/me", headers={"Authorization": f"Bearer {old_access_token}"})
    assert rejected.status_code == 401

    db_session.expire_all()
    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None and user.token_version == 2

    # New login gets updated token_version and succeeds.
    fresh_login = _login_user(client, email="alice@example.com", password=new_pw)
    assert fresh_login.status_code == 200
    fresh_token = fresh_login.json()["access_token"]
    assert (
        client.get("/auth/me", headers={"Authorization": f"Bearer {fresh_token}"}).status_code
        == 200
    )


def test_forgot_password_background_tasks_and_smtp_flag_validation(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject incompatible SMTP TLS/SSL flags and dispatch configured emails via BackgroundTasks."""
    with pytest.raises(ValueError, match="SMTP_USE_TLS and SMTP_USE_SSL"):
        Settings(smtp_use_tls=True, smtp_use_ssl=True)

    assert _register_user(client, username="alice_dev", email="alice@example.com").status_code == 201

    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "no-reply@example.test")
    monkeypatch.setenv("SMTP_USE_TLS", "false")
    monkeypatch.setenv("SMTP_USE_SSL", "false")
    get_settings.cache_clear()

    sent_messages = []

    class _DummySMTP:
        def __init__(self, host, port, timeout=10) -> None:
            self.host = host
            self.port = port

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def ehlo(self) -> None:
            return None

        def send_message(self, message) -> None:
            sent_messages.append(message)

    monkeypatch.setattr("app.services.email_service.smtplib.SMTP", _DummySMTP)

    resp = client.post("/auth/forgot-password", json={"email": "alice@example.com"})
    assert resp.status_code == 200
    assert len(sent_messages) == 1
    assert sent_messages[0]["To"] == "alice@example.com"

    queued_log = db_session.scalar(
        select(AuditLog).where(AuditLog.action == "password_reset_requested")
    )
    assert queued_log is not None
    assert queued_log.status == "success"
    assert queued_log.details == {"delivery": "smtp_queued"}


def test_brevo_smtp_tls_and_ssl_enforce_certificate_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brevo STARTTLS (587) and SSL (465) pass strict SSLContext + credentials safely."""
    from app.services.email_service import send_password_reset_email

    # 1. STARTTLS on port 587 (Brevo default)
    monkeypatch.setenv("SMTP_HOST", " smtp-relay.brevo.com ")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", " brevo-user@smtp-brevo.com ")
    monkeypatch.setenv("SMTP_PASSWORD", "test-brevo-smtp-key")
    monkeypatch.setenv("SMTP_FROM_EMAIL", " no-reply@trustvault.example ")
    monkeypatch.setenv("SMTP_USE_TLS", "true")
    monkeypatch.setenv("SMTP_USE_SSL", "false")
    get_settings.cache_clear()

    tls_events: list[tuple] = []

    class _FakeStartTLS:
        def __init__(self, host, port, timeout=10) -> None:
            tls_events.append(("connect", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def ehlo(self) -> None:
            tls_events.append(("ehlo",))

        def starttls(self, context=None) -> None:
            assert isinstance(context, ssl.SSLContext)
            assert context.verify_mode == ssl.CERT_REQUIRED
            assert context.check_hostname is True
            tls_events.append(("starttls", context.verify_mode))

        def login(self, username, password) -> None:
            tls_events.append(("login", username, password))

        def send_message(self, msg) -> None:
            tls_events.append(("send", msg["From"], msg["To"]))

    monkeypatch.setattr("app.services.email_service.smtplib.SMTP", _FakeStartTLS)
    assert send_password_reset_email("alice@example.com", "https://vault.example/reset?token=abc") is True
    assert ("connect", "smtp-relay.brevo.com", 587, 10) in tls_events
    assert ("starttls", ssl.CERT_REQUIRED) in tls_events
    assert ("login", "brevo-user@smtp-brevo.com", "test-brevo-smtp-key") in tls_events
    assert ("send", "no-reply@trustvault.example", "alice@example.com") in tls_events

    # 2. Implicit SSL on port 465
    monkeypatch.setenv("SMTP_PORT", "465")
    monkeypatch.setenv("SMTP_USE_TLS", "false")
    monkeypatch.setenv("SMTP_USE_SSL", "true")
    get_settings.cache_clear()

    ssl_events: list[tuple] = []

    class _FakeSSL:
        def __init__(self, host, port, timeout=10, context=None) -> None:
            assert isinstance(context, ssl.SSLContext)
            assert context.verify_mode == ssl.CERT_REQUIRED
            assert context.check_hostname is True
            ssl_events.append(("ssl_connect", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def ehlo(self) -> None:
            ssl_events.append(("ehlo",))

        def login(self, username, password) -> None:
            ssl_events.append(("login", username))

        def send_message(self, msg) -> None:
            ssl_events.append(("send", msg["To"]))

    monkeypatch.setattr("app.services.email_service.smtplib.SMTP_SSL", _FakeSSL)
    assert send_password_reset_email("bob@example.com", "https://vault.example/reset?token=xyz") is True
    assert ("ssl_connect", "smtp-relay.brevo.com", 465, 10) in ssl_events
    assert ("send", "bob@example.com") in ssl_events


def test_settings_env_file_resolves_to_backend_directory_from_any_cwd(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    """DEFAULT_ENV_FILE points to backend/.env regardless of process working directory."""
    from pathlib import Path
    import app.config as config_module
    from app.config import DEFAULT_ENV_FILE

    expected = Path(config_module.__file__).resolve().parents[1] / ".env"
    assert DEFAULT_ENV_FILE == expected

    monkeypatch.delenv("SMTP_HOST", raising=False)
    monkeypatch.delenv("SMTP_FROM_EMAIL", raising=False)
    monkeypatch.chdir(tmp_path)

    # Even from an unrelated working directory, loading with DEFAULT_ENV_FILE works.
    custom_env = tmp_path / "isolated.env"
    custom_env.write_text(
        "SMTP_HOST=smtp-relay.brevo.com\nSMTP_FROM_EMAIL=no-reply@example.com\n",
        encoding="utf-8",
    )
    loaded = Settings(_env_file=custom_env)
    assert loaded.smtp_host == "smtp-relay.brevo.com"
    assert loaded.smtp_from_email == "no-reply@example.com"
