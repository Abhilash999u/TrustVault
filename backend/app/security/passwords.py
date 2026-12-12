"""Argon2id password hashing, verification, and strong password policy."""

import re

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Explicitly enforce Argon2id as recommended by OWASP for password storage.
_password_hasher = PasswordHasher(type=Type.ID)

# Pre-computed dummy hash used when a login email does not exist so response
# timing stays consistent with real password verification.
_DUMMY_HASH: str = _password_hasher.hash("trustvault-constant-time-dummy-password")

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

_COMMON_WEAK_PASSWORDS = {
    "password123!",
    "password1234!",
    "password@123",
    "passw0rd123!",
    "p@ssword1234",
    "qwerty12345!",
    "qwertyuiop1!",
    "admin123456!",
    "administrator1!",
    "welcome1234!",
    "trustvault123!",
    "trustvault2026!",
    "trustvault1!",
    "changeme123!",
    "letmein1234!",
    "iloveyou123!",
    "123456789012",
    "abcd1234567!",
}


def validate_strong_password(
    password: str,
    *,
    username: str | None = None,
    email: str | None = None,
) -> str:
    """Enforce TrustVault's strong password policy and return the validated password."""
    if not password or not password.strip():
        raise ValueError("Password cannot be blank or whitespace only.")

    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."
        )

    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_special = any(not ch.isalnum() and not ch.isspace() for ch in password)

    missing: list[str] = []
    if not has_upper:
        missing.append("one uppercase letter")
    if not has_lower:
        missing.append("one lowercase letter")
    if not has_digit:
        missing.append("one digit")
    if not has_special:
        missing.append("one special character")

    if missing:
        raise ValueError(
            "Password must include at least " + ", ".join(missing) + "."
        )

    lowered = password.lower()
    if lowered in _COMMON_WEAK_PASSWORDS or len(set(password)) < 5:
        raise ValueError(
            "Password is too common or easily guessed. Choose a stronger password."
        )

    if username:
        clean_user = username.strip().lower()
        user_tokens = [clean_user] if len(clean_user) >= 3 else []
        user_tokens.extend(
            part for part in re.split(r"[^a-z0-9]+", clean_user) if len(part) >= 4
        )
        if any(tok in lowered for tok in user_tokens):
            raise ValueError("Password cannot contain your username.")

    if email:
        local_part = email.strip().lower().split("@", 1)[0]
        email_tokens = [local_part] if len(local_part) >= 3 else []
        email_tokens.extend(
            part for part in re.split(r"[^a-z0-9]+", local_part) if len(part) >= 4
        )
        if any(tok in lowered for tok in email_tokens):
            raise ValueError("Password cannot contain your email address.")

    return password


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _password_hasher.verify(hashed_password, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def verify_dummy_password(plain_password: str) -> None:
    """Run a dummy Argon2id verification to reduce login timing differences."""
    verify_password(plain_password, _DUMMY_HASH)


def needs_rehash(hashed_password: str) -> bool:
    """Return True if the stored hash should be upgraded to current parameters."""
    return _password_hasher.check_needs_rehash(hashed_password)
