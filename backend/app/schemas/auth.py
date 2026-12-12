"""Pydantic schemas for authentication and password recovery requests/responses."""

from datetime import datetime
import re
from typing import Literal
import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

from app.security.passwords import validate_strong_password

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+$")


class RegisterRequest(BaseModel):
    """Payload for registering a new TrustVault user."""

    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    confirm_password: str | None = Field(default=None, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        """Trim whitespace and restrict username to safe identifier characters."""
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Username must be at least 3 characters long.")
        if not USERNAME_PATTERN.match(cleaned):
            raise ValueError(
                "Username may only contain letters, numbers, underscores, hyphens, and dots."
            )
        return cleaned

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        """Normalize email address to lowercase."""
        return str(value).strip().lower()

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        """Enforce TrustVault's strong password policy."""
        return validate_strong_password(value)

    @model_validator(mode="after")
    def validate_registration_password_context(self) -> "RegisterRequest":
        """Verify confirm_password (when supplied) and disallow username/email inside password."""
        if self.confirm_password is not None and self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        validate_strong_password(
            self.password,
            username=self.username,
            email=self.email,
        )
        return self


class LoginRequest(BaseModel):
    """Payload for email + password authentication."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        """Normalize email address to lowercase."""
        return str(value).strip().lower()


class ForgotPasswordRequest(BaseModel):
    """Payload for requesting a password-reset email."""

    email: EmailStr

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        """Normalize email address to lowercase."""
        return str(value).strip().lower()


class ResetPasswordRequest(BaseModel):
    """Payload for completing a password reset with a single-use token."""

    token: str = Field(min_length=16, max_length=512)
    new_password: str = Field(min_length=12, max_length=128)
    confirm_password: str | None = Field(default=None, max_length=128)

    @field_validator("token")
    @classmethod
    def validate_token_non_blank(cls, value: str) -> str:
        """Strip accidental surrounding whitespace from the reset token."""
        cleaned = value.strip()
        if len(cleaned) < 16:
            raise ValueError("Invalid password reset token.")
        return cleaned

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        """Enforce TrustVault's strong password policy on password resets."""
        return validate_strong_password(value)

    @model_validator(mode="after")
    def validate_confirm_password(self) -> "ResetPasswordRequest":
        """Ensure confirm_password matches when supplied."""
        if (
            self.confirm_password is not None
            and self.new_password != self.confirm_password
        ):
            raise ValueError("Passwords do not match.")
        return self


class UserResponse(BaseModel):
    """Safe public representation of a user (never exposes password hashes)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str
    email: EmailStr
    is_active: bool
    created_at: datetime


class AccessTokenResponse(BaseModel):
    """Short-lived access token response; refresh tokens stay in HttpOnly cookies."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


class MessageResponse(BaseModel):
    """Simple status message response."""

    message: str
