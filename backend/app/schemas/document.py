"""Pydantic schemas for document management and permission sharing."""

from datetime import datetime
from typing import Literal
import uuid

from pydantic import BaseModel, EmailStr, Field

PermissionLevel = Literal["view", "edit"]
AccessLevel = Literal["owner", "edit", "view"]


class DocumentResponse(BaseModel):
    """Safe document metadata returned by the API (never exposes filesystem paths)."""

    id: uuid.UUID
    owner_id: uuid.UUID
    owner_username: str
    original_filename: str
    content_type: str
    file_size: int
    access_level: AccessLevel
    created_at: datetime


class PaginatedDocumentsResponse(BaseModel):
    """Paginated list of documents."""

    items: list[DocumentResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class DocumentRenameRequest(BaseModel):
    """Payload for renaming a document while preserving its validated type."""

    original_filename: str = Field(min_length=1, max_length=255)


class ShareDocumentRequest(BaseModel):
    """Payload for sharing a document with another registered user."""

    recipient: str = Field(min_length=3, max_length=255)
    permission: PermissionLevel = "view"


class UpdatePermissionRequest(BaseModel):
    """Payload for changing a shared user's permission level."""

    permission: PermissionLevel


class DocumentPermissionResponse(BaseModel):
    """Representation of a single user's permission on a document."""

    id: uuid.UUID
    document_id: uuid.UUID
    user_id: uuid.UUID
    username: str
    email: EmailStr
    permission: PermissionLevel
    created_at: datetime


class DuplicateCheckRequest(BaseModel):
    """Payload for owner-scoped SHA-256 duplicate content check before upload."""

    file_hash: str = Field(min_length=64, max_length=64, pattern=r"^[a-fA-F0-9]{64}$")
    file_size: int = Field(ge=1)


class DuplicateDocumentMatch(BaseModel):
    """Safe metadata for an existing identical document owned by the caller."""

    id: uuid.UUID
    original_filename: str
    content_type: str
    file_size: int
    created_at: datetime


class DuplicateCheckResponse(BaseModel):
    """Response indicating whether identical content already exists for this owner."""

    is_duplicate: bool
    duplicates: list[DuplicateDocumentMatch]
