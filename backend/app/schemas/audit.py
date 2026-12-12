"""Pydantic schemas for read-only security audit log responses."""

from datetime import datetime
from typing import Any, Literal
import uuid

from pydantic import BaseModel

AuditStatus = Literal["success", "failure"]


class AuditLogResponse(BaseModel):
    """Safe audit log entry returned by GET /audit-logs."""

    id: uuid.UUID
    actor_user_id: uuid.UUID | None
    actor_username: str | None
    document_id: uuid.UUID | None
    document_owner_id: uuid.UUID | None
    document_filename: str | None
    action: str
    status: AuditStatus
    details: dict[str, Any] | None
    created_at: datetime


class PaginatedAuditLogsResponse(BaseModel):
    """Paginated list of authorized audit log entries."""

    items: list[AuditLogResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
