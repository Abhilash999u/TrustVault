"""Read-only API routes for authorized security audit logs."""

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.schemas.audit import AuditStatus, PaginatedAuditLogsResponse
from app.security.dependencies import get_current_user
from app.services.audit_service import list_user_audit_logs

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get(
    "",
    response_model=PaginatedAuditLogsResponse,
    status_code=status.HTTP_200_OK,
    summary="List authorized security audit logs",
)
def get_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=50),
    action: str | None = Query(default=None, max_length=50),
    status_filter: AuditStatus | None = Query(default=None, alias="status"),
    document_id: uuid.UUID | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedAuditLogsResponse:
    """Return paginated audit events the current user is authorized to inspect.

    This endpoint is strictly read-only; no modification or deletion routes exist.
    """
    return list_user_audit_logs(
        db,
        current_user,
        page=page,
        page_size=page_size,
        action=action,
        status_filter=status_filter,
        document_id=document_id,
    )
