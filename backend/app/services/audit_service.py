"""Append-only security audit logging and authorized query services."""

import math
from typing import Any
import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, aliased

from app.models.audit_log import AuditLog
from app.models.document import Document
from app.models.user import User
from app.schemas.audit import AuditLogResponse, PaginatedAuditLogsResponse

# Defense-in-depth key filter to guarantee secrets or internal paths are never logged.
_SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "token",
    "jwt",
    "csrf",
    "file_path",
    "stored_filename",
    "file_content",
    "database_url",
    "authorization",
    "cookie",
    "credential",
)
_SENSITIVE_EXACT_KEYS = {"content"}


def _is_sensitive_key(key: object) -> bool:
    """Return True if a metadata key name matches any sensitive pattern."""
    lowered = str(key).strip().lower()
    if lowered in _SENSITIVE_EXACT_KEYS:
        return True
    return any(sub in lowered for sub in _SENSITIVE_KEY_SUBSTRINGS)


def _sanitize_value(value: Any) -> Any:
    """Recursively sanitize nested dicts, lists, and primitive values."""
    if isinstance(value, dict):
        return {
            str(k): _sanitize_value(v)
            for k, v in value.items()
            if not _is_sensitive_key(k)
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def sanitize_audit_details(details: dict[str, Any] | None) -> dict[str, Any] | None:
    """Strip sensitive keys recursively and coerce values to JSON-safe primitives."""
    if not details:
        return None

    cleaned = _sanitize_value(details)
    return cleaned or None


def build_audit_entry(
    *,
    action: str,
    status: str,
    actor_user_id: uuid.UUID | None = None,
    document_id: uuid.UUID | None = None,
    document_owner_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Construct an AuditLog ORM instance with sanitized metadata."""
    return AuditLog(
        actor_user_id=actor_user_id,
        document_id=document_id,
        document_owner_id=document_owner_id,
        action=action,
        status=status,
        details=sanitize_audit_details(details),
    )


def stage_audit_event(
    db: Session,
    *,
    action: str,
    status: str,
    actor_user_id: uuid.UUID | None = None,
    document_id: uuid.UUID | None = None,
    document_owner_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Add an audit record to the current transaction without committing."""
    entry = build_audit_entry(
        action=action,
        status=status,
        actor_user_id=actor_user_id,
        document_id=document_id,
        document_owner_id=document_owner_id,
        details=details,
    )
    db.add(entry)
    return entry


def commit_audit_event(
    db: Session,
    *,
    action: str,
    status: str,
    actor_user_id: uuid.UUID | None = None,
    document_id: uuid.UUID | None = None,
    document_owner_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
    rollback_pending: bool = False,
) -> AuditLog:
    """Persist an audit record immediately (used for read-only events and failures)."""
    if rollback_pending:
        db.rollback()

    entry = build_audit_entry(
        action=action,
        status=status,
        actor_user_id=actor_user_id,
        document_id=document_id,
        document_owner_id=document_owner_id,
        details=details,
    )
    try:
        db.add(entry)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return entry


def list_user_audit_logs(
    db: Session,
    current_user: User,
    *,
    page: int = 1,
    page_size: int = 15,
    action: str | None = None,
    status_filter: str | None = None,
    document_id: uuid.UUID | None = None,
) -> PaginatedAuditLogsResponse:
    """List paginated audit logs the user is authorized to view.

    Authorization rule:
    - Users see events where they are the actor (`actor_user_id == current_user.id`)
      OR events targeting documents they own (`document_owner_id == current_user.id`).
    - Private document filenames are redacted on failed attempts when the viewer is
      not the document owner so unauthorized probes cannot learn document names.
    """
    actor_user = aliased(User)
    doc_alias = aliased(Document)

    base_query = (
        select(AuditLog, actor_user.username, doc_alias.original_filename)
        .outerjoin(actor_user, actor_user.id == AuditLog.actor_user_id)
        .outerjoin(doc_alias, doc_alias.id == AuditLog.document_id)
        .where(
            or_(
                AuditLog.actor_user_id == current_user.id,
                AuditLog.document_owner_id == current_user.id,
            )
        )
    )

    if action and action.strip():
        base_query = base_query.where(
            func.lower(AuditLog.action) == action.strip().lower()
        )

    if status_filter and status_filter.strip():
        base_query = base_query.where(
            func.lower(AuditLog.status) == status_filter.strip().lower()
        )

    if document_id is not None:
        base_query = base_query.where(AuditLog.document_id == document_id)

    total = db.scalar(select(func.count()).select_from(base_query.subquery())) or 0
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    rows = db.execute(
        base_query.order_by(AuditLog.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    items: list[AuditLogResponse] = []
    for log_entry, actor_username, live_doc_filename in rows:
        details = log_entry.details or {}
        is_doc_owner = log_entry.document_owner_id == current_user.id
        is_failure = log_entry.status == "failure"

        # Owners see live or historical filename; non-owners never see filenames
        # on failed probes and only see historical snapshots on past successes so
        # later owner renames cannot leak after permission revocation.
        if is_doc_owner:
            safe_filename = (
                live_doc_filename
                or details.get("filename")
                or details.get("new_filename")
            )
        elif is_failure:
            safe_filename = None
        else:
            safe_filename = details.get("filename") or details.get("new_filename")

        # Redact internal document_owner_id on failed probes by non-owners.
        safe_owner_id = (
            log_entry.document_owner_id
            if (is_doc_owner or not is_failure)
            else None
        )

        items.append(
            AuditLogResponse(
                id=log_entry.id,
                actor_user_id=log_entry.actor_user_id,
                actor_username=actor_username,
                document_id=log_entry.document_id,
                document_owner_id=safe_owner_id,
                document_filename=safe_filename,
                action=log_entry.action,
                status="failure" if is_failure else "success",
                details=log_entry.details,
                created_at=log_entry.created_at,
            )
        )

    return PaginatedAuditLogsResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
