"""Business logic and authorization checks for TrustVault documents."""

import math
from pathlib import Path
import uuid

from fastapi import HTTPException, UploadFile, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.document_permission import DocumentPermission
from app.models.user import User
from app.schemas.document import (
    AccessLevel,
    DocumentPermissionResponse,
    DocumentResponse,
    DuplicateCheckResponse,
    DuplicateDocumentMatch,
    PaginatedDocumentsResponse,
    PermissionLevel,
    ShareDocumentRequest,
    UpdatePermissionRequest,
)
from app.services.audit_service import commit_audit_event, stage_audit_event
from app.services.storage_service import (
    compute_file_sha256,
    delete_stored_file,
    get_storage_root,
    resolve_safe_storage_path,
    sanitize_original_filename,
    save_uploaded_file,
)


def _to_document_response(
    document: Document,
    owner_username: str,
    access_level: AccessLevel,
) -> DocumentResponse:
    """Convert ORM Document to safe API schema without internal file paths."""
    return DocumentResponse(
        id=document.id,
        owner_id=document.owner_id,
        owner_username=owner_username,
        original_filename=document.original_filename,
        content_type=document.content_type,
        file_size=document.file_size,
        access_level=access_level,
        created_at=document.created_at,
    )


def _upload_failure_reason(status_code: int) -> str:
    """Map upload validation HTTP status to a safe audit failure reason."""
    if status_code == status.HTTP_413_CONTENT_TOO_LARGE:
        return "file_too_large"
    if status_code == status.HTTP_415_UNSUPPORTED_MEDIA_TYPE:
        return "unsupported_file_type"
    return "invalid_file"


def _get_document_and_access(
    db: Session,
    document_id: uuid.UUID,
    user: User,
    *,
    audit_action: str | None = None,
) -> tuple[Document, AccessLevel, str]:
    """Verify user has at least view access to a document; return (doc, access, owner_username)."""
    row = db.execute(
        select(Document, User.username)
        .join(User, User.id == Document.owner_id)
        .where(Document.id == document_id)
    ).first()

    if row is None:
        if audit_action:
            commit_audit_event(
                db,
                action=audit_action,
                status="failure",
                actor_user_id=user.id,
                details={"reason": "document_not_found"},
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )

    document, owner_username = row

    if document.owner_id == user.id:
        return document, "owner", owner_username

    permission_row = db.scalar(
        select(DocumentPermission).where(
            DocumentPermission.document_id == document.id,
            DocumentPermission.user_id == user.id,
        )
    )
    if permission_row is None:
        if audit_action:
            commit_audit_event(
                db,
                action=audit_action,
                status="failure",
                actor_user_id=user.id,
                document_id=document.id,
                document_owner_id=document.owner_id,
                details={"reason": "permission_denied"},
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this document.",
        )

    access: AccessLevel = "edit" if permission_row.permission == "edit" else "view"
    return document, access, owner_username


def _require_owner(
    db: Session,
    document_id: uuid.UUID,
    user: User,
    *,
    audit_action: str | None = None,
) -> tuple[Document, str]:
    """Ensure the authenticated user is the owner of the document."""
    document, access, owner_username = _get_document_and_access(
        db, document_id, user, audit_action=audit_action
    )
    if access != "owner":
        if audit_action:
            commit_audit_event(
                db,
                action=audit_action,
                status="failure",
                actor_user_id=user.id,
                document_id=document.id,
                document_owner_id=document.owner_id,
                details={"reason": "owner_permission_required"},
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the document owner can perform this action.",
        )
    return document, owner_username


def _require_edit_access(
    db: Session,
    document_id: uuid.UUID,
    user: User,
    *,
    audit_action: str | None = None,
) -> tuple[Document, AccessLevel, str]:
    """Ensure the authenticated user is the owner or has edit permission."""
    document, access, owner_username = _get_document_and_access(
        db, document_id, user, audit_action=audit_action
    )
    if access not in {"owner", "edit"}:
        if audit_action:
            commit_audit_event(
                db,
                action=audit_action,
                status="failure",
                actor_user_id=user.id,
                document_id=document.id,
                document_owner_id=document.owner_id,
                details={"reason": "edit_permission_required"},
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Edit permission is required for this action.",
        )
    return document, access, owner_username


def _apply_filters(stmt, search: str | None, content_type: str | None):
    """Apply optional case-insensitive filename search and content-type filters."""
    if search and search.strip():
        escaped = (
            search.strip()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{escaped}%"
        stmt = stmt.where(Document.original_filename.ilike(pattern, escape="\\"))

    if content_type and content_type.strip():
        cleaned_type = content_type.strip().lower()
        if cleaned_type.endswith("/"):
            stmt = stmt.where(func.lower(Document.content_type).like(f"{cleaned_type}%"))
        else:
            stmt = stmt.where(func.lower(Document.content_type) == cleaned_type)

    return stmt


def find_duplicate_documents(
    db: Session,
    owner: User,
    file_hash: str,
    file_size: int,
    *,
    exclude_document_id: uuid.UUID | None = None,
) -> DuplicateCheckResponse:
    """Find identical-content documents owned by `owner` using persisted/streamed SHA-256."""
    normalized_hash = file_hash.strip().lower()
    stmt = (
        select(Document)
        .where(
            Document.owner_id == owner.id,
            or_(
                Document.file_sha256 == normalized_hash,
                (
                    Document.file_sha256.is_(None)
                    & (Document.file_size == file_size)
                ),
            ),
        )
        .order_by(Document.created_at.desc())
    )
    if exclude_document_id is not None:
        stmt = stmt.where(Document.id != exclude_document_id)

    candidates = db.scalars(stmt).all()
    if not candidates:
        return DuplicateCheckResponse(is_duplicate=False, duplicates=[])

    storage_root = get_storage_root()
    matches: list[DuplicateDocumentMatch] = []
    for candidate in candidates:
        if candidate.file_sha256 is not None:
            is_match = candidate.file_sha256.lower() == normalized_hash
        else:
            candidate_path = resolve_safe_storage_path(
                storage_root, candidate.stored_filename
            )
            if not candidate_path.is_file():
                continue
            is_match = compute_file_sha256(candidate_path) == normalized_hash

        if is_match:
            matches.append(
                DuplicateDocumentMatch(
                    id=candidate.id,
                    original_filename=candidate.original_filename,
                    content_type=candidate.content_type,
                    file_size=candidate.file_size,
                    created_at=candidate.created_at,
                )
            )

    return DuplicateCheckResponse(
        is_duplicate=len(matches) > 0,
        duplicates=matches,
    )


def upload_document(
    db: Session,
    owner: User,
    upload_file: UploadFile,
    *,
    allow_duplicate: bool = True,
) -> DocumentResponse:
    """Validate, store privately, and persist metadata for an uploaded document."""
    try:
        stored = save_uploaded_file(upload_file)
    except HTTPException as exc:
        commit_audit_event(
            db,
            action="document_upload",
            status="failure",
            actor_user_id=owner.id,
            details={"reason": _upload_failure_reason(exc.status_code)},
        )
        raise

    if not allow_duplicate:
        # Serialize concurrent duplicate-checked uploads for this owner to prevent
        # TOCTOU race conditions between SHA-256 check and commit.
        db.scalar(select(User.id).where(User.id == owner.id).with_for_update())
        duplicate_result = find_duplicate_documents(
            db, owner, stored.file_sha256, stored.file_size
        )
        if duplicate_result.is_duplicate:
            delete_stored_file(stored.stored_filename)
            commit_audit_event(
                db,
                action="document_upload",
                status="failure",
                actor_user_id=owner.id,
                details={"reason": "duplicate_file"},
                rollback_pending=True,
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Identical document content already exists in your vault "
                    f"({duplicate_result.duplicates[0].original_filename})."
                ),
            )

    document = Document(
        owner_id=owner.id,
        original_filename=stored.original_filename,
        stored_filename=stored.stored_filename,
        file_path=stored.file_path,
        content_type=stored.content_type,
        file_size=stored.file_size,
        file_sha256=stored.file_sha256,
    )

    try:
        db.add(document)
        db.flush()
        stage_audit_event(
            db,
            action="document_upload",
            status="success",
            actor_user_id=owner.id,
            document_id=document.id,
            document_owner_id=owner.id,
            details={
                "filename": document.original_filename,
                "content_type": document.content_type,
                "file_size": document.file_size,
            },
        )
        db.commit()
        db.refresh(document)
    except Exception:
        db.rollback()
        delete_stored_file(stored.stored_filename)
        raise

    return _to_document_response(document, owner.username, "owner")


def list_owned_documents(
    db: Session,
    owner: User,
    page: int = 1,
    page_size: int = 10,
    search: str | None = None,
    content_type: str | None = None,
) -> PaginatedDocumentsResponse:
    """List documents owned by the authenticated user with pagination and filtering."""
    base_query = select(Document).where(Document.owner_id == owner.id)
    filtered_query = _apply_filters(base_query, search, content_type)

    total = db.scalar(
        select(func.count()).select_from(filtered_query.subquery())
    ) or 0
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    rows = db.scalars(
        filtered_query.order_by(Document.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    items = [
        _to_document_response(doc, owner.username, "owner")
        for doc in rows
    ]

    return PaginatedDocumentsResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def list_shared_documents(
    db: Session,
    user: User,
    page: int = 1,
    page_size: int = 10,
    search: str | None = None,
    content_type: str | None = None,
) -> PaginatedDocumentsResponse:
    """List documents shared with the authenticated user with pagination."""
    base_query = (
        select(Document, DocumentPermission.permission, User.username)
        .join(DocumentPermission, DocumentPermission.document_id == Document.id)
        .join(User, User.id == Document.owner_id)
        .where(
            DocumentPermission.user_id == user.id,
            Document.owner_id != user.id,
        )
    )
    filtered_query = _apply_filters(base_query, search, content_type)

    total = db.scalar(
        select(func.count()).select_from(filtered_query.subquery())
    ) or 0
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    rows = db.execute(
        filtered_query.order_by(Document.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    items = [
        _to_document_response(
            doc,
            owner_username,
            "edit" if perm == "edit" else "view",
        )
        for doc, perm, owner_username in rows
    ]

    return PaginatedDocumentsResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def get_document_metadata(
    db: Session,
    document_id: uuid.UUID,
    user: User,
) -> DocumentResponse:
    """Retrieve document metadata for an authorized owner or shared user."""
    document, access, owner_username = _get_document_and_access(
        db, document_id, user, audit_action="document_access"
    )
    return _to_document_response(document, owner_username, access)


def get_document_download_path(
    db: Session,
    document_id: uuid.UUID,
    user: User,
) -> tuple[Document, Path]:
    """Verify permission and return a safe private filesystem path for download."""
    document, _, _ = _get_document_and_access(
        db, document_id, user, audit_action="document_download"
    )
    storage_root = get_storage_root()
    safe_path = resolve_safe_storage_path(storage_root, document.stored_filename)

    if not safe_path.exists() or not safe_path.is_file():
        commit_audit_event(
            db,
            action="document_download",
            status="failure",
            actor_user_id=user.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"reason": "stored_file_missing"},
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored document file could not be located.",
        )

    commit_audit_event(
        db,
        action="document_download",
        status="success",
        actor_user_id=user.id,
        document_id=document.id,
        document_owner_id=document.owner_id,
        details={"filename": document.original_filename},
    )
    return document, safe_path


def rename_document(
    db: Session,
    document_id: uuid.UUID,
    user: User,
    new_filename: str,
) -> DocumentResponse:
    """Rename a document (requires owner or edit permission) without changing extension."""
    document, access, owner_username = _require_edit_access(
        db, document_id, user, audit_action="document_rename"
    )

    try:
        sanitized = sanitize_original_filename(new_filename)
    except HTTPException:
        commit_audit_event(
            db,
            action="document_rename",
            status="failure",
            actor_user_id=user.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"reason": "invalid_filename"},
        )
        raise

    current_ext = Path(document.original_filename).suffix.lower()
    new_ext = Path(sanitized).suffix.lower()
    if new_ext != current_ext:
        commit_audit_event(
            db,
            action="document_rename",
            status="failure",
            actor_user_id=user.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"reason": "extension_mismatch"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Filename extension must remain '{current_ext}'.",
        )

    old_filename = document.original_filename
    document.original_filename = sanitized
    stage_audit_event(
        db,
        action="document_rename",
        status="success",
        actor_user_id=user.id,
        document_id=document.id,
        document_owner_id=document.owner_id,
        details={"old_filename": old_filename, "new_filename": sanitized},
    )
    db.commit()
    db.refresh(document)
    return _to_document_response(document, owner_username, access)


def replace_document_content(
    db: Session,
    document_id: uuid.UUID,
    user: User,
    upload_file: UploadFile,
    *,
    allow_duplicate: bool = True,
) -> DocumentResponse:
    """Replace stored file content (requires owner or edit permission)."""
    document, access, owner_username = _require_edit_access(
        db, document_id, user, audit_action="document_replace"
    )
    old_stored_filename = document.stored_filename

    try:
        stored = save_uploaded_file(upload_file)
    except HTTPException as exc:
        commit_audit_event(
            db,
            action="document_replace",
            status="failure",
            actor_user_id=user.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"reason": _upload_failure_reason(exc.status_code)},
        )
        raise

    if not allow_duplicate and user.id == document.owner_id:
        db.scalar(select(User.id).where(User.id == user.id).with_for_update())
        duplicate_result = find_duplicate_documents(
            db,
            user,
            stored.file_sha256,
            stored.file_size,
            exclude_document_id=document.id,
        )
        if duplicate_result.is_duplicate:
            delete_stored_file(stored.stored_filename)
            commit_audit_event(
                db,
                action="document_replace",
                status="failure",
                actor_user_id=user.id,
                document_id=document.id,
                document_owner_id=document.owner_id,
                details={"reason": "duplicate_file"},
                rollback_pending=True,
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Identical document content already exists in your vault "
                    f"({duplicate_result.duplicates[0].original_filename})."
                ),
            )

    try:
        document.original_filename = stored.original_filename
        document.stored_filename = stored.stored_filename
        document.file_path = stored.file_path
        document.content_type = stored.content_type
        document.file_size = stored.file_size
        document.file_sha256 = stored.file_sha256
        stage_audit_event(
            db,
            action="document_replace",
            status="success",
            actor_user_id=user.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={
                "filename": document.original_filename,
                "content_type": document.content_type,
                "file_size": document.file_size,
            },
        )
        db.commit()
        db.refresh(document)
    except Exception:
        db.rollback()
        delete_stored_file(stored.stored_filename)
        raise

    if old_stored_filename != stored.stored_filename:
        delete_stored_file(old_stored_filename)

    return _to_document_response(document, owner_username, access)


def delete_document(
    db: Session,
    document_id: uuid.UUID,
    user: User,
) -> None:
    """Delete a document and record its audit event atomically in one transaction."""
    document, _ = _require_owner(
        db, document_id, user, audit_action="document_delete"
    )
    actor_id = user.id
    stored_filename = document.stored_filename
    doc_owner_id = document.owner_id
    doc_filename = document.original_filename

    try:
        db.delete(document)
        # Flush DELETE inside this open transaction so DB ON DELETE SET NULL
        # clears document_id on prior audit rows before inserting document_delete.
        db.flush()
        stage_audit_event(
            db,
            action="document_delete",
            status="success",
            actor_user_id=actor_id,
            document_id=None,
            document_owner_id=doc_owner_id,
            details={"filename": doc_filename},
        )
        db.commit()
    except Exception:
        db.rollback()
        raise

    delete_stored_file(stored_filename)


def list_document_permissions(
    db: Session,
    document_id: uuid.UUID,
    user: User,
) -> list[DocumentPermissionResponse]:
    """List all users who have shared access to a document (owner only)."""
    document, _ = _require_owner(
        db, document_id, user, audit_action="document_access"
    )

    rows = db.execute(
        select(DocumentPermission, User)
        .join(User, User.id == DocumentPermission.user_id)
        .where(DocumentPermission.document_id == document.id)
        .order_by(DocumentPermission.created_at.desc())
    ).all()

    return [
        DocumentPermissionResponse(
            id=perm.id,
            document_id=perm.document_id,
            user_id=target_user.id,
            username=target_user.username,
            email=target_user.email,
            permission="edit" if perm.permission == "edit" else "view",
            created_at=perm.created_at,
        )
        for perm, target_user in rows
    ]


def share_document(
    db: Session,
    document_id: uuid.UUID,
    owner: User,
    payload: ShareDocumentRequest,
) -> DocumentPermissionResponse:
    """Share a document with another active registered user (owner only)."""
    document, _ = _require_owner(
        db, document_id, owner, audit_action="document_share"
    )
    recipient_key = payload.recipient.strip().lower()

    target_user = db.scalar(
        select(User).where(
            or_(
                func.lower(User.email) == recipient_key,
                func.lower(User.username) == recipient_key,
            )
        )
    )
    if target_user is None or not target_user.is_active:
        commit_audit_event(
            db,
            action="document_share",
            status="failure",
            actor_user_id=owner.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"reason": "target_user_not_found"},
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user was not found or is inactive.",
        )

    if target_user.id == owner.id:
        commit_audit_event(
            db,
            action="document_share",
            status="failure",
            actor_user_id=owner.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"reason": "self_share_not_allowed"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot share a document with yourself.",
        )

    owner_id = owner.id
    doc_id = document.id
    doc_owner_id = document.owner_id
    doc_filename = document.original_filename
    target_username = target_user.username

    permission_value: PermissionLevel = payload.permission
    permission = DocumentPermission(
        document_id=doc_id,
        user_id=target_user.id,
        permission=permission_value,
    )

    try:
        db.add(permission)
        stage_audit_event(
            db,
            action="document_share",
            status="success",
            actor_user_id=owner_id,
            document_id=doc_id,
            document_owner_id=doc_owner_id,
            details={
                "filename": doc_filename,
                "target_username": target_username,
                "permission": permission_value,
            },
        )
        db.commit()
        db.refresh(permission)
    except IntegrityError as exc:
        commit_audit_event(
            db,
            action="document_share",
            status="failure",
            actor_user_id=owner_id,
            document_id=doc_id,
            document_owner_id=doc_owner_id,
            details={"reason": "already_shared"},
            rollback_pending=True,
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Document is already shared with this user.",
        ) from exc

    return DocumentPermissionResponse(
        id=permission.id,
        document_id=permission.document_id,
        user_id=target_user.id,
        username=target_user.username,
        email=target_user.email,
        permission=permission_value,
        created_at=permission.created_at,
    )


def update_document_permission(
    db: Session,
    document_id: uuid.UUID,
    owner: User,
    target_user_id: uuid.UUID,
    payload: UpdatePermissionRequest,
) -> DocumentPermissionResponse:
    """Update a shared user's permission between view and edit (owner only)."""
    document, _ = _require_owner(
        db, document_id, owner, audit_action="permission_update"
    )

    row = db.execute(
        select(DocumentPermission, User)
        .join(User, User.id == DocumentPermission.user_id)
        .where(
            DocumentPermission.document_id == document.id,
            DocumentPermission.user_id == target_user_id,
        )
    ).first()
    if row is None:
        commit_audit_event(
            db,
            action="permission_update",
            status="failure",
            actor_user_id=owner.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"reason": "permission_not_found"},
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Permission entry not found.",
        )

    permission, target_user = row
    old_permission = permission.permission
    permission.permission = payload.permission
    stage_audit_event(
        db,
        action="permission_update",
        status="success",
        actor_user_id=owner.id,
        document_id=document.id,
        document_owner_id=document.owner_id,
        details={
            "filename": document.original_filename,
            "target_username": target_user.username,
            "old_permission": old_permission,
            "new_permission": payload.permission,
        },
    )
    db.commit()
    db.refresh(permission)

    return DocumentPermissionResponse(
        id=permission.id,
        document_id=permission.document_id,
        user_id=target_user.id,
        username=target_user.username,
        email=target_user.email,
        permission=payload.permission,
        created_at=permission.created_at,
    )


def revoke_document_permission(
    db: Session,
    document_id: uuid.UUID,
    owner: User,
    target_user_id: uuid.UUID,
) -> None:
    """Revoke a user's access to a document (owner only)."""
    document, _ = _require_owner(
        db, document_id, owner, audit_action="permission_revoke"
    )

    row = db.execute(
        select(DocumentPermission, User.username)
        .join(User, User.id == DocumentPermission.user_id)
        .where(
            DocumentPermission.document_id == document.id,
            DocumentPermission.user_id == target_user_id,
        )
    ).first()
    if row is None:
        commit_audit_event(
            db,
            action="permission_revoke",
            status="failure",
            actor_user_id=owner.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"reason": "permission_not_found"},
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Permission entry not found.",
        )

    permission, target_username = row
    db.delete(permission)
    stage_audit_event(
        db,
        action="permission_revoke",
        status="success",
        actor_user_id=owner.id,
        document_id=document.id,
        document_owner_id=document.owner_id,
        details={
            "filename": document.original_filename,
            "target_username": target_username,
        },
    )
    db.commit()
