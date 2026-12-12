"""Document management and permission-sharing API routes."""

import uuid

from fastapi import APIRouter, Depends, File, Query, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.schemas.auth import MessageResponse
from app.schemas.document import (
    DocumentPermissionResponse,
    DocumentRenameRequest,
    DocumentResponse,
    DuplicateCheckRequest,
    DuplicateCheckResponse,
    PaginatedDocumentsResponse,
    ShareDocumentRequest,
    UpdatePermissionRequest,
)
from app.security.dependencies import get_current_user
from app.services.document_service import (
    delete_document,
    find_duplicate_documents,
    get_document_download_path,
    get_document_metadata,
    list_document_permissions,
    list_owned_documents,
    list_shared_documents,
    rename_document,
    replace_document_content,
    revoke_document_permission,
    share_document,
    update_document_permission,
    upload_document,
)

router = APIRouter(prefix="/documents", tags=["documents"])


@router.post(
    "/duplicate-check",
    response_model=DuplicateCheckResponse,
    status_code=status.HTTP_200_OK,
    summary="Check whether identical file content already exists for the current owner",
)
def check_duplicate_document(
    payload: DuplicateCheckRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DuplicateCheckResponse:
    """Check SHA-256 content duplicates strictly within the caller's own documents."""
    return find_duplicate_documents(
        db,
        current_user,
        file_hash=payload.file_hash,
        file_size=payload.file_size,
    )


@router.post(
    "",
    response_model=DocumentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload a new document",
)
def upload_new_document(
    file: UploadFile = File(...),
    allow_duplicate: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentResponse:
    """Upload a validated document into private server storage."""
    return upload_document(
        db,
        current_user,
        file,
        allow_duplicate=allow_duplicate,
    )


@router.get(
    "",
    response_model=PaginatedDocumentsResponse,
    status_code=status.HTTP_200_OK,
    summary="List owned documents with pagination and filtering",
)
def get_my_documents(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=50),
    search: str | None = Query(default=None, max_length=100),
    content_type: str | None = Query(default=None, max_length=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedDocumentsResponse:
    """Return paginated documents owned by the authenticated user."""
    return list_owned_documents(
        db,
        current_user,
        page=page,
        page_size=page_size,
        search=search,
        content_type=content_type,
    )


@router.get(
    "/shared",
    response_model=PaginatedDocumentsResponse,
    status_code=status.HTTP_200_OK,
    summary="List documents shared with the current user",
)
def get_shared_documents(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=50),
    search: str | None = Query(default=None, max_length=100),
    content_type: str | None = Query(default=None, max_length=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedDocumentsResponse:
    """Return paginated documents shared with the authenticated user."""
    return list_shared_documents(
        db,
        current_user,
        page=page,
        page_size=page_size,
        search=search,
        content_type=content_type,
    )


@router.get(
    "/{document_id}",
    response_model=DocumentResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve document metadata",
)
def read_document_metadata(
    document_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentResponse:
    """Return safe metadata if the user is owner or has shared permission."""
    return get_document_metadata(db, document_id, current_user)


@router.get(
    "/{document_id}/download",
    status_code=status.HTTP_200_OK,
    summary="Download a document securely",
)
def download_document_file(
    document_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FileResponse:
    """Stream the stored file as an attachment after verifying authorization."""
    document, file_path = get_document_download_path(db, document_id, current_user)
    return FileResponse(
        path=file_path,
        media_type=document.content_type,
        filename=document.original_filename,
        content_disposition_type="attachment",
        headers={"X-Content-Type-Options": "nosniff"},
    )


@router.patch(
    "/{document_id}",
    response_model=DocumentResponse,
    status_code=status.HTTP_200_OK,
    summary="Rename a document (owner or edit permission)",
)
def update_document_name(
    document_id: uuid.UUID,
    payload: DocumentRenameRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentResponse:
    """Rename a document when the user is the owner or has edit permission."""
    return rename_document(db, document_id, current_user, payload.original_filename)


@router.put(
    "/{document_id}/content",
    response_model=DocumentResponse,
    status_code=status.HTTP_200_OK,
    summary="Replace document file content (owner or edit permission)",
)
def update_document_file_content(
    document_id: uuid.UUID,
    file: UploadFile = File(...),
    allow_duplicate: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentResponse:
    """Replace the stored file when the user is the owner or has edit permission."""
    return replace_document_content(
        db,
        document_id,
        current_user,
        file,
        allow_duplicate=allow_duplicate,
    )


@router.delete(
    "/{document_id}",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Delete a document (owner only)",
)
def remove_document(
    document_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Delete the document record and stored file if the user is the owner."""
    delete_document(db, document_id, current_user)
    return MessageResponse(message="Document deleted successfully.")


@router.get(
    "/{document_id}/permissions",
    response_model=list[DocumentPermissionResponse],
    status_code=status.HTTP_200_OK,
    summary="List sharing permissions for a document (owner only)",
)
def get_permissions(
    document_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DocumentPermissionResponse]:
    """Return all users who have shared access to this document."""
    return list_document_permissions(db, document_id, current_user)


@router.post(
    "/{document_id}/permissions",
    response_model=DocumentPermissionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Share a document with another user (owner only)",
)
def grant_permission(
    document_id: uuid.UUID,
    payload: ShareDocumentRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentPermissionResponse:
    """Grant view or edit permission to another registered user."""
    return share_document(db, document_id, current_user, payload)


@router.patch(
    "/{document_id}/permissions/{user_id}",
    response_model=DocumentPermissionResponse,
    status_code=status.HTTP_200_OK,
    summary="Update a user's document permission (owner only)",
)
def modify_permission(
    document_id: uuid.UUID,
    user_id: uuid.UUID,
    payload: UpdatePermissionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentPermissionResponse:
    """Change an existing shared user's permission between view and edit."""
    return update_document_permission(db, document_id, current_user, user_id, payload)


@router.delete(
    "/{document_id}/permissions/{user_id}",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke a user's document permission (owner only)",
)
def remove_permission(
    document_id: uuid.UUID,
    user_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke shared access for a user."""
    revoke_document_permission(db, document_id, current_user, user_id)
    return MessageResponse(message="Permission revoked successfully.")
