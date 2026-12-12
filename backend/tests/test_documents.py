"""Automated tests for TrustVault document management, security, and sharing."""

from hashlib import sha256
from pathlib import Path
import uuid

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.document import Document
from app.services.storage_service import resolve_safe_storage_path


def _create_user_and_token(
    client: TestClient,
    username: str,
    email: str,
    password: str = "StrongPass123!",
) -> tuple[str, dict]:
    reg_resp = client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert reg_resp.status_code == 201
    user_data = reg_resp.json()

    login_resp = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    return token, user_data


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_upload_and_download_document_success(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """Uploading stores file privately with UUID name and allows owner download."""
    token, owner = _create_user_and_token(client, "alice", "alice@example.com")
    pdf_bytes = b"%PDF-1.4\n%TrustVault test document\n%%EOF"

    upload_resp = client.post(
        "/documents",
        headers=_auth_headers(token),
        files={"file": ("quarterly-report.pdf", pdf_bytes, "application/pdf")},
    )
    assert upload_resp.status_code == 201
    doc = upload_resp.json()
    assert doc["original_filename"] == "quarterly-report.pdf"
    assert doc["content_type"] == "application/pdf"
    assert doc["file_size"] == len(pdf_bytes)
    assert doc["owner_id"] == owner["id"]
    assert doc["owner_username"] == "alice"
    assert doc["access_level"] == "owner"
    assert "file_path" not in doc
    assert "stored_filename" not in doc

    db_doc = db_session.scalar(select(Document).where(Document.id == uuid.UUID(doc["id"])))
    assert db_doc is not None
    assert db_doc.stored_filename.endswith(".pdf")
    assert db_doc.stored_filename != "quarterly-report.pdf"
    storage_dir = tmp_path / "private_storage"
    assert Path(db_doc.file_path).parent == storage_dir.resolve()
    assert Path(db_doc.file_path).read_bytes() == pdf_bytes

    download_resp = client.get(
        f"/documents/{doc['id']}/download",
        headers=_auth_headers(token),
    )
    assert download_resp.status_code == 200
    assert download_resp.content == pdf_bytes
    assert "attachment" in download_resp.headers["content-disposition"].lower()
    assert download_resp.headers.get("x-content-type-options") == "nosniff"


def test_reject_invalid_file_types_and_spoofed_magic_bytes(
    client: TestClient,
    tmp_path: Path,
) -> None:
    """Disallowed extensions and mismatched magic bytes are rejected cleanly."""
    token, _ = _create_user_and_token(client, "alice", "alice@example.com")

    exe_resp = client.post(
        "/documents",
        headers=_auth_headers(token),
        files={"file": ("payload.exe", b"MZ\x90\x00", "application/octet-stream")},
    )
    assert exe_resp.status_code == 415

    html_resp = client.post(
        "/documents",
        headers=_auth_headers(token),
        files={"file": ("xss.html", b"<script>alert(1)</script>", "text/html")},
    )
    assert html_resp.status_code == 415

    spoofed_pdf = client.post(
        "/documents",
        headers=_auth_headers(token),
        files={"file": ("fake.pdf", b"MZ\x90\x00not-a-pdf", "application/pdf")},
    )
    assert spoofed_pdf.status_code == 415

    storage_dir = tmp_path / "private_storage"
    if storage_dir.exists():
        assert list(storage_dir.iterdir()) == []


def test_reject_oversized_and_empty_files(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Empty files return 400 and files over max_upload_size_bytes return 413."""
    token, _ = _create_user_and_token(client, "alice", "alice@example.com")

    empty_resp = client.post(
        "/documents",
        headers=_auth_headers(token),
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty_resp.status_code == 400

    monkeypatch.setenv("MAX_UPLOAD_SIZE_BYTES", "16")
    get_settings.cache_clear()

    big_resp = client.post(
        "/documents",
        headers=_auth_headers(token),
        files={"file": ("too_big.txt", b"A" * 64, "text/plain")},
    )
    assert big_resp.status_code == 413

    storage_dir = tmp_path / "private_storage"
    if storage_dir.exists():
        assert list(storage_dir.iterdir()) == []


def test_path_traversal_protection(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """Path traversal attempts in filenames are neutralized and never escape storage."""
    token, _ = _create_user_and_token(client, "alice", "alice@example.com")
    resp = client.post(
        "/documents",
        headers=_auth_headers(token),
        files={"file": ("../../etc/secret-notes.txt", b"safe content", "text/plain")},
    )
    assert resp.status_code == 201
    doc = resp.json()
    assert doc["original_filename"] == "secret-notes.txt"

    db_doc = db_session.scalar(select(Document).where(Document.id == uuid.UUID(doc["id"])))
    assert db_doc is not None
    storage_dir = (tmp_path / "private_storage").resolve()
    assert Path(db_doc.file_path).resolve().is_relative_to(storage_dir)

    with pytest.raises(HTTPException) as exc_info:
        resolve_safe_storage_path(storage_dir, "../outside.txt")
    assert exc_info.value.status_code == 400


def test_list_pagination_search_and_filter(client: TestClient) -> None:
    """Listing supports pagination, filename search, and content_type filtering."""
    token, _ = _create_user_and_token(client, "alice", "alice@example.com")
    files = [
        ("alpha-report.pdf", b"%PDF-1.4\nalpha", "application/pdf"),
        ("beta-notes.txt", b"beta notes", "text/plain"),
        ("gamma-report.txt", b"gamma notes", "text/plain"),
    ]
    for name, content, mime in files:
        assert (
            client.post(
                "/documents",
                headers=_auth_headers(token),
                files={"file": (name, content, mime)},
            ).status_code
            == 201
        )

    page1 = client.get("/documents?page=1&page_size=2", headers=_auth_headers(token))
    assert page1.status_code == 200
    p1_data = page1.json()
    assert p1_data["total"] == 3
    assert p1_data["total_pages"] == 2
    assert len(p1_data["items"]) == 2

    page2 = client.get("/documents?page=2&page_size=2", headers=_auth_headers(token))
    assert page2.status_code == 200
    assert len(page2.json()["items"]) == 1

    search_resp = client.get("/documents?search=report", headers=_auth_headers(token))
    assert search_resp.status_code == 200
    assert search_resp.json()["total"] == 2

    type_resp = client.get(
        "/documents?content_type=application/pdf",
        headers=_auth_headers(token),
    )
    assert type_resp.status_code == 200
    assert type_resp.json()["total"] == 1
    assert type_resp.json()["items"][0]["original_filename"] == "alpha-report.pdf"


def test_unauthorized_and_ownership_enforcement(client: TestClient) -> None:
    """Unauthenticated requests get 401 and non-shared users get 403."""
    alice_token, _ = _create_user_and_token(client, "alice", "alice@example.com")
    bob_token, _ = _create_user_and_token(client, "bob", "bob@example.com")

    upload_resp = client.post(
        "/documents",
        headers=_auth_headers(alice_token),
        files={"file": ("private.txt", b"secret", "text/plain")},
    )
    doc_id = upload_resp.json()["id"]

    # Unauthenticated
    assert client.get("/documents").status_code == 401
    assert client.get(f"/documents/{doc_id}").status_code == 401
    assert client.get(f"/documents/{doc_id}/download").status_code == 401

    # Bob has no permission
    assert client.get(f"/documents/{doc_id}", headers=_auth_headers(bob_token)).status_code == 403
    assert client.get(f"/documents/{doc_id}/download", headers=_auth_headers(bob_token)).status_code == 403
    assert (
        client.patch(
            f"/documents/{doc_id}",
            headers=_auth_headers(bob_token),
            json={"original_filename": "hijacked.txt"},
        ).status_code
        == 403
    )
    assert client.delete(f"/documents/{doc_id}", headers=_auth_headers(bob_token)).status_code == 403


def test_sharing_view_edit_and_revocation_workflow(client: TestClient) -> None:
    """Sharing enforces view vs edit permissions and immediate revocation."""
    alice_token, _ = _create_user_and_token(client, "alice", "alice@example.com")
    bob_token, bob = _create_user_and_token(client, "bob", "bob@example.com")

    upload_resp = client.post(
        "/documents",
        headers=_auth_headers(alice_token),
        files={"file": ("contract.txt", b"v1 content", "text/plain")},
    )
    doc_id = upload_resp.json()["id"]

    # Cannot share with self or nonexistent user
    assert (
        client.post(
            f"/documents/{doc_id}/permissions",
            headers=_auth_headers(alice_token),
            json={"recipient": "alice@example.com", "permission": "view"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            f"/documents/{doc_id}/permissions",
            headers=_auth_headers(alice_token),
            json={"recipient": "ghost@example.com", "permission": "view"},
        ).status_code
        == 404
    )

    # Share with Bob as 'view'
    share_resp = client.post(
        f"/documents/{doc_id}/permissions",
        headers=_auth_headers(alice_token),
        json={"recipient": "bob@example.com", "permission": "view"},
    )
    assert share_resp.status_code == 201
    assert share_resp.json()["permission"] == "view"

    # Duplicate share rejected
    assert (
        client.post(
            f"/documents/{doc_id}/permissions",
            headers=_auth_headers(alice_token),
            json={"recipient": "bob", "permission": "edit"},
        ).status_code
        == 409
    )

    # Bob sees it in /documents/shared and can view/download, but NOT edit/delete/share
    shared_list = client.get("/documents/shared", headers=_auth_headers(bob_token))
    assert shared_list.status_code == 200
    assert shared_list.json()["total"] == 1
    assert shared_list.json()["items"][0]["access_level"] == "view"

    assert client.get(f"/documents/{doc_id}", headers=_auth_headers(bob_token)).status_code == 200
    assert client.get(f"/documents/{doc_id}/download", headers=_auth_headers(bob_token)).content == b"v1 content"
    assert (
        client.patch(
            f"/documents/{doc_id}",
            headers=_auth_headers(bob_token),
            json={"original_filename": "renamed.txt"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"/documents/{doc_id}/content",
            headers=_auth_headers(bob_token),
            files={"file": ("contract.txt", b"v2 content", "text/plain")},
        ).status_code
        == 403
    )
    assert client.get(f"/documents/{doc_id}/permissions", headers=_auth_headers(bob_token)).status_code == 403

    # Alice upgrades Bob to 'edit'
    upgrade_resp = client.patch(
        f"/documents/{doc_id}/permissions/{bob['id']}",
        headers=_auth_headers(alice_token),
        json={"permission": "edit"},
    )
    assert upgrade_resp.status_code == 200
    assert upgrade_resp.json()["permission"] == "edit"

    # Recipient's Shared Documents list and metadata immediately reflect 'edit'
    shared_after_upgrade = client.get("/documents/shared", headers=_auth_headers(bob_token))
    assert shared_after_upgrade.status_code == 200
    assert shared_after_upgrade.json()["items"][0]["access_level"] == "edit"
    meta_after_upgrade = client.get(f"/documents/{doc_id}", headers=_auth_headers(bob_token))
    assert meta_after_upgrade.status_code == 200
    assert meta_after_upgrade.json()["access_level"] == "edit"

    # Non-owner (even with edit permission) cannot modify or revoke permissions
    assert (
        client.patch(
            f"/documents/{doc_id}/permissions/{bob['id']}",
            headers=_auth_headers(bob_token),
            json={"permission": "view"},
        ).status_code
        == 403
    )

    # Bob can now rename and replace content, but still cannot delete or manage permissions
    rename_resp = client.patch(
        f"/documents/{doc_id}",
        headers=_auth_headers(bob_token),
        json={"original_filename": "contract-v2.txt"},
    )
    assert rename_resp.status_code == 200
    assert rename_resp.json()["original_filename"] == "contract-v2.txt"

    replace_resp = client.put(
        f"/documents/{doc_id}/content",
        headers=_auth_headers(bob_token),
        files={"file": ("contract-v2.txt", b"v2 content", "text/plain")},
    )
    assert replace_resp.status_code == 200
    assert client.get(f"/documents/{doc_id}/download", headers=_auth_headers(alice_token)).content == b"v2 content"
    assert client.delete(f"/documents/{doc_id}", headers=_auth_headers(bob_token)).status_code == 403

    # Alice downgrades Bob back to 'view' -> Shared Documents & metadata immediately reflect 'view'
    downgrade_resp = client.patch(
        f"/documents/{doc_id}/permissions/{bob['id']}",
        headers=_auth_headers(alice_token),
        json={"permission": "view"},
    )
    assert downgrade_resp.status_code == 200
    assert (
        client.get("/documents/shared", headers=_auth_headers(bob_token))
        .json()["items"][0]["access_level"]
        == "view"
    )
    assert (
        client.patch(
            f"/documents/{doc_id}",
            headers=_auth_headers(bob_token),
            json={"original_filename": "blocked-after-downgrade.txt"},
        ).status_code
        == 403
    )

    # Alice revokes Bob's permission
    revoke_resp = client.delete(
        f"/documents/{doc_id}/permissions/{bob['id']}",
        headers=_auth_headers(alice_token),
    )
    assert revoke_resp.status_code == 200

    assert client.get(f"/documents/{doc_id}", headers=_auth_headers(bob_token)).status_code == 403
    assert client.get(f"/documents/{doc_id}/download", headers=_auth_headers(bob_token)).status_code == 403
    assert client.get("/documents/shared", headers=_auth_headers(bob_token)).json()["total"] == 0


def test_owner_delete_removes_record_and_file(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """Owner deletion removes database row and physical file from private storage."""
    alice_token, _ = _create_user_and_token(client, "alice", "alice@example.com")
    upload_resp = client.post(
        "/documents",
        headers=_auth_headers(alice_token),
        files={"file": ("temp.txt", b"delete me", "text/plain")},
    )
    doc_id = upload_resp.json()["id"]
    storage_dir = tmp_path / "private_storage"
    assert len(list(storage_dir.iterdir())) == 1

    del_resp = client.delete(f"/documents/{doc_id}", headers=_auth_headers(alice_token))
    assert del_resp.status_code == 200
    assert list(storage_dir.iterdir()) == []
    assert db_session.scalar(select(Document).where(Document.id == uuid.UUID(doc_id))) is None
    assert client.get(f"/documents/{doc_id}", headers=_auth_headers(alice_token)).status_code == 404


def test_duplicate_file_detection_owner_scoped(
    client: TestClient,
    tmp_path: Path,
) -> None:
    """Duplicate detection uses SHA-256 scoped to owner without leaking other users' files."""
    alice_token, _ = _create_user_and_token(client, "alice", "alice@example.com")
    bob_token, _ = _create_user_and_token(client, "bob", "bob@example.com")

    payload = b"identical-trustvault-content"
    payload_hash = sha256(payload).hexdigest()

    # Before upload, no duplicates exist
    initial_check = client.post(
        "/documents/duplicate-check",
        headers=_auth_headers(alice_token),
        json={"file_hash": payload_hash, "file_size": len(payload)},
    )
    assert initial_check.status_code == 200
    assert initial_check.json() == {"is_duplicate": False, "duplicates": []}

    # Alice uploads original.txt
    up_resp = client.post(
        "/documents",
        headers=_auth_headers(alice_token),
        files={"file": ("original.txt", payload, "text/plain")},
    )
    assert up_resp.status_code == 201

    # Alice sees her duplicate match without internal paths exposed
    alice_check = client.post(
        "/documents/duplicate-check",
        headers=_auth_headers(alice_token),
        json={"file_hash": payload_hash, "file_size": len(payload)},
    )
    assert alice_check.status_code == 200
    check_data = alice_check.json()
    assert check_data["is_duplicate"] is True
    assert len(check_data["duplicates"]) == 1
    assert check_data["duplicates"][0]["original_filename"] == "original.txt"
    assert "file_path" not in check_data["duplicates"][0]
    assert "stored_filename" not in check_data["duplicates"][0]

    # Bob checking the same hash MUST NOT see Alice's document
    bob_check = client.post(
        "/documents/duplicate-check",
        headers=_auth_headers(bob_token),
        json={"file_hash": payload_hash, "file_size": len(payload)},
    )
    assert bob_check.status_code == 200
    assert bob_check.json() == {"is_duplicate": False, "duplicates": []}

    # Strict upload (allow_duplicate=false) rejects duplicate copy cleanly with 409
    storage_dir = tmp_path / "private_storage"
    assert len(list(storage_dir.iterdir())) == 1
    rejected_copy = client.post(
        "/documents?allow_duplicate=false",
        headers=_auth_headers(alice_token),
        files={"file": ("renamed-copy.txt", payload, "text/plain")},
    )
    assert rejected_copy.status_code == 409
    assert len(list(storage_dir.iterdir())) == 1

    # Explicit copy upload (allow_duplicate=true) succeeds
    allowed_copy = client.post(
        "/documents?allow_duplicate=true",
        headers=_auth_headers(alice_token),
        files={"file": ("renamed-copy.txt", payload, "text/plain")},
    )
    assert allowed_copy.status_code == 201
    assert len(list(storage_dir.iterdir())) == 2


def test_persistent_sha256_replace_duplicate_check_and_legacy_fallback(
    client: TestClient,
    db_session: Session,
) -> None:
    """Persisted SHA-256 supports fast duplicate checks, legacy NULL fallback, and owner replace."""
    alice_token, _ = _create_user_and_token(client, "alice", "alice@example.com")
    bob_token, _ = _create_user_and_token(client, "bob", "bob@example.com")

    content_a = b"alpha-secret-content"
    content_b = b"bravo-unique-content"

    doc_a = client.post(
        "/documents",
        headers=_auth_headers(alice_token),
        files={"file": ("doc-a.txt", content_a, "text/plain")},
    ).json()
    doc_b = client.post(
        "/documents",
        headers=_auth_headers(alice_token),
        files={"file": ("doc-b.txt", content_b, "text/plain")},
    ).json()

    db_doc_a = db_session.get(Document, uuid.UUID(doc_a["id"]))
    assert db_doc_a is not None
    assert db_doc_a.file_sha256 == sha256(content_a).hexdigest()

    # Simulate pre-migration legacy row where file_sha256 is NULL -> still detected.
    db_doc_a.file_sha256 = None
    db_session.commit()

    legacy_check = client.post(
        "/documents/duplicate-check",
        headers=_auth_headers(alice_token),
        json={"file_hash": sha256(content_a).hexdigest(), "file_size": len(content_a)},
    )
    assert legacy_check.status_code == 200
    assert legacy_check.json()["is_duplicate"] is True

    # Owner replacing doc-b with doc-a content while allow_duplicate=false is rejected.
    replace_conflict = client.put(
        f"/documents/{doc_b['id']}/content?allow_duplicate=false",
        headers=_auth_headers(alice_token),
        files={"file": ("doc-b.txt", content_a, "text/plain")},
    )
    assert replace_conflict.status_code == 409

    # Replacing with allow_duplicate=true succeeds and updates file_sha256.
    replace_ok = client.put(
        f"/documents/{doc_b['id']}/content?allow_duplicate=true",
        headers=_auth_headers(alice_token),
        files={"file": ("doc-b.txt", content_a, "text/plain")},
    )
    assert replace_ok.status_code == 200
    db_session.expire_all()
    db_doc_b = db_session.get(Document, uuid.UUID(doc_b["id"]))
    assert db_doc_b is not None and db_doc_b.file_sha256 == sha256(content_a).hexdigest()

    # Shared collaborator with edit permission must NOT hit owner duplicate leak.
    assert (
        client.post(
            f"/documents/{doc_b['id']}/permissions",
            headers=_auth_headers(alice_token),
            json={"recipient": "bob", "permission": "edit"},
        ).status_code
        == 201
    )
    bob_replace = client.put(
        f"/documents/{doc_b['id']}/content?allow_duplicate=false",
        headers=_auth_headers(bob_token),
        files={"file": ("bob-edit.txt", content_a, "text/plain")},
    )
    assert bob_replace.status_code == 200


def test_security_headers_and_oversized_payload_guard(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Responses include security headers and early Content-Length capping returns 413."""
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers.get("x-content-type-options") == "nosniff"
    assert health.headers.get("x-frame-options") == "DENY"
    assert health.headers.get("referrer-policy") == "strict-origin-when-cross-origin"

    oversized_json = client.post(
        "/auth/login",
        headers={"Content-Length": str(2 * 1024 * 1024), "Content-Type": "application/json"},
        content=b"{}",
    )
    assert oversized_json.status_code == 413
