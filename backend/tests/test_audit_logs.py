"""Automated tests for TrustVault security audit logging and authorization."""

from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
import uuid

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
import jwt
import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.audit_log import AuditLog
from app.models.document import Document
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.security.tokens import hash_refresh_token
from app.services.audit_service import sanitize_audit_details


def _register_and_login(
    client: TestClient,
    username: str,
    email: str,
    password: str = "StrongPass123!",
) -> tuple[str, dict]:
    reg = client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert reg.status_code == 201
    user_data = reg.json()

    login = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200
    return login.json()["access_token"], user_data


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_all_auth_and_document_events_are_logged_safely(
    client: TestClient,
    db_session: Session,
) -> None:
    """All required auth and document lifecycle events are recorded without secrets."""
    alice_token, _ = _register_and_login(client, "alice", "alice@example.com")
    bob_token, bob = _register_and_login(client, "bob", "bob@example.com")

    # Failed login for Alice + unknown email
    assert (
        client.post(
            "/auth/login",
            json={"email": "alice@example.com", "password": "WrongPassword999!"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/auth/login",
            json={"email": "unknown@example.com", "password": "WrongPassword999!"},
        ).status_code
        == 401
    )

    # Upload
    up_resp = client.post(
        "/documents",
        headers=_auth(alice_token),
        files={"file": ("audit-report.txt", b"initial data", "text/plain")},
    )
    assert up_resp.status_code == 201
    doc_id = up_resp.json()["id"]

    # Download
    assert (
        client.get(f"/documents/{doc_id}/download", headers=_auth(alice_token)).status_code
        == 200
    )

    # Rename
    assert (
        client.patch(
            f"/documents/{doc_id}",
            headers=_auth(alice_token),
            json={"original_filename": "audit-report-v2.txt"},
        ).status_code
        == 200
    )

    # Replace content
    assert (
        client.put(
            f"/documents/{doc_id}/content",
            headers=_auth(alice_token),
            files={"file": ("audit-report-v2.txt", b"updated data", "text/plain")},
        ).status_code
        == 200
    )

    # Share, permission update, permission revoke
    assert (
        client.post(
            f"/documents/{doc_id}/permissions",
            headers=_auth(alice_token),
            json={"recipient": "bob", "permission": "view"},
        ).status_code
        == 201
    )
    assert (
        client.patch(
            f"/documents/{doc_id}/permissions/{bob['id']}",
            headers=_auth(alice_token),
            json={"permission": "edit"},
        ).status_code
        == 200
    )
    assert (
        client.delete(
            f"/documents/{doc_id}/permissions/{bob['id']}",
            headers=_auth(alice_token),
        ).status_code
        == 200
    )

    # Delete document (audit history must persist afterward)
    assert client.delete(f"/documents/{doc_id}", headers=_auth(alice_token)).status_code == 200

    # Logout Bob using current cookies
    csrf_cookie = client.cookies.get("csrf_token")
    assert csrf_cookie is not None
    assert (
        client.post("/auth/logout", headers={"X-CSRF-Token": csrf_cookie}).status_code
        == 200
    )

    # Verify Alice sees all her events + failed login on her account, and preserves
    # uploaded/deleted document history after document deletion.
    alice_logs_resp = client.get("/audit-logs?page=1&page_size=50", headers=_auth(alice_token))
    assert alice_logs_resp.status_code == 200
    alice_items = alice_logs_resp.json()["items"]
    alice_actions = {(item["action"], item["status"]) for item in alice_items}

    assert ("login_success", "success") in alice_actions
    assert ("login_failed", "failure") in alice_actions
    assert ("document_upload", "success") in alice_actions
    assert ("document_download", "success") in alice_actions
    assert ("document_rename", "success") in alice_actions
    assert ("document_replace", "success") in alice_actions
    assert ("document_share", "success") in alice_actions
    assert ("permission_update", "success") in alice_actions
    assert ("permission_revoke", "success") in alice_actions
    assert ("document_delete", "success") in alice_actions

    # Bob sees his login_success and logout
    bob_logs_resp = client.get("/audit-logs?page=1&page_size=50", headers=_auth(bob_token))
    assert bob_logs_resp.status_code == 200
    bob_actions = {(item["action"], item["status"]) for item in bob_logs_resp.json()["items"]}
    assert ("login_success", "success") in bob_actions
    assert ("logout", "success") in bob_actions

    # Confirm no secrets, passwords, tokens, or file paths exist anywhere in audit logs.
    all_db_logs = db_session.scalars(select(AuditLog)).all()
    serialized = str([log.details for log in all_db_logs])
    assert "StrongPass123!" not in serialized
    assert "WrongPassword999!" not in serialized
    assert "private_storage" not in serialized
    assert "file_path" not in serialized
    assert "stored_filename" not in serialized
    assert alice_token not in serialized

    # Unknown-email login_failed exists in DB with actor_user_id=None, not exposed to users
    unknown_fail = [
        log for log in all_db_logs if log.action == "login_failed" and log.actor_user_id is None
    ]
    assert len(unknown_fail) == 1
    assert all(item["actor_user_id"] is not None for item in alice_items)
    assert all(item["actor_user_id"] is not None for item in bob_logs_resp.json()["items"])


def test_failed_security_attempts_and_cross_user_privacy(client: TestClient) -> None:
    """Failed unauthorized downloads, post-revocation access, and edit violations are logged without leaking other users' private filenames."""
    alice_token, _ = _register_and_login(client, "alice", "alice@example.com")
    bob_token, bob = _register_and_login(client, "bob", "bob@example.com")
    charlie_token, _ = _register_and_login(client, "charlie", "charlie@example.com")

    up_resp = client.post(
        "/documents",
        headers=_auth(alice_token),
        files={"file": ("top-secret-acquisition.txt", b"confidential", "text/plain")},
    )
    doc_id = up_resp.json()["id"]

    # 1. Charlie tries unauthorized download -> 403 logged
    assert (
        client.get(
            f"/documents/{doc_id}/download",
            headers=_auth(charlie_token),
        ).status_code
        == 403
    )

    # 2. Alice shares view-only with Bob; Bob tries rename & replace -> 403 logged
    assert (
        client.post(
            f"/documents/{doc_id}/permissions",
            headers=_auth(alice_token),
            json={"recipient": "bob", "permission": "view"},
        ).status_code
        == 201
    )
    assert (
        client.patch(
            f"/documents/{doc_id}",
            headers=_auth(bob_token),
            json={"original_filename": "hijacked.txt"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"/documents/{doc_id}/content",
            headers=_auth(bob_token),
            files={"file": ("hijacked.txt", b"overwrite", "text/plain")},
        ).status_code
        == 403
    )

    # 3. Alice revokes Bob's permission; Bob tries metadata & download -> 403 logged
    assert (
        client.delete(
            f"/documents/{doc_id}/permissions/{bob['id']}",
            headers=_auth(alice_token),
        ).status_code
        == 200
    )
    assert client.get(f"/documents/{doc_id}", headers=_auth(bob_token)).status_code == 403
    assert (
        client.get(f"/documents/{doc_id}/download", headers=_auth(bob_token)).status_code
        == 403
    )

    # Charlie sees his own failure, MUST NOT see Alice's filename, owner UUID, or Bob's/Alice's logs
    charlie_logs = client.get("/audit-logs?page=1&page_size=50", headers=_auth(charlie_token)).json()["items"]
    charlie_dl_fails = [
        item for item in charlie_logs if item["action"] == "document_download" and item["status"] == "failure"
    ]
    assert len(charlie_dl_fails) == 1
    assert charlie_dl_fails[0]["document_filename"] is None
    assert charlie_dl_fails[0]["document_owner_id"] is None
    assert "top-secret-acquisition.txt" not in str(charlie_logs)
    assert all(item["actor_username"] == "charlie" for item in charlie_logs)

    # Unauthorized document_id filtering only returns Charlie's own failed probe (never Alice/Bob events)
    charlie_filtered = client.get(
        f"/audit-logs?document_id={doc_id}&page=1&page_size=50",
        headers=_auth(charlie_token),
    )
    assert charlie_filtered.status_code == 200
    filtered_items = charlie_filtered.json()["items"]
    assert len(filtered_items) == 1
    assert filtered_items[0]["actor_username"] == "charlie"
    assert filtered_items[0]["document_filename"] is None
    assert filtered_items[0]["document_owner_id"] is None

    # Alice (owner) sees Charlie's and Bob's unauthorized attempts on her document WITH filename
    alice_logs = client.get("/audit-logs?page=1&page_size=50", headers=_auth(alice_token)).json()["items"]
    failed_on_alice_doc = [
        (item["actor_username"], item["action"], item["status"], item["document_filename"])
        for item in alice_logs
        if item["status"] == "failure"
    ]
    assert ("charlie", "document_download", "failure", "top-secret-acquisition.txt") in failed_on_alice_doc
    assert ("bob", "document_rename", "failure", "top-secret-acquisition.txt") in failed_on_alice_doc
    assert ("bob", "document_replace", "failure", "top-secret-acquisition.txt") in failed_on_alice_doc
    assert ("bob", "document_access", "failure", "top-secret-acquisition.txt") in failed_on_alice_doc
    assert ("bob", "document_download", "failure", "top-secret-acquisition.txt") in failed_on_alice_doc


def test_audit_logs_are_append_only_and_support_filtering(
    client: TestClient,
    db_session: Session,
) -> None:
    """Audit logs cannot be modified/deleted via API or ORM, and support pagination & filtering."""
    alice_token, _ = _register_and_login(client, "alice", "alice@example.com")
    assert (
        client.post(
            "/auth/login",
            json={"email": "alice@example.com", "password": "WrongPassword999!"},
        ).status_code
        == 401
    )

    # Unauthenticated access rejected
    assert client.get("/audit-logs").status_code == 401

    # No API mutation methods exist
    assert client.post("/audit-logs", headers=_auth(alice_token), json={}).status_code == 405
    assert client.put("/audit-logs", headers=_auth(alice_token), json={}).status_code == 405
    assert client.patch("/audit-logs", headers=_auth(alice_token), json={}).status_code == 405
    assert client.delete("/audit-logs", headers=_auth(alice_token)).status_code == 405

    # Filtering & pagination
    failures = client.get("/audit-logs?status=failure", headers=_auth(alice_token))
    assert failures.status_code == 200
    assert failures.json()["total"] == 1
    assert failures.json()["items"][0]["action"] == "login_failed"

    logins = client.get("/audit-logs?action=login_success&page=1&page_size=1", headers=_auth(alice_token))
    assert logins.status_code == 200
    assert logins.json()["total"] == 1
    assert len(logins.json()["items"]) == 1

    # ORM-level append-only check
    entry = db_session.scalar(select(AuditLog))
    assert entry is not None

    entry.status = "modified"
    with pytest.raises(RuntimeError, match="append-only"):
        db_session.commit()
    db_session.rollback()

    db_session.delete(entry)
    with pytest.raises(RuntimeError, match="append-only"):
        db_session.commit()
    db_session.rollback()


def test_historical_filename_privacy_after_permission_revocation(client: TestClient) -> None:
    """Revoked users do not see later owner renames on historical audit entries."""
    alice_token, _ = _register_and_login(client, "alice", "alice@example.com")
    bob_token, bob = _register_and_login(client, "bob", "bob@example.com")

    up_resp = client.post(
        "/documents",
        headers=_auth(alice_token),
        files={"file": ("public-draft.txt", b"draft", "text/plain")},
    )
    doc_id = up_resp.json()["id"]

    assert (
        client.post(
            f"/documents/{doc_id}/permissions",
            headers=_auth(alice_token),
            json={"recipient": "bob", "permission": "view"},
        ).status_code
        == 201
    )
    assert client.get(f"/documents/{doc_id}/download", headers=_auth(bob_token)).status_code == 200

    # Alice revokes Bob and renames the document to a sensitive name.
    assert (
        client.delete(
            f"/documents/{doc_id}/permissions/{bob['id']}",
            headers=_auth(alice_token),
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/documents/{doc_id}",
            headers=_auth(alice_token),
            json={"original_filename": "confidential-acquisition.txt"},
        ).status_code
        == 200
    )

    bob_logs = client.get("/audit-logs?action=document_download", headers=_auth(bob_token)).json()["items"]
    assert len(bob_logs) == 1
    assert bob_logs[0]["document_filename"] == "public-draft.txt"
    assert "confidential-acquisition.txt" not in str(bob_logs)

    alice_downloads = client.get(
        "/audit-logs?action=document_download", headers=_auth(alice_token)
    ).json()["items"]
    assert alice_downloads[0]["document_filename"] == "confidential-acquisition.txt"


def test_failed_upload_and_failed_replacement_are_logged(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Disallowed/oversized uploads and invalid content replacements log failure events."""
    alice_token, _ = _register_and_login(client, "alice", "alice@example.com")

    assert (
        client.post(
            "/documents",
            headers=_auth(alice_token),
            files={"file": ("malware.exe", b"MZ\x90\x00", "application/octet-stream")},
        ).status_code
        == 415
    )

    monkeypatch.setenv("MAX_UPLOAD_SIZE_BYTES", "10")
    get_settings.cache_clear()
    assert (
        client.post(
            "/documents",
            headers=_auth(alice_token),
            files={"file": ("too-large.txt", b"0123456789ABCDEF", "text/plain")},
        ).status_code
        == 413
    )

    monkeypatch.setenv("MAX_UPLOAD_SIZE_BYTES", "10485760")
    get_settings.cache_clear()
    up_resp = client.post(
        "/documents",
        headers=_auth(alice_token),
        files={"file": ("valid.txt", b"hello", "text/plain")},
    )
    assert up_resp.status_code == 201
    doc_id = up_resp.json()["id"]

    assert (
        client.put(
            f"/documents/{doc_id}/content",
            headers=_auth(alice_token),
            files={"file": ("bad.html", b"<script>alert(1)</script>", "text/html")},
        ).status_code
        == 415
    )

    upload_failures = client.get(
        "/audit-logs?action=document_upload&status=failure",
        headers=_auth(alice_token),
    ).json()["items"]
    assert len(upload_failures) == 2
    assert {item["details"]["reason"] for item in upload_failures} == {
        "unsupported_file_type",
        "file_too_large",
    }

    replace_failures = client.get(
        "/audit-logs?action=document_replace&status=failure",
        headers=_auth(alice_token),
    ).json()["items"]
    assert len(replace_failures) == 1
    assert replace_failures[0]["details"]["reason"] == "unsupported_file_type"


def test_user_deletion_preserves_audit_history(
    client: TestClient,
    db_session: Session,
) -> None:
    """Deleting a user sets actor_user_id to NULL while preserving audit logs."""
    alice_token, _ = _register_and_login(client, "alice", "alice@example.com")
    bob_token, bob = _register_and_login(client, "bob", "bob@example.com")

    up_resp = client.post(
        "/documents",
        headers=_auth(alice_token),
        files={"file": ("shared.txt", b"data", "text/plain")},
    )
    doc_id = up_resp.json()["id"]
    assert (
        client.post(
            f"/documents/{doc_id}/permissions",
            headers=_auth(alice_token),
            json={"recipient": "bob", "permission": "view"},
        ).status_code
        == 201
    )
    assert client.get(f"/documents/{doc_id}/download", headers=_auth(bob_token)).status_code == 200

    bob_user = db_session.get(User, uuid.UUID(bob["id"]))
    assert bob_user is not None
    db_session.delete(bob_user)
    db_session.commit()

    alice_downloads = client.get(
        "/audit-logs?action=document_download", headers=_auth(alice_token)
    ).json()["items"]
    assert len(alice_downloads) == 1
    assert alice_downloads[0]["actor_user_id"] is None
    assert alice_downloads[0]["actor_username"] is None
    assert alice_downloads[0]["document_filename"] == "shared.txt"


def test_refresh_token_reuse_detection_is_audited_and_repeated_logout_deduplicated(
    client: TestClient,
    db_session: Session,
) -> None:
    """Refresh reuse logs a security failure without tokens; repeated logout logs once."""
    alice_token, alice = _register_and_login(client, "alice", "alice@example.com")
    first_refresh = client.cookies.get("refresh_token")
    first_csrf = client.cookies.get("csrf_token")
    assert first_refresh and first_csrf

    # Rotate once -> first_refresh becomes revoked
    rotate_resp = client.post(
        "/auth/refresh",
        headers={"X-CSRF-Token": first_csrf},
    )
    assert rotate_resp.status_code == 200
    second_csrf = rotate_resp.cookies.get("csrf_token")
    assert second_csrf

    # Replay first_refresh -> triggers reuse detection + audit log
    client.cookies.clear()
    client.cookies.set("refresh_token", first_refresh, domain="testserver.local", path="/auth")
    client.cookies.set("csrf_token", second_csrf, domain="testserver.local", path="/")
    assert (
        client.post("/auth/refresh", headers={"X-CSRF-Token": second_csrf}).status_code
        == 401
    )

    reuse_logs = client.get(
        "/audit-logs?action=refresh_token_reuse_detected",
        headers=_auth(alice_token),
    ).json()["items"]
    assert len(reuse_logs) == 1
    assert reuse_logs[0]["status"] == "failure"
    assert reuse_logs[0]["actor_user_id"] == alice["id"]
    assert first_refresh not in str(reuse_logs)

    # Repeated logout with an already-revoked refresh token must not log duplicate logout events
    _, bob = _register_and_login(client, "bob", "bob@example.com")
    bob_refresh = client.cookies.get("refresh_token")
    bob_csrf = client.cookies.get("csrf_token")
    assert bob_refresh and bob_csrf

    assert client.post("/auth/logout", headers={"X-CSRF-Token": bob_csrf}).status_code == 200
    client.cookies.clear()
    client.cookies.set("refresh_token", bob_refresh, domain="testserver.local", path="/auth")
    client.cookies.set("csrf_token", bob_csrf, domain="testserver.local", path="/")
    assert client.post("/auth/logout", headers={"X-CSRF-Token": bob_csrf}).status_code == 200

    bob_logout_rows = db_session.scalars(
        select(AuditLog).where(
            AuditLog.action == "logout",
            AuditLog.actor_user_id == uuid.UUID(bob["id"]),
        )
    ).all()
    assert len(bob_logout_rows) == 1


def test_recursive_metadata_sanitization() -> None:
    """Nested dicts/lists and substring-matched sensitive keys are stripped cleanly."""
    raw = {
        "User_Password": "Password123!",
        "raw_token": "abc",
        "jwtPayload": "xyz",
        "csrfHeader": "123",
        "internal_file_path": "/srv/vault/x.pdf",
        "stored_filename_bak": "uuid.pdf",
        "content": "secret file body",
        "content_type": "application/pdf",
        "nested": {
            "auth_secret_value": "topsecret",
            "Authorization": "Bearer 123",
            "filename": "report.pdf",
        },
        "events": [
            {"my_cookie": "sess=1", "action": "ok"},
            {"database_url": "postgresql://u:p@h/db", "size": 42},
        ],
    }

    sanitized = sanitize_audit_details(raw)
    assert sanitized == {
        "content_type": "application/pdf",
        "nested": {"filename": "report.pdf"},
        "events": [{"action": "ok"}, {"size": 42}],
    }


def test_document_deletion_and_audit_transaction_consistency(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Document deletion sets prior audit document_id to NULL and rolls back if audit fails."""
    alice_token, _ = _register_and_login(client, "alice", "alice@example.com")
    up_resp = client.post(
        "/documents",
        headers=_auth(alice_token),
        files={"file": ("atomic.txt", b"important", "text/plain")},
    )
    doc_id = up_resp.json()["id"]
    assert client.get(f"/documents/{doc_id}/download", headers=_auth(alice_token)).status_code == 200

    # Simulate failure when staging document_delete audit log: document must NOT be deleted.
    def _boom(*_args, **_kwargs):
        raise RuntimeError("Simulated audit insert failure")

    monkeypatch.setattr("app.services.document_service.stage_audit_event", _boom)
    with pytest.raises(RuntimeError, match="Simulated audit insert failure"):
        client.delete(f"/documents/{doc_id}", headers=_auth(alice_token))

    monkeypatch.undo()
    doc_uuid = uuid.UUID(doc_id)
    assert db_session.get(Document, doc_uuid) is not None

    # Now delete normally: prior logs get document_id=NULL via ON DELETE SET NULL,
    # and document_delete is persisted atomically.
    assert client.delete(f"/documents/{doc_id}", headers=_auth(alice_token)).status_code == 200
    db_session.expire_all()
    assert db_session.get(Document, doc_uuid) is None

    doc_logs = db_session.scalars(
        select(AuditLog).where(
            AuditLog.action.in_(["document_upload", "document_download", "document_delete"])
        )
    ).all()
    assert len(doc_logs) == 3
    assert all(log.document_id is None for log in doc_logs)


def test_audit_immutability_migration_chain_and_ddl(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify dd17e3653867 chains onto 452d777a5ce6 and generates valid trigger DDL."""
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+pg8000://test_user:test_pass@localhost:5432/trustvault_test",
    )
    get_settings.cache_clear()

    backend_dir = Path(__file__).resolve().parents[1]
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    script = ScriptDirectory.from_config(alembic_cfg)
    assert script.get_heads() == ["9b40ea8efff6"]

    latest_rev = script.get_revision("9b40ea8efff6")
    assert latest_rev is not None
    assert latest_rev.down_revision == "20c169702f48"

    reset_rev = script.get_revision("20c169702f48")
    assert reset_rev is not None
    assert reset_rev.down_revision == "dd17e3653867"

    trigger_rev = script.get_revision("dd17e3653867")
    assert trigger_rev is not None
    assert trigger_rev.down_revision == "452d777a5ce6"

    prev_rev = script.get_revision("452d777a5ce6")
    assert prev_rev is not None
    assert prev_rev.down_revision == "27266939234f"

    try:
        command.upgrade(alembic_cfg, "452d777a5ce6:dd17e3653867", sql=True)
        upgrade_sql = capsys.readouterr().out
        assert "CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()" in upgrade_sql
        assert "CREATE TRIGGER trg_audit_logs_append_only" in upgrade_sql
        assert "BEFORE UPDATE OR DELETE ON audit_logs" in upgrade_sql
        assert "RAISE EXCEPTION" in upgrade_sql

        command.downgrade(alembic_cfg, "dd17e3653867:452d777a5ce6", sql=True)
        downgrade_sql = capsys.readouterr().out
        assert "DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs" in downgrade_sql
        assert "DROP FUNCTION IF EXISTS prevent_audit_logs_mutation()" in downgrade_sql

        command.upgrade(alembic_cfg, "20c169702f48:9b40ea8efff6", sql=True)
        truncate_upgrade_sql = capsys.readouterr().out
        assert "CREATE OR REPLACE FUNCTION prevent_audit_logs_truncate()" in truncate_upgrade_sql
        assert "CREATE TRIGGER trg_audit_logs_prevent_truncate" in truncate_upgrade_sql
        assert "BEFORE TRUNCATE ON audit_logs" in truncate_upgrade_sql

        command.downgrade(alembic_cfg, "9b40ea8efff6:20c169702f48", sql=True)
        truncate_downgrade_sql = capsys.readouterr().out
        assert "DROP TRIGGER IF EXISTS trg_audit_logs_prevent_truncate ON audit_logs" in truncate_downgrade_sql
        assert "DROP FUNCTION IF EXISTS prevent_audit_logs_truncate()" in truncate_downgrade_sql
    finally:
        get_settings.cache_clear()


def test_database_level_trigger_blocks_core_update_and_delete_while_allowing_insert_and_set_null(
    client: TestClient,
    db_session: Session,
) -> None:
    """Simulate DB-level trigger on SQLite to verify Core UPDATE/DELETE rejection and ON DELETE SET NULL."""
    db_session.execute(
        text(
            """
            CREATE TRIGGER trg_sqlite_audit_no_delete
            BEFORE DELETE ON audit_logs
            BEGIN
                SELECT RAISE(ABORT, 'audit_logs is append-only: DELETE operations are not permitted');
            END;
            """
        )
    )
    db_session.execute(
        text(
            """
            CREATE TRIGGER trg_sqlite_audit_no_update
            BEFORE UPDATE ON audit_logs
            BEGIN
                SELECT CASE
                    WHEN NOT (
                        NEW.id IS OLD.id
                        AND NEW.action IS OLD.action
                        AND NEW.status IS OLD.status
                        AND NEW.details IS OLD.details
                        AND NEW.created_at IS OLD.created_at
                        AND (
                            NEW.actor_user_id IS OLD.actor_user_id
                            OR (
                                NEW.actor_user_id IS NULL
                                AND OLD.actor_user_id IS NOT NULL
                                AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.actor_user_id)
                            )
                        )
                        AND (
                            NEW.document_id IS OLD.document_id
                            OR (
                                NEW.document_id IS NULL
                                AND OLD.document_id IS NOT NULL
                                AND NOT EXISTS (SELECT 1 FROM documents WHERE id = OLD.document_id)
                            )
                        )
                        AND (
                            NEW.document_owner_id IS OLD.document_owner_id
                            OR (
                                NEW.document_owner_id IS NULL
                                AND OLD.document_owner_id IS NOT NULL
                                AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.document_owner_id)
                            )
                        )
                        AND (
                            NEW.actor_user_id IS NOT OLD.actor_user_id
                            OR NEW.document_id IS NOT OLD.document_id
                            OR NEW.document_owner_id IS NOT OLD.document_owner_id
                        )
                    )
                    THEN RAISE(ABORT, 'audit_logs is append-only: UPDATE operations are not permitted')
                END;
            END;
            """
        )
    )
    db_session.commit()

    # INSERT works normally through API
    alice_token, _ = _register_and_login(client, "alice", "alice@example.com")
    up_resp = client.post(
        "/documents",
        headers=_auth(alice_token),
        files={"file": ("trigger-test.txt", b"data", "text/plain")},
    )
    assert up_resp.status_code == 201
    doc_id = up_resp.json()["id"]

    # SQLAlchemy Core UPDATE of status (bypasses ORM hooks, hits DB trigger)
    with pytest.raises(DatabaseError, match="append-only"):
        db_session.execute(
            update(AuditLog).where(AuditLog.action == "document_upload").values(status="failure")
        )
    db_session.rollback()

    # SQLAlchemy Core UPDATE setting document_id=NULL while parent Document still exists
    with pytest.raises(DatabaseError, match="append-only"):
        db_session.execute(
            update(AuditLog).where(AuditLog.action == "document_upload").values(document_id=None)
        )
    db_session.rollback()

    # SQLAlchemy Core DELETE (bypasses ORM hooks, hits DB trigger)
    with pytest.raises(DatabaseError, match="append-only"):
        db_session.execute(delete(AuditLog))
    db_session.rollback()

    # Deleting the Document still succeeds cleanly via ON DELETE SET NULL
    del_resp = client.delete(f"/documents/{doc_id}", headers=_auth(alice_token))
    assert del_resp.status_code == 200

    db_session.expire_all()
    logs = db_session.scalars(
        select(AuditLog).where(AuditLog.action.in_(["document_upload", "document_delete"]))
    ).all()
    assert len(logs) == 2
    assert all(log.document_id is None for log in logs)


def test_jwt_failure_audit_logging_and_exclusion_of_expired_or_missing_creds(
    client: TestClient,
    db_session: Session,
) -> None:
    """Invalid/unknown/inactive JWTs log jwt_auth_failed; missing and expired tokens do not."""
    alice_token, alice = _register_and_login(client, "alice", "alice@example.com")
    bob_token, bob = _register_and_login(client, "bob", "bob@example.com")

    # 1. Ordinary unauthenticated / missing credentials requests must NOT generate audit logs.
    assert client.get("/health").status_code == 200
    assert client.get("/auth/me").status_code == 401
    assert client.get("/documents").status_code == 401
    assert (
        db_session.scalars(
            select(AuditLog).where(AuditLog.action == "jwt_auth_failed")
        ).all()
        == []
    )

    # 2. Expired access token must NOT create jwt_auth_failed noise.
    settings = get_settings()
    secret = settings.jwt_secret_key.get_secret_value()
    expired_jwt = jwt.encode(
        {
            "sub": alice["id"],
            "username": "alice",
            "type": "access",
            "iat": datetime.now(timezone.utc) - timedelta(minutes=30),
            "exp": datetime.now(timezone.utc) - timedelta(minutes=15),
        },
        secret,
        algorithm="HS256",
    )
    assert client.get("/auth/me", headers=_auth(expired_jwt)).status_code == 401
    assert (
        db_session.scalars(
            select(AuditLog).where(AuditLog.action == "jwt_auth_failed")
        ).all()
        == []
    )

    # 3. Malformed and bad-signature JWTs log jwt_auth_failed without storing token values.
    bad_sig_jwt = jwt.encode(
        {
            "sub": alice["id"],
            "username": "alice",
            "type": "access",
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
        },
        "wrong-signing-secret-that-is-32-bytes-long",
        algorithm="HS256",
    )
    assert client.get("/auth/me", headers=_auth("not-a-valid-jwt")).status_code == 401
    assert client.get("/documents", headers=_auth(bad_sig_jwt)).status_code == 401

    # 4. Valid signature for unknown user UUID logs user_not_found with actor_user_id=None.
    ghost_jwt = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "username": "ghost",
            "type": "access",
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
        },
        secret,
        algorithm="HS256",
    )
    assert client.get("/auth/me", headers=_auth(ghost_jwt)).status_code == 401

    # 5. Valid token for inactive user logs inactive_user with actor_user_id=user.id.
    bob_user = db_session.get(User, uuid.UUID(bob["id"]))
    assert bob_user is not None
    bob_user.is_active = False
    db_session.commit()
    assert client.get("/auth/me", headers=_auth(bob_token)).status_code == 403

    jwt_failures = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "jwt_auth_failed")
    ).all()
    assert len(jwt_failures) == 4
    reasons = [row.details["reason"] for row in jwt_failures if row.details]
    assert reasons.count("invalid_token") == 2
    assert "user_not_found" in reasons
    assert "inactive_user" in reasons

    inactive_row = next(r for r in jwt_failures if r.details["reason"] == "inactive_user")
    assert inactive_row.actor_user_id == uuid.UUID(bob["id"])
    assert inactive_row.details == {
        "reason": "inactive_user",
        "method": "GET",
        "path": "/auth/me",
    }

    serialized = str([row.details for row in jwt_failures])
    assert "not-a-valid-jwt" not in serialized
    assert bad_sig_jwt not in serialized
    assert ghost_jwt not in serialized
    assert bob_token not in serialized

    # Alice must not see anonymous (actor_user_id=None) or Bob's jwt_auth_failed entries.
    alice_visible = client.get(
        "/audit-logs?action=jwt_auth_failed",
        headers=_auth(alice_token),
    ).json()["items"]
    assert alice_visible == []


def test_csrf_failure_audit_logging(
    client: TestClient,
    db_session: Session,
) -> None:
    """Missing CSRF cookie, missing header, and mismatched token are logged safely."""
    alice_token, alice = _register_and_login(client, "alice", "alice@example.com")
    refresh_cookie = client.cookies.get("refresh_token")
    csrf_cookie = client.cookies.get("csrf_token")
    assert refresh_cookie and csrf_cookie

    # 1. Missing X-CSRF-Token header (with valid refresh cookie -> attributed to Alice).
    assert client.post("/auth/refresh").status_code == 403

    # 2. Mismatched X-CSRF-Token header on /auth/logout (attributed to Alice).
    assert (
        client.post(
            "/auth/logout",
            headers={"X-CSRF-Token": "wrong-csrf-value"},
        ).status_code
        == 403
    )

    # 3. Missing csrf_token cookie without refresh cookie -> actor_user_id=None.
    client.cookies.clear()
    assert (
        client.post(
            "/auth/refresh",
            headers={"X-CSRF-Token": "orphan-header-token"},
        ).status_code
        == 403
    )

    csrf_rows = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "csrf_validation_failed")
    ).all()
    assert len(csrf_rows) == 3

    reasons_by_path = {
        (row.details["reason"], row.details["path"]): row.actor_user_id
        for row in csrf_rows
    }
    assert reasons_by_path[("missing_csrf_header", "/auth/refresh")] == uuid.UUID(alice["id"])
    assert reasons_by_path[("csrf_token_mismatch", "/auth/logout")] == uuid.UUID(alice["id"])
    assert reasons_by_path[("missing_csrf_cookie", "/auth/refresh")] is None

    serialized = str([row.details for row in csrf_rows])
    assert csrf_cookie not in serialized
    assert refresh_cookie not in serialized
    assert "wrong-csrf-value" not in serialized
    assert "orphan-header-token" not in serialized

    # Alice sees only the two CSRF failures linked to her refresh session, not the anonymous one.
    alice_csrf = client.get(
        "/audit-logs?action=csrf_validation_failed",
        headers=_auth(alice_token),
    ).json()["items"]
    assert len(alice_csrf) == 2


def test_refresh_token_failure_audit_logging_and_no_reuse_duplicates(
    client: TestClient,
    db_session: Session,
) -> None:
    """Missing, invalid, and expired refresh tokens log refresh_failed; reuse logs only reuse."""
    alice_token, alice = _register_and_login(client, "alice", "alice@example.com")
    first_refresh = client.cookies.get("refresh_token")
    first_csrf = client.cookies.get("csrf_token")
    assert first_refresh and first_csrf

    # 1. Missing refresh_token cookie (with valid csrf_token cookie + header).
    client.cookies.clear()
    client.cookies.set("csrf_token", first_csrf, domain="testserver.local", path="/")
    assert (
        client.post("/auth/refresh", headers={"X-CSRF-Token": first_csrf}).status_code
        == 401
    )

    # 2. Invalid/unknown refresh_token cookie.
    client.cookies.clear()
    client.cookies.set(
        "refresh_token",
        "nonexistent-refresh-token-value",
        domain="testserver.local",
        path="/auth",
    )
    client.cookies.set("csrf_token", first_csrf, domain="testserver.local", path="/")
    assert (
        client.post("/auth/refresh", headers={"X-CSRF-Token": first_csrf}).status_code
        == 401
    )

    # 3. Expired refresh_token cookie -> attributed to Alice.
    token_row = db_session.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(first_refresh)
        )
    )
    assert token_row is not None
    token_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    db_session.commit()

    client.cookies.clear()
    client.cookies.set("refresh_token", first_refresh, domain="testserver.local", path="/auth")
    client.cookies.set("csrf_token", first_csrf, domain="testserver.local", path="/")
    assert (
        client.post("/auth/refresh", headers={"X-CSRF-Token": first_csrf}).status_code
        == 401
    )

    refresh_failures = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "refresh_failed")
    ).all()
    assert len(refresh_failures) == 3
    assert {row.details["reason"] for row in refresh_failures} == {
        "missing_refresh_cookie",
        "invalid_refresh_token",
        "expired_refresh_token",
    }
    expired_log = next(
        row for row in refresh_failures if row.details["reason"] == "expired_refresh_token"
    )
    assert expired_log.actor_user_id == uuid.UUID(alice["id"])

    serialized = str([row.details for row in refresh_failures])
    assert first_refresh not in serialized
    assert hash_refresh_token(first_refresh) not in serialized
    assert "nonexistent-refresh-token-value" not in serialized

    # Alice only sees her own expired_refresh_token log, not anonymous missing/invalid rows.
    alice_refresh_logs = client.get(
        "/audit-logs?action=refresh_failed",
        headers=_auth(alice_token),
    ).json()["items"]
    assert len(alice_refresh_logs) == 1
    assert alice_refresh_logs[0]["details"]["reason"] == "expired_refresh_token"

    # 4. Revoked-token replay must ONLY emit refresh_token_reuse_detected (not refresh_failed).
    _, _ = _register_and_login(client, "bob", "bob@example.com")
    bob_r1 = client.cookies.get("refresh_token")
    bob_c1 = client.cookies.get("csrf_token")
    assert bob_r1 and bob_c1

    rot = client.post("/auth/refresh", headers={"X-CSRF-Token": bob_c1})
    assert rot.status_code == 200
    bob_c2 = rot.cookies.get("csrf_token")
    assert bob_c2

    before_refresh_failed_count = len(
        db_session.scalars(select(AuditLog).where(AuditLog.action == "refresh_failed")).all()
    )
    client.cookies.clear()
    client.cookies.set("refresh_token", bob_r1, domain="testserver.local", path="/auth")
    client.cookies.set("csrf_token", bob_c2, domain="testserver.local", path="/")
    assert client.post("/auth/refresh", headers={"X-CSRF-Token": bob_c2}).status_code == 401

    after_refresh_failed_count = len(
        db_session.scalars(select(AuditLog).where(AuditLog.action == "refresh_failed")).all()
    )
    reuse_events = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "refresh_token_reuse_detected")
    ).all()
    assert after_refresh_failed_count == before_refresh_failed_count
    assert len(reuse_events) == 1


def test_password_reset_audit_events_do_not_leak_tokens_or_passwords(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Password reset flows log audit events without storing tokens, hashes, or passwords."""
    _, alice = _register_and_login(client, "alice", "alice@example.com")
    captured: list[str] = []

    # 1. Unavailable SMTP logs password_reset_requested (failure)
    monkeypatch.setattr(
        "app.services.auth_service.send_password_reset_email",
        lambda *_args, **_kwargs: False,
    )
    assert client.post("/auth/forgot-password", json={"email": "alice@example.com"}).status_code == 200

    # 2. Successful SMTP delivery logs password_reset_requested (success)
    def _send(_recipient: str, reset_url: str) -> bool:
        captured.append(reset_url)
        return True

    monkeypatch.setattr("app.services.auth_service.send_password_reset_email", _send)
    assert client.post("/auth/forgot-password", json={"email": "alice@example.com"}).status_code == 200
    assert len(captured) == 1
    raw_token = captured[0].split("token=", 1)[1]

    # 3. Invalid token + valid completion
    assert (
        client.post(
            "/auth/reset-password",
            json={
                "token": "completely-invalid-reset-token-123456",
                "new_password": "BrandNew#Vault2026!",
                "confirm_password": "BrandNew#Vault2026!",
            },
        ).status_code
        == 400
    )

    new_password = "BrandNew#Vault2026!"
    assert (
        client.post(
            "/auth/reset-password",
            json={
                "token": raw_token,
                "new_password": new_password,
                "confirm_password": new_password,
            },
        ).status_code
        == 200
    )

    reset_logs = db_session.scalars(
        select(AuditLog).where(
            AuditLog.action.in_(
                [
                    "password_reset_requested",
                    "password_reset_failed",
                    "password_reset_completed",
                ]
            )
        )
    ).all()
    assert len(reset_logs) == 4
    assert any(
        row.action == "password_reset_requested"
        and row.status == "failure"
        and row.details.get("reason") == "email_delivery_unavailable"
        for row in reset_logs
    )
    assert any(
        row.action == "password_reset_requested"
        and row.status == "success"
        and row.actor_user_id == uuid.UUID(alice["id"])
        for row in reset_logs
    )
    assert any(
        row.action == "password_reset_failed"
        and row.status == "failure"
        and row.details.get("reason") == "invalid_reset_token"
        for row in reset_logs
    )
    assert any(
        row.action == "password_reset_completed"
        and row.status == "success"
        and row.actor_user_id == uuid.UUID(alice["id"])
        for row in reset_logs
    )

    serialized = str([row.details for row in reset_logs])
    assert raw_token not in serialized
    assert hash_refresh_token(raw_token) not in serialized
    assert new_password not in serialized
    assert "StrongPass123!" not in serialized
    assert captured[0] not in serialized
