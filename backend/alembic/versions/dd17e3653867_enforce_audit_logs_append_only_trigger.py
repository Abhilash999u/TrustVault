"""enforce audit logs append only trigger

Revision ID: dd17e3653867
Revises: 452d777a5ce6
Create Date: 2026-12-10 01:16:43.552212

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'dd17e3653867'
down_revision: Union[str, Sequence[str], None] = '452d777a5ce6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create PostgreSQL trigger function and trigger enforcing audit_logs immutability."""
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'audit_logs is append-only: DELETE operations are not permitted'
                    USING ERRCODE = '42501',
                          HINT = 'Audit log records cannot be deleted.';
            END IF;

            IF TG_OP = 'UPDATE' THEN
                -- Allow PostgreSQL ON DELETE SET NULL referential updates ONLY when
                -- immutable audit fields are untouched and a nullable FK transitions
                -- to NULL because the referenced parent row no longer exists.
                IF NEW.id IS NOT DISTINCT FROM OLD.id
                   AND NEW.action IS NOT DISTINCT FROM OLD.action
                   AND NEW.status IS NOT DISTINCT FROM OLD.status
                   AND CAST(NEW.details AS TEXT) IS NOT DISTINCT FROM CAST(OLD.details AS TEXT)
                   AND NEW.created_at IS NOT DISTINCT FROM OLD.created_at
                   AND (
                       NEW.actor_user_id IS NOT DISTINCT FROM OLD.actor_user_id
                       OR (
                           NEW.actor_user_id IS NULL
                           AND OLD.actor_user_id IS NOT NULL
                           AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.actor_user_id)
                       )
                   )
                   AND (
                       NEW.document_id IS NOT DISTINCT FROM OLD.document_id
                       OR (
                           NEW.document_id IS NULL
                           AND OLD.document_id IS NOT NULL
                           AND NOT EXISTS (SELECT 1 FROM documents WHERE id = OLD.document_id)
                       )
                   )
                   AND (
                       NEW.document_owner_id IS NOT DISTINCT FROM OLD.document_owner_id
                       OR (
                           NEW.document_owner_id IS NULL
                           AND OLD.document_owner_id IS NOT NULL
                           AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.document_owner_id)
                       )
                   )
                   AND (
                       NEW.actor_user_id IS DISTINCT FROM OLD.actor_user_id
                       OR NEW.document_id IS DISTINCT FROM OLD.document_id
                       OR NEW.document_owner_id IS DISTINCT FROM OLD.document_owner_id
                   )
                THEN
                    RETURN NEW;
                END IF;

                RAISE EXCEPTION 'audit_logs is append-only: UPDATE operations are not permitted'
                    USING ERRCODE = '42501',
                          HINT = 'Audit log records cannot be modified.';
            END IF;

            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs"
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_logs_append_only
        BEFORE UPDATE OR DELETE ON audit_logs
        FOR EACH ROW
        EXECUTE FUNCTION prevent_audit_logs_mutation()
        """
    )


def downgrade() -> None:
    """Remove PostgreSQL append-only trigger and function from audit_logs."""
    op.execute(
        "DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS prevent_audit_logs_mutation()"
    )
