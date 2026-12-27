"""Sprint 15: an encrypted SSO secret may move to a new encryption key.

The secret of an approved connection is frozen by the trigger ``sso_guard``. Replacing
``CA_ENCRYPTION_KEY`` needs the same secret encrypted again, so the trigger accepts exactly
that change from the owner of the table, in a transaction that asks for it
(``python -m app.cli crypto-reencrypt``). For the API and the worker nothing changes. The
database cannot tell whether the new value holds the same secret; the command guarantees it.

No table or row changes. The downgrade puts the function of 0018 back.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-27 12:00:00

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0020"
down_revision: str | Sequence[str] | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Fixed search_path, invoker rights (see tests/test_db_roles.py).
GUARD_0018 = """
CREATE OR REPLACE FUNCTION sso_guard() RETURNS trigger AS $$
DECLARE
    o jsonb;
    n jsonb;
    users text[] := ARRAY['author_user_id', 'tested_by_user_id', 'approved_by_user_id',
                          'closed_by_user_id', 'removed_by_user_id'];
    may_change text[];
    phase text;
    col text;
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION '% rows are never deleted', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    n := to_jsonb(NEW);
    IF TG_OP = 'INSERT' THEN
        IF n ->> 'status' <> 'DRAFT' THEN
            RAISE EXCEPTION 'a connection starts as a draft'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    o := to_jsonb(OLD);
    -- ON DELETE SET NULL of a user account is the only change always allowed.
    IF (n - users) = (o - users) THEN
        FOREACH col IN ARRAY users LOOP
            IF n ->> col IS DISTINCT FROM o ->> col AND n ->> col IS NOT NULL THEN
                RAISE EXCEPTION '% cannot be reassigned', TG_TABLE_NAME
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        END LOOP;
        RETURN NEW;
    END IF;
    IF TG_TABLE_NAME = 'sso_identities' THEN
        phase := CASE WHEN o ->> 'removed_at' IS NULL THEN 'linked' ELSE 'removed' END;
    ELSE
        phase := o ->> 'status';
    END IF;
    may_change := CASE TG_TABLE_NAME || ':' || phase
        WHEN 'sso_connections:DRAFT' THEN ARRAY['status', 'display_name', 'issuer',
            'client_id', 'client_secret_encrypted', 'secret_expires_on', 'domains',
            'sso_required', 'author_user_id', 'tested_at', 'tested_by_user_id',
            'last_test_error', 'approved_by_user_id', 'approved_at', 'closed_by_user_id',
            'closed_at', 'version']
        WHEN 'sso_connections:ACTIVE' THEN ARRAY['status', 'client_secret_encrypted',
            'closed_by_user_id', 'closed_at', 'version']
        WHEN 'sso_identities:linked' THEN ARRAY['last_login_at', 'removed_at',
            'removed_by_user_id']
        ELSE ARRAY[]::text[]
    END;
    IF (n - may_change) IS DISTINCT FROM (o - may_change) THEN
        RAISE EXCEPTION '% (%) is frozen', TG_TABLE_NAME, phase
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF phase = 'ACTIVE' AND n ->> 'client_secret_encrypted' IS NOT NULL
       AND n ->> 'client_secret_encrypted' IS DISTINCT FROM o ->> 'client_secret_encrypted' THEN
        RAISE EXCEPTION 'the secret of an approved connection cannot change'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- What was tested is what is approved.
    IF phase = 'DRAFT' AND n ->> 'status' = 'ACTIVE' AND (
        (n - ARRAY['status', 'approved_by_user_id', 'approved_at', 'version'])
        IS DISTINCT FROM (o - ARRAY['status', 'approved_by_user_id', 'approved_at', 'version'])
    ) THEN
        RAISE EXCEPTION 'a connection cannot be edited while it is approved'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF n ->> 'status' IS DISTINCT FROM o ->> 'status' AND NOT (
        CASE phase
            WHEN 'DRAFT' THEN n ->> 'status' IN ('ACTIVE', 'DISCARDED')
            WHEN 'ACTIVE' THEN n ->> 'status' IN ('REPLACED', 'DISABLED')
            ELSE false
        END
    ) THEN
        RAISE EXCEPTION 'a connection cannot go from % to %', phase, n ->> 'status'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

GUARD = """
CREATE OR REPLACE FUNCTION sso_guard() RETURNS trigger AS $$
DECLARE
    o jsonb;
    n jsonb;
    users text[] := ARRAY['author_user_id', 'tested_by_user_id', 'approved_by_user_id',
                          'closed_by_user_id', 'removed_by_user_id'];
    may_change text[];
    phase text;
    col text;
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION '% rows are never deleted', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    n := to_jsonb(NEW);
    IF TG_OP = 'INSERT' THEN
        IF n ->> 'status' <> 'DRAFT' THEN
            RAISE EXCEPTION 'a connection starts as a draft'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    o := to_jsonb(OLD);
    -- ON DELETE SET NULL of a user account is the only change always allowed.
    IF (n - users) = (o - users) THEN
        FOREACH col IN ARRAY users LOOP
            IF n ->> col IS DISTINCT FROM o ->> col AND n ->> col IS NOT NULL THEN
                RAISE EXCEPTION '% cannot be reassigned', TG_TABLE_NAME
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        END LOOP;
        RETURN NEW;
    END IF;
    -- Sprint 15: the same secret under a new encryption key. Only for the owner of the
    -- table (never the API or the worker), only when asked for in the transaction, and
    -- nothing else in the row may change.
    IF TG_TABLE_NAME = 'sso_connections'
       AND current_setting('cyberaudit.reencrypt', true) = 'on'
       AND current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = TG_RELID)
       AND (n - 'client_secret_encrypted') = (o - 'client_secret_encrypted')
       AND o ->> 'client_secret_encrypted' IS NOT NULL
       AND n ->> 'client_secret_encrypted' IS NOT NULL THEN
        RETURN NEW;
    END IF;
    IF TG_TABLE_NAME = 'sso_identities' THEN
        phase := CASE WHEN o ->> 'removed_at' IS NULL THEN 'linked' ELSE 'removed' END;
    ELSE
        phase := o ->> 'status';
    END IF;
    may_change := CASE TG_TABLE_NAME || ':' || phase
        WHEN 'sso_connections:DRAFT' THEN ARRAY['status', 'display_name', 'issuer',
            'client_id', 'client_secret_encrypted', 'secret_expires_on', 'domains',
            'sso_required', 'author_user_id', 'tested_at', 'tested_by_user_id',
            'last_test_error', 'approved_by_user_id', 'approved_at', 'closed_by_user_id',
            'closed_at', 'version']
        WHEN 'sso_connections:ACTIVE' THEN ARRAY['status', 'client_secret_encrypted',
            'closed_by_user_id', 'closed_at', 'version']
        WHEN 'sso_identities:linked' THEN ARRAY['last_login_at', 'removed_at',
            'removed_by_user_id']
        ELSE ARRAY[]::text[]
    END;
    IF (n - may_change) IS DISTINCT FROM (o - may_change) THEN
        RAISE EXCEPTION '% (%) is frozen', TG_TABLE_NAME, phase
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF phase = 'ACTIVE' AND n ->> 'client_secret_encrypted' IS NOT NULL
       AND n ->> 'client_secret_encrypted' IS DISTINCT FROM o ->> 'client_secret_encrypted' THEN
        RAISE EXCEPTION 'the secret of an approved connection cannot change'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- What was tested is what is approved.
    IF phase = 'DRAFT' AND n ->> 'status' = 'ACTIVE' AND (
        (n - ARRAY['status', 'approved_by_user_id', 'approved_at', 'version'])
        IS DISTINCT FROM (o - ARRAY['status', 'approved_by_user_id', 'approved_at', 'version'])
    ) THEN
        RAISE EXCEPTION 'a connection cannot be edited while it is approved'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF n ->> 'status' IS DISTINCT FROM o ->> 'status' AND NOT (
        CASE phase
            WHEN 'DRAFT' THEN n ->> 'status' IN ('ACTIVE', 'DISCARDED')
            WHEN 'ACTIVE' THEN n ->> 'status' IN ('REPLACED', 'DISABLED')
            ELSE false
        END
    ) THEN
        RAISE EXCEPTION 'a connection cannot go from % to %', phase, n ->> 'status'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""


def upgrade() -> None:
    """Upgrade schema."""
    op.execute(GUARD)


def downgrade() -> None:
    """Downgrade schema."""
    op.execute(GUARD_0018)
