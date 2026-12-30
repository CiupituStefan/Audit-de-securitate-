"""Sprint 19: people who leave an organisation, and removing a person.

New tables only: ``membership_departures`` and ``person_removal_events`` (append-only) and
``person_removals`` (trigger ``person_removal_guard``: the states of
``app/core/personal_data.py``, what was asked never changes, two different people). One new
column, ``users.removed_at``, empty for everybody: no existing row is changed.

``removed_person_guard`` keeps a removed account from ever being used again: no membership,
session, link, recovery code or company account can be added to it, and it cannot come
back. ``sso_guard`` gets one more exception: the address and the identifier of a company
account that is no longer linked can be emptied, only for somebody who was removed. The
trigger of ``audit_events`` is not touched.

The downgrade drops all this and gives ``sso_guard`` its earlier text. It does not undo a
removal: the name and the address that were replaced exist nowhere any more.

Revision ID: 0024
Revises: 0023
Create Date: 2026-12-30 12:58:18.529906

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0024"
down_revision: str | Sequence[str] | None = "0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOTIFICATIONS = (
    "'work_handed_over', 'work_without_owner', 'person_removal_requested', "
    "'person_removal_prepared', 'person_removal_blocked'"
)

# Every function: fixed search_path, invoker rights (see tests/test_db_roles.py).
REMOVAL_GUARD = """
CREATE FUNCTION person_removal_guard() RETURNS trigger AS $$
DECLARE
    asked text[] := ARRAY['id', 'user_id', 'code', 'reason', 'requested_by_user_id',
                          'organization_id', 'requested_at'];
    col text;
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'removals are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'REQUESTED' OR NEW.prepared_by_user_id IS NOT NULL
           OR NEW.approved_by_user_id IS NOT NULL THEN
            RAISE EXCEPTION 'a removal starts as a request'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.status IN ('DONE', 'REFUSED', 'CANCELLED')
       OR (OLD.status <> NEW.status AND NOT (
            (OLD.status = 'REQUESTED' AND NEW.status IN ('PREPARED', 'REFUSED', 'CANCELLED'))
         OR (OLD.status = 'PREPARED' AND NEW.status IN ('SCHEDULED', 'REFUSED', 'CANCELLED'))
         OR (OLD.status = 'SCHEDULED' AND NEW.status IN ('DONE', 'CANCELLED')))) THEN
        RAISE EXCEPTION 'a removal cannot go from % to %', OLD.status, NEW.status
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.status <> 'REQUESTED' THEN
        asked := asked || ARRAY['prepared_by_user_id', 'prepared_at'];
    END IF;
    IF OLD.status = 'SCHEDULED' THEN
        asked := asked || ARRAY['approved_by_user_id', 'approved_at', 'execute_after'];
    END IF;
    FOREACH col IN ARRAY asked LOOP
        IF to_jsonb(NEW) -> col IS DISTINCT FROM to_jsonb(OLD) -> col THEN
            RAISE EXCEPTION 'person_removals.% cannot change', col
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END LOOP;
    IF NEW.status = 'DONE' AND NEW.execute_after > now() THEN
        RAISE EXCEPTION 'the waiting period is not over'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

# The account is read with FOR KEY SHARE, as a foreign key does: whoever adds something
# waits for a removal that is under way, and then sees its result.
PERSON_GUARD = """
CREATE FUNCTION removed_person_guard() RETURNS trigger AS $$
DECLARE
    gone timestamptz;
BEGIN
    IF TG_TABLE_NAME = 'users' THEN
        IF OLD.removed_at IS NOT NULL THEN
            RAISE EXCEPTION 'a removed person cannot be changed'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_TABLE_NAME = 'memberships' AND TG_OP = 'UPDATE'
       AND NOT (to_jsonb(NEW) ->> 'is_active')::boolean THEN
        RETURN NEW;  -- access can always end
    END IF;
    SELECT u.removed_at INTO gone FROM users u WHERE u.id = NEW.user_id FOR KEY SHARE;
    IF gone IS NOT NULL THEN
        RAISE EXCEPTION 'nothing can be added to a removed person (%)', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

# As in migration 0020; ``@@EXTRA@@`` is where the exception of this sprint goes.
SSO_GUARD = """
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
@@EXTRA@@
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

SSO_REMOVED = """    -- Sprint 19: the person was removed; what the company account said about them goes.
    IF TG_TABLE_NAME = 'sso_identities' AND o ->> 'removed_at' IS NOT NULL
       AND n ->> 'email' = '' AND n ->> 'subject' = ''
       AND (n - ARRAY['email', 'subject']) = (o - ARRAY['email', 'subject'])
       AND EXISTS (SELECT 1 FROM users u WHERE u.id = (o ->> 'user_id')::uuid
                   AND u.removed_at IS NOT NULL) THEN
        RETURN NEW;
    END IF;"""

ACCOUNT_TABLES = {
    "memberships": "INSERT OR UPDATE",
    "user_sessions": "INSERT",
    "user_tokens": "INSERT",
    "mfa_recovery_codes": "INSERT",
    "sso_identities": "INSERT",
}

GUARDS = {
    "person_removals": ("person_removal_guard()", "INSERT OR UPDATE OR DELETE"),
    "person_removal_events": ("vuln_append_only_guard('id')", "UPDATE OR DELETE"),
    "membership_departures": ("vuln_append_only_guard('id')", "UPDATE OR DELETE"),
}


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "membership_departures",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "items",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_membership_departures_actor_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_membership_departures_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_membership_departures_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_membership_departures")),
    )
    op.create_index(
        "ix_membership_departures_org",
        "membership_departures",
        ["organization_id", "occurred_at"],
        unique=False,
    )
    op.create_index(
        "ix_membership_departures_user_id", "membership_departures", ["user_id"], unique=False
    )
    op.create_table(
        "person_removals",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("code", sa.String(length=12), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=True),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("prepared_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("prepared_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("execute_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_by_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "blocked", postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True
        ),
        sa.Column(
            "result", postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(status IN ('DONE','REFUSED','CANCELLED')) = (ended_at IS NOT NULL)",
            name=op.f("ck_person_removals_ended_dated"),
        ),
        sa.CheckConstraint(
            "status IN ('REQUESTED','PREPARED','SCHEDULED','DONE','REFUSED','CANCELLED')",
            name=op.f("ck_person_removals_status_known"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('PREPARED','SCHEDULED','DONE') OR (prepared_by_user_id IS NOT NULL AND prepared_at IS NOT NULL)",
            name=op.f("ck_person_removals_prepared_complete"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('SCHEDULED','DONE') OR (approved_by_user_id IS NOT NULL AND approved_at IS NOT NULL AND execute_after IS NOT NULL)",
            name=op.f("ck_person_removals_approved_complete"),
        ),
        sa.CheckConstraint(
            "approved_by_user_id IS NULL OR (approved_by_user_id <> prepared_by_user_id AND approved_by_user_id <> user_id AND prepared_by_user_id <> user_id)",
            name=op.f("ck_person_removals_two_people"),
        ),
        sa.ForeignKeyConstraint(
            ["approved_by_user_id"],
            ["users.id"],
            name=op.f("fk_person_removals_approved_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["ended_by_user_id"],
            ["users.id"],
            name=op.f("fk_person_removals_ended_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_person_removals_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["prepared_by_user_id"],
            ["users.id"],
            name=op.f("fk_person_removals_prepared_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"],
            ["users.id"],
            name=op.f("fk_person_removals_requested_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_person_removals_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_person_removals")),
    )
    op.create_index(
        "ix_person_removals_due",
        "person_removals",
        ["execute_after"],
        unique=False,
        postgresql_where=sa.text("status = 'SCHEDULED'"),
    )
    op.create_index(
        "ix_person_removals_organization_id", "person_removals", ["organization_id"], unique=False
    )
    op.create_index("ix_person_removals_user_id", "person_removals", ["user_id"], unique=False)
    op.create_index("uq_person_removals_code", "person_removals", ["code"], unique=True)
    op.create_index(
        "uq_person_removals_open",
        "person_removals",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('REQUESTED','PREPARED','SCHEDULED')"),
    )
    op.create_table(
        "person_removal_events",
        sa.Column("removal_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "kind IN ('requested','prepared','approved','refused','cancelled','blocked','done')",
            name=op.f("ck_person_removal_events_kind_known"),
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_person_removal_events_actor_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["removal_id"],
            ["person_removals.id"],
            name=op.f("fk_person_removal_events_removal_id_person_removals"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_person_removal_events")),
    )
    op.create_index(
        "ix_person_removal_events_removal",
        "person_removal_events",
        ["removal_id", "occurred_at"],
        unique=False,
    )
    op.add_column("users", sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(
        op.f("ck_users_removed_closed"),
        "users",
        "removed_at IS NULL OR (NOT is_active AND NOT is_platform_admin AND "
        "NOT mfa_enabled AND password_hash IS NULL AND mfa_secret_encrypted IS NULL AND "
        "mfa_pending_secret_encrypted IS NULL)",
    )
    op.execute(REMOVAL_GUARD)
    op.execute(PERSON_GUARD)
    op.execute(SSO_GUARD.replace("@@EXTRA@@", SSO_REMOVED))
    for table, (function, events) in GUARDS.items():
        op.execute(
            f"CREATE TRIGGER {table}_guard BEFORE {events} ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {function}"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            f"FOR EACH STATEMENT EXECUTE FUNCTION {function}"
        )
    op.execute(
        "CREATE TRIGGER users_removed_guard BEFORE UPDATE ON users "
        "FOR EACH ROW EXECUTE FUNCTION removed_person_guard()"
    )
    for table, events in ACCOUNT_TABLES.items():
        op.execute(
            f"CREATE TRIGGER {table}_removed_guard BEFORE {events} ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION removed_person_guard()"
        )


def downgrade() -> None:
    """Downgrade schema."""
    op.execute(f"DELETE FROM notifications WHERE kind IN ({NOTIFICATIONS})")
    op.execute(f"DELETE FROM notification_preferences WHERE kind IN ({NOTIFICATIONS})")
    for table in ("users", *ACCOUNT_TABLES):
        op.execute(f"DROP TRIGGER {table}_removed_guard ON {table}")
    op.execute(SSO_GUARD.replace("@@EXTRA@@\n", ""))
    op.drop_constraint(op.f("ck_users_removed_closed"), "users", type_="check")
    op.drop_column("users", "removed_at")
    op.drop_index("ix_person_removal_events_removal", table_name="person_removal_events")
    op.drop_table("person_removal_events")
    op.drop_index(
        "uq_person_removals_open",
        table_name="person_removals",
        postgresql_where=sa.text("status IN ('REQUESTED','PREPARED','SCHEDULED')"),
    )
    op.drop_index("uq_person_removals_code", table_name="person_removals")
    op.drop_index("ix_person_removals_user_id", table_name="person_removals")
    op.drop_index("ix_person_removals_organization_id", table_name="person_removals")
    op.drop_index(
        "ix_person_removals_due",
        table_name="person_removals",
        postgresql_where=sa.text("status = 'SCHEDULED'"),
    )
    op.drop_table("person_removals")
    op.drop_index("ix_membership_departures_user_id", table_name="membership_departures")
    op.drop_index("ix_membership_departures_org", table_name="membership_departures")
    op.drop_table("membership_departures")
    for function in ("person_removal_guard", "removed_person_guard"):
        op.execute(f"DROP FUNCTION {function}()")
