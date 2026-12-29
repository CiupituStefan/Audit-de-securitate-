"""Sprint 18: a client's data export and the end of a relationship.

New tables only; no existing row is changed. ``data_exports`` (trigger
``data_export_guard``: the states of ``app/core/data_export.py``, what was asked never
changes), ``data_export_parts`` (trigger ``data_export_part_guard``: a part is erased once),
``data_export_events`` (append-only) and ``relationship_endings`` (trigger
``relationship_ending_guard``: a plan is closed once).

The downgrade drops them. It refuses while an archive is still in the file store, because
its key would be lost with the row: ``python -m app.cli exports-erase`` removes them first.
Notifications of the new kinds are removed too: the earlier version cannot read them.

Revision ID: 0023
Revises: 0022
Create Date: 2026-12-29 22:08:00.703503

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0023"
down_revision: str | Sequence[str] | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOTIFICATIONS = (
    "'data_export_requested', 'data_export_ready', 'data_export_failed', "
    "'relationship_ending', 'relationship_continues'"
)

# Every function: fixed search_path, invoker rights (see tests/test_db_roles.py).
EXPORT_GUARD = """
CREATE FUNCTION data_export_guard() RETURNS trigger AS $$
DECLARE
    asked text[] := ARRAY['id', 'organization_id', 'requested_by_user_id', 'requested_at',
                          'lang', 'max_attempts'];
    col text;
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'data exports are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'QUEUED' THEN
            RAISE EXCEPTION 'a data export cannot start as %', NEW.status
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.status IN ('FAILED', 'EXPIRED', 'DELETED')
       OR (OLD.status <> NEW.status AND NOT (
            (OLD.status = 'QUEUED' AND NEW.status IN ('RUNNING', 'FAILED', 'DELETED'))
         OR (OLD.status = 'RUNNING' AND NEW.status IN ('QUEUED', 'READY', 'FAILED', 'DELETED'))
         OR (OLD.status = 'READY' AND NEW.status IN ('EXPIRED', 'DELETED')))) THEN
        RAISE EXCEPTION 'a data export cannot go from % to %', OLD.status, NEW.status
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    FOREACH col IN ARRAY asked LOOP
        IF to_jsonb(NEW) -> col IS DISTINCT FROM to_jsonb(OLD) -> col THEN
            RAISE EXCEPTION 'data_exports.% cannot change', col
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END LOOP;
    -- Once ready, only its end can be recorded; the date is never put off.
    IF OLD.status = 'READY' AND
       (to_jsonb(NEW) - ARRAY['status', 'ended_at', 'ended_by_user_id']) IS DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['status', 'ended_at', 'ended_by_user_id']) THEN
        RAISE EXCEPTION 'a finished data export cannot change'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

PART_GUARD = """
CREATE FUNCTION data_export_part_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'parts are erased from the store, their rows stay'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.erased_at IS NOT NULL OR NOT EXISTS (
               SELECT 1 FROM data_exports e WHERE e.id = NEW.export_id
                 AND e.status = 'RUNNING' AND e.attempts = NEW.attempt) THEN
            RAISE EXCEPTION 'a part belongs to the attempt that is running'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.erased_at IS NOT NULL OR NEW.erased_at IS NULL
       OR (to_jsonb(NEW) - 'erased_at') IS DISTINCT FROM (to_jsonb(OLD) - 'erased_at') THEN
        RAISE EXCEPTION 'a part can only be marked as erased, once'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

ENDING_GUARD = """
CREATE FUNCTION relationship_ending_guard() RETURNS trigger AS $$
DECLARE
    may_change text[] := ARRAY['status', 'closed_at', 'closed_by_user_id'];
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'plans are closed, never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'PLANNED' THEN
            RAISE EXCEPTION 'a plan cannot start as %', NEW.status
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.status <> 'PLANNED'
       OR (to_jsonb(NEW) - may_change) IS DISTINCT FROM (to_jsonb(OLD) - may_change) THEN
        RAISE EXCEPTION 'a plan can only be closed, once'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

GUARDS = {
    "data_exports": ("data_export_guard()", "INSERT OR UPDATE OR DELETE"),
    "data_export_parts": ("data_export_part_guard()", "INSERT OR UPDATE OR DELETE"),
    "data_export_events": ("vuln_append_only_guard('id')", "UPDATE OR DELETE"),
    "relationship_endings": ("relationship_ending_guard()", "INSERT OR UPDATE OR DELETE"),
}


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "data_exports",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("lang", sa.String(length=2), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("progress", sa.Integer(), server_default="0", nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("worker_ref", sa.String(length=120), nullable=True),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("snapshot_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ready_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("format_version", sa.Integer(), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("summary", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(status IN ('FAILED','EXPIRED','DELETED')) = (ended_at IS NOT NULL)",
            name=op.f("ck_data_exports_ended_dated"),
        ),
        sa.CheckConstraint(
            "status IN ('QUEUED','RUNNING','READY','FAILED','EXPIRED','DELETED')",
            name=op.f("ck_data_exports_status_known"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('READY','EXPIRED') OR (ready_at IS NOT NULL AND expires_at IS NOT NULL AND snapshot_at IS NOT NULL AND size_bytes IS NOT NULL)",
            name=op.f("ck_data_exports_ready_complete"),
        ),
        sa.CheckConstraint(
            "progress BETWEEN 0 AND 100", name=op.f("ck_data_exports_progress_percent")
        ),
        sa.ForeignKeyConstraint(
            ["ended_by_user_id"],
            ["users.id"],
            name=op.f("fk_data_exports_ended_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_data_exports_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"],
            ["users.id"],
            name=op.f("fk_data_exports_requested_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_data_exports")),
        sa.UniqueConstraint("id", "organization_id", name="uq_data_exports_id_org"),
    )
    op.create_index(
        "ix_data_exports_live",
        "data_exports",
        ["status"],
        unique=False,
        postgresql_where=sa.text("status IN ('QUEUED','RUNNING','READY')"),
    )
    op.create_index(
        "ix_data_exports_org_requested",
        "data_exports",
        ["organization_id", "requested_at"],
        unique=False,
    )
    op.create_index(
        "uq_data_exports_active",
        "data_exports",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('QUEUED','RUNNING')"),
    )
    op.create_table(
        "relationship_endings",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("planned_on", sa.Date(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("closed_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(status = 'PLANNED') = (closed_at IS NULL)",
            name=op.f("ck_relationship_endings_closed_dated"),
        ),
        sa.CheckConstraint(
            "status IN ('PLANNED','CANCELLED','DONE')",
            name=op.f("ck_relationship_endings_status_known"),
        ),
        sa.ForeignKeyConstraint(
            ["closed_by_user_id"],
            ["users.id"],
            name=op.f("fk_relationship_endings_closed_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_relationship_endings_created_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_relationship_endings_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_relationship_endings")),
    )
    op.create_index(
        "uq_relationship_endings_planned",
        "relationship_endings",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("status = 'PLANNED'"),
    )
    op.create_table(
        "data_export_events",
        sa.Column("export_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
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
            "kind IN ('requested','started','retried','ready','failed','downloaded','deleted','replaced','expired','erased')",
            name=op.f("ck_data_export_events_kind_known"),
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_data_export_events_actor_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["export_id", "organization_id"],
            ["data_exports.id", "data_exports.organization_id"],
            name="fk_data_export_events_export",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_data_export_events")),
    )
    op.create_index(
        "ix_data_export_events_export",
        "data_export_events",
        ["export_id", "occurred_at"],
        unique=False,
    )
    op.create_table(
        "data_export_parts",
        sa.Column("export_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("storage_key", sa.String(length=500), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("erased_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "char_length(sha256) = 64", name=op.f("ck_data_export_parts_sha256_length")
        ),
        sa.CheckConstraint(
            "number > 0 AND attempt > 0 AND size_bytes > 0",
            name=op.f("ck_data_export_parts_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["export_id", "organization_id"],
            ["data_exports.id", "data_exports.organization_id"],
            name="fk_data_export_parts_export",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_data_export_parts")),
        sa.UniqueConstraint("export_id", "attempt", "number", name="uq_data_export_parts_number"),
        sa.UniqueConstraint("storage_key", name="uq_data_export_parts_key"),
    )
    op.create_index(
        "ix_data_export_parts_kept",
        "data_export_parts",
        ["export_id"],
        unique=False,
        postgresql_where=sa.text("erased_at IS NULL"),
    )
    for guard in (EXPORT_GUARD, PART_GUARD, ENDING_GUARD):
        op.execute(guard)
    for table, (function, events) in GUARDS.items():
        op.execute(
            f"CREATE TRIGGER {table}_guard BEFORE {events} ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {function}"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            f"FOR EACH STATEMENT EXECUTE FUNCTION {function}"
        )


def downgrade() -> None:
    """Downgrade schema."""
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM data_export_parts WHERE erased_at IS NULL) THEN
                RAISE EXCEPTION 'data exports are still in the file store: '
                    'run "python -m app.cli exports-erase" first';
            END IF;
        END $$
        """
    )
    op.execute(f"DELETE FROM notifications WHERE kind IN ({NOTIFICATIONS})")
    op.execute(f"DELETE FROM notification_preferences WHERE kind IN ({NOTIFICATIONS})")
    op.drop_index(
        "ix_data_export_parts_kept",
        table_name="data_export_parts",
        postgresql_where=sa.text("erased_at IS NULL"),
    )
    op.drop_table("data_export_parts")
    op.drop_index("ix_data_export_events_export", table_name="data_export_events")
    op.drop_table("data_export_events")
    op.drop_index(
        "uq_relationship_endings_planned",
        table_name="relationship_endings",
        postgresql_where=sa.text("status = 'PLANNED'"),
    )
    op.drop_table("relationship_endings")
    op.drop_index(
        "uq_data_exports_active",
        table_name="data_exports",
        postgresql_where=sa.text("status IN ('QUEUED','RUNNING')"),
    )
    op.drop_index("ix_data_exports_org_requested", table_name="data_exports")
    op.drop_index(
        "ix_data_exports_live",
        table_name="data_exports",
        postgresql_where=sa.text("status IN ('QUEUED','RUNNING','READY')"),
    )
    op.drop_table("data_exports")
    for function in ("data_export_guard", "data_export_part_guard", "relationship_ending_guard"):
        op.execute(f"DROP FUNCTION {function}()")
