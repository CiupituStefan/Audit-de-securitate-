"""Sprint 12: data retention, legal hold and controlled disposal (R64).

New tables only: ``retention_policies``, ``legal_holds``, ``disposal_lists``,
``disposal_items`` (trigger ``retention_guard``: no DELETE, decisions and descriptions
frozen, a file is marked as disposed only on an approved list) and the append-only
``retention_events``. ``technical_evidence`` gains ``retain_until`` and ``purged_at``
(null for existing rows: only the provider's policy then applies). No existing trigger
changes.

The downgrade drops the tables and the two columns. It cannot bring back deleted
content: evidence disposed of before a downgrade then reads as missing.

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-26 23:17:24.551573

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0017"
down_revision: str | Sequence[str] | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

GUARDED = ("retention_policies", "legal_holds", "disposal_lists", "disposal_items")

# Fixed search_path, invoker rights (see tests/test_db_roles.py).
GUARD = """
CREATE FUNCTION retention_guard() RETURNS trigger AS $$
DECLARE
    o jsonb;
    n jsonb;
    users text[] := ARRAY['author_user_id', 'approved_by_user_id', 'placed_by_user_id',
                          'release_requested_by_user_id', 'released_by_user_id',
                          'created_by_user_id', 'submitted_by_user_id',
                          'decided_by_user_id'];
    may_change text[];
    parent text;
    col text;
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION '% rows are never deleted', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    n := to_jsonb(NEW);
    IF TG_TABLE_NAME = 'disposal_items' THEN
        SELECT status INTO parent FROM disposal_lists WHERE id = NEW.list_id;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF parent IS DISTINCT FROM 'DRAFT' OR n ->> 'status' <> 'PENDING' THEN
            RAISE EXCEPTION 'items are added only to a draft disposal list'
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
    may_change := CASE TG_TABLE_NAME || ':' || (o ->> 'status')
        WHEN 'retention_policies:DRAFT' THEN ARRAY['status', 'periods', 'note', 'version',
            'author_user_id', 'approved_by_user_id', 'approved_at']
        WHEN 'retention_policies:APPROVED' THEN ARRAY['status', 'replaced_at', 'version']
        WHEN 'legal_holds:ACTIVE' THEN ARRAY['status', 'version', 'release_note',
            'release_requested_by_user_id', 'release_requested_at']
        WHEN 'legal_holds:RELEASE_REQUESTED' THEN ARRAY['status', 'version', 'release_note',
            'release_requested_by_user_id', 'release_requested_at', 'released_by_user_id',
            'released_at']
        WHEN 'disposal_lists:DRAFT' THEN ARRAY['status', 'version', 'submitted_by_user_id',
            'submitted_at', 'reminded_at']
        WHEN 'disposal_lists:SUBMITTED' THEN ARRAY['status', 'version', 'decided_by_user_id',
            'decided_at', 'decision_note', 'reminded_at']
        WHEN 'disposal_lists:APPROVED' THEN ARRAY['status', 'version', 'completed_at']
        WHEN 'disposal_items:PENDING' THEN ARRAY['status', 'note', 'error', 'attempts',
            'disposed_at']
        WHEN 'disposal_items:FAILED' THEN ARRAY['status', 'error', 'attempts', 'disposed_at']
        WHEN 'disposal_items:EXCLUDED' THEN ARRAY['status', 'note']
        ELSE ARRAY[]::text[]
    END;
    IF (n - may_change) IS DISTINCT FROM (o - may_change) THEN
        RAISE EXCEPTION '% (%) is frozen', TG_TABLE_NAME, o ->> 'status'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- The steps that lead to a deletion, and out of a hold, cannot be skipped.
    IF n ->> 'status' IS DISTINCT FROM o ->> 'status' AND NOT (
        CASE TG_TABLE_NAME || ':' || (o ->> 'status')
            WHEN 'retention_policies:DRAFT' THEN n ->> 'status' = 'APPROVED'
            WHEN 'retention_policies:APPROVED' THEN n ->> 'status' = 'REPLACED'
            WHEN 'legal_holds:ACTIVE' THEN n ->> 'status' = 'RELEASE_REQUESTED'
            WHEN 'legal_holds:RELEASE_REQUESTED' THEN n ->> 'status' IN ('ACTIVE', 'RELEASED')
            WHEN 'disposal_lists:DRAFT' THEN n ->> 'status' IN ('SUBMITTED', 'CANCELLED')
            WHEN 'disposal_lists:SUBMITTED' THEN n ->> 'status' IN ('APPROVED', 'REJECTED')
            WHEN 'disposal_lists:APPROVED' THEN n ->> 'status' = 'COMPLETED'
            ELSE TG_TABLE_NAME = 'disposal_items'
        END
    ) THEN
        RAISE EXCEPTION '% cannot go from % to %', TG_TABLE_NAME, o ->> 'status', n ->> 'status'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_TABLE_NAME = 'disposal_items' AND NOT (
        (parent = 'DRAFT' AND n ->> 'status' IN ('PENDING', 'EXCLUDED'))
        OR (parent = 'APPROVED' AND o ->> 'status' IN ('PENDING', 'FAILED')
            AND n ->> 'status' IN ('DISPOSED', 'SKIPPED', 'FAILED'))
    ) THEN
        RAISE EXCEPTION 'an item changes only on a draft or an approved disposal list'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""


def upgrade() -> None:
    """Upgrade schema."""
    # ### commands auto generated by Alembic - please adjust! ###
    op.create_table(
        "retention_events",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=40), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("actor_side", sa.String(length=10), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=True),
        sa.Column("to_status", sa.String(length=32), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_retention_events_actor_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_retention_events_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_retention_events")),
    )
    op.create_index(
        "ix_retention_events_org",
        "retention_events",
        ["organization_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_retention_events_subject",
        "retention_events",
        ["subject_id", "created_at"],
        unique=False,
    )
    op.create_table(
        "retention_policies",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "DRAFT",
                "APPROVED",
                "REPLACED",
                name="retention_policy_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("periods", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("author_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("approved_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("replaced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(status = 'DRAFT') = (approved_at IS NULL)",
            name=op.f("ck_retention_policies_approved_when_final"),
        ),
        sa.CheckConstraint(
            "approved_by_user_id IS NULL OR approved_by_user_id IS DISTINCT FROM author_user_id",
            name=op.f("ck_retention_policies_four_eyes"),
        ),
        sa.ForeignKeyConstraint(
            ["approved_by_user_id"],
            ["users.id"],
            name=op.f("fk_retention_policies_approved_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["author_user_id"],
            ["users.id"],
            name=op.f("fk_retention_policies_author_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_retention_policies_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_retention_policies")),
        sa.UniqueConstraint("organization_id", "number", name="uq_retention_policies_number"),
    )
    op.create_index(
        "uq_retention_policies_approved",
        "retention_policies",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("status = 'APPROVED'"),
    )
    op.create_index(
        "uq_retention_policies_draft",
        "retention_policies",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("status = 'DRAFT'"),
    )
    op.create_table(
        "disposal_lists",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "DRAFT",
                "SUBMITTED",
                "APPROVED",
                "COMPLETED",
                "REJECTED",
                "CANCELLED",
                name="disposal_list_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("policy_id", sa.Uuid(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("submitted_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reminded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "status NOT IN ('APPROVED', 'COMPLETED', 'REJECTED') OR (submitted_at IS NOT NULL AND decided_at IS NOT NULL)",
            name=op.f("ck_disposal_lists_decided_when_final"),
        ),
        sa.CheckConstraint(
            "decided_by_user_id IS NULL OR decided_by_user_id IS DISTINCT FROM submitted_by_user_id",
            name=op.f("ck_disposal_lists_four_eyes"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_disposal_lists_created_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["decided_by_user_id"],
            ["users.id"],
            name=op.f("fk_disposal_lists_decided_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_disposal_lists_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["retention_policies.id"],
            name=op.f("fk_disposal_lists_policy_id_retention_policies"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["submitted_by_user_id"],
            ["users.id"],
            name=op.f("fk_disposal_lists_submitted_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_disposal_lists")),
        sa.UniqueConstraint("id", "organization_id", name="uq_disposal_lists_id_org"),
        sa.UniqueConstraint("organization_id", "number", name="uq_disposal_lists_number"),
    )
    op.create_index(
        "uq_disposal_lists_open",
        "disposal_lists",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('DRAFT', 'SUBMITTED')"),
    )
    op.create_table(
        "disposal_items",
        sa.Column("list_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("client_organization_id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "authorization",
                "operation_file",
                "library_version",
                "vulnerability_document",
                "evidence",
                "notification",
                name="retention_class",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("label", sa.String(length=300), nullable=False),
        sa.Column("client_visible", sa.Boolean(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("stored_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("eligible_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "PENDING",
                "EXCLUDED",
                "DISPOSED",
                "SKIPPED",
                "FAILED",
                name="disposal_item_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("error", sa.String(length=64), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("disposed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(status = 'DISPOSED') = (disposed_at IS NOT NULL)",
            name=op.f("ck_disposal_items_disposed_when_gone"),
        ),
        sa.ForeignKeyConstraint(
            ["audit_id", "client_organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_disposal_items_audit_client",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["list_id", "organization_id"],
            ["disposal_lists.id", "disposal_lists.organization_id"],
            name="fk_disposal_items_list",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_disposal_items")),
        sa.UniqueConstraint("list_id", "kind", "target_id", name="uq_disposal_items_target"),
    )
    op.create_index(
        "ix_disposal_items_client",
        "disposal_items",
        ["client_organization_id", "status"],
        unique=False,
    )
    op.create_index(
        "uq_disposal_items_disposed",
        "disposal_items",
        ["kind", "target_id"],
        unique=True,
        postgresql_where=sa.text("status = 'DISPOSED'"),
    )
    op.create_table(
        "legal_holds",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("client_organization_id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=True),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column(
            "scope",
            sa.Enum("audit", "client", name="legal_hold_scope", native_enum=False, length=32),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum(
                "ACTIVE",
                "RELEASE_REQUESTED",
                "RELEASED",
                name="legal_hold_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("case_reference", sa.String(length=120), nullable=True),
        sa.Column("placed_by_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "placed_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("release_requested_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("release_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("release_note", sa.Text(), nullable=True),
        sa.Column("released_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(scope = 'audit') = (audit_id IS NOT NULL)", name=op.f("ck_legal_holds_scope_shape")
        ),
        sa.CheckConstraint(
            "(status = 'RELEASED') = (released_at IS NOT NULL)",
            name=op.f("ck_legal_holds_released"),
        ),
        sa.CheckConstraint(
            "released_by_user_id IS NULL OR released_by_user_id IS DISTINCT FROM release_requested_by_user_id",
            name=op.f("ck_legal_holds_four_eyes"),
        ),
        sa.ForeignKeyConstraint(
            ["audit_id", "client_organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_legal_holds_audit_client",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "client_organization_id"],
            [
                "provider_client_links.provider_organization_id",
                "provider_client_links.client_organization_id",
            ],
            name="fk_legal_holds_link",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["placed_by_user_id"],
            ["users.id"],
            name=op.f("fk_legal_holds_placed_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["release_requested_by_user_id"],
            ["users.id"],
            name=op.f("fk_legal_holds_release_requested_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["released_by_user_id"],
            ["users.id"],
            name=op.f("fk_legal_holds_released_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_legal_holds")),
        sa.UniqueConstraint("organization_id", "number", name="uq_legal_holds_number"),
    )
    op.create_index(
        "ix_legal_holds_blocking",
        "legal_holds",
        ["client_organization_id", "organization_id"],
        unique=False,
        postgresql_where=sa.text("status <> 'RELEASED'"),
    )
    op.add_column(
        "technical_evidence", sa.Column("retain_until", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "technical_evidence", sa.Column("purged_at", sa.DateTime(timezone=True), nullable=True)
    )
    # ### end Alembic commands ###
    op.execute(GUARD)
    for table in GUARDED:
        when = "INSERT OR UPDATE OR DELETE" if table == "disposal_items" else "UPDATE OR DELETE"
        op.execute(f"""
            CREATE TRIGGER {table}_guard
            BEFORE {when} ON {table}
            FOR EACH ROW EXECUTE FUNCTION retention_guard();
        """)
        op.execute(f"""
            CREATE TRIGGER {table}_no_truncate
            BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION retention_guard();
        """)
    op.execute("""
        CREATE TRIGGER retention_events_no_update_delete
        BEFORE UPDATE OR DELETE ON retention_events
        FOR EACH ROW EXECUTE FUNCTION vuln_append_only_guard('actor_user_id');
    """)
    op.execute("""
        CREATE TRIGGER retention_events_no_truncate
        BEFORE TRUNCATE ON retention_events
        FOR EACH STATEMENT EXECUTE FUNCTION vuln_append_only_guard('actor_user_id');
    """)


def downgrade() -> None:
    """Downgrade schema."""
    # ### commands auto generated by Alembic - please adjust! ###
    op.drop_column("technical_evidence", "purged_at")
    op.drop_column("technical_evidence", "retain_until")
    op.drop_index(
        "ix_legal_holds_blocking",
        table_name="legal_holds",
        postgresql_where=sa.text("status <> 'RELEASED'"),
    )
    op.drop_table("legal_holds")
    op.drop_index(
        "uq_disposal_items_disposed",
        table_name="disposal_items",
        postgresql_where=sa.text("status = 'DISPOSED'"),
    )
    op.drop_index("ix_disposal_items_client", table_name="disposal_items")
    op.drop_table("disposal_items")
    op.drop_index(
        "uq_disposal_lists_open",
        table_name="disposal_lists",
        postgresql_where=sa.text("status IN ('DRAFT', 'SUBMITTED')"),
    )
    op.drop_table("disposal_lists")
    op.drop_index(
        "uq_retention_policies_draft",
        table_name="retention_policies",
        postgresql_where=sa.text("status = 'DRAFT'"),
    )
    op.drop_index(
        "uq_retention_policies_approved",
        table_name="retention_policies",
        postgresql_where=sa.text("status = 'APPROVED'"),
    )
    op.drop_table("retention_policies")
    op.drop_index("ix_retention_events_subject", table_name="retention_events")
    op.drop_index("ix_retention_events_org", table_name="retention_events")
    op.drop_table("retention_events")
    # ### end Alembic commands ###
    op.execute("DROP FUNCTION IF EXISTS retention_guard()")
