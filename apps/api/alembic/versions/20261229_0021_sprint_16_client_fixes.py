"""Sprint 16: a client's problems to fix, across audits.

New tables only: ``client_fixes``, ``client_fix_updates`` and ``client_fix_shares``
(trigger ``client_fix_guard``: no DELETE, what was decided is frozen, an entry is verified
only when the latest verification says so and accepted only while an approved acceptance
exists), and the append-only ``client_fix_occurrences``, ``client_fix_verifications`` and
``client_fix_events``. ``technical_findings`` and ``vulnerability_matches`` gain a unique
constraint that the new foreign keys point to. No row is created or changed: a client
administrator brings in the problems of audits completed earlier.

The downgrade drops the tables and the two constraints. The audits' findings,
vulnerabilities and reports are not touched; what the client recorded in the list is
lost, with the rows of files uploaded as proof (as in 0016: the earlier version cannot read
them; the encrypted content stays in storage).

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-29 12:03:39.694123

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0021"
down_revision: str | Sequence[str] | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

GUARDED = ("client_fixes", "client_fix_updates", "client_fix_shares")

# Fixed search_path, invoker rights (see tests/test_db_roles.py).
GUARD = """
CREATE FUNCTION client_fix_guard() RETURNS trigger AS $$
DECLARE
    o jsonb;
    n jsonb;
    users text[] := ARRAY['shared_by_user_id', 'ended_by_user_id', 'author_user_id',
                          'reviewed_by_user_id'];
    identity_of text[] := ARRAY['id', 'organization_id', 'number', 'kind', 'identity',
                                'rule_id', 'vulnerability_id', 'created_at'];
    may_change text[];
    last_result text;
    col text;
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION '% rows are never deleted', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    n := to_jsonb(NEW);
    IF TG_OP = 'INSERT' THEN
        IF (TG_TABLE_NAME = 'client_fixes' AND n ->> 'status' <> 'OPEN')
           OR (TG_TABLE_NAME = 'client_fix_shares' AND n ->> 'status' <> 'SHARED') THEN
            RAISE EXCEPTION 'a % row cannot start as %', TG_TABLE_NAME, n ->> 'status'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    o := to_jsonb(OLD);
    -- ON DELETE SET NULL of a user account is the only change always allowed.
    IF TG_TABLE_NAME <> 'client_fixes' AND (n - users) = (o - users) THEN
        FOREACH col IN ARRAY users LOOP
            IF n ->> col IS DISTINCT FROM o ->> col AND n ->> col IS NOT NULL THEN
                RAISE EXCEPTION '% cannot be reassigned', TG_TABLE_NAME
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        END LOOP;
        RETURN NEW;
    END IF;
    IF TG_TABLE_NAME = 'client_fixes' THEN
        FOREACH col IN ARRAY identity_of LOOP
            IF n -> col IS DISTINCT FROM o -> col THEN
                RAISE EXCEPTION 'the identity of a problem to fix is frozen'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        END LOOP;
        IF n ->> 'status' IS DISTINCT FROM o ->> 'status' THEN
            -- Only an audit team, with evidence, says that something was fixed...
            IF n ->> 'status' = 'VERIFIED' THEN
                SELECT v.result INTO last_result FROM client_fix_verifications v
                    WHERE v.client_fix_id = NEW.id ORDER BY v.created_at DESC, v.id LIMIT 1;
                IF last_result IS DISTINCT FROM 'FIXED' THEN
                    RAISE EXCEPTION 'only the verification of an audit team closes a problem'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
            END IF;
            -- ...and only an audit opens it again.
            IF o ->> 'status' = 'VERIFIED' AND NOT EXISTS (
                SELECT 1 FROM client_fix_verifications v
                    WHERE v.client_fix_id = NEW.id AND v.result = 'NOT_FIXED'
                      AND v.created_at >= OLD.verified_at
                UNION ALL
                SELECT 1 FROM client_fix_occurrences c
                    WHERE c.client_fix_id = NEW.id AND c.created_at >= OLD.verified_at)
            THEN
                RAISE EXCEPTION 'only an audit reopens a verified problem'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            -- An acceptance is approved by two people on the vulnerability itself.
            IF n ->> 'status' = 'ACCEPTED' AND NOT EXISTS (
                SELECT 1 FROM vulnerability_exceptions x
                    JOIN client_fix_occurrences c ON c.match_id = x.match_id
                    WHERE c.client_fix_id = NEW.id AND x.kind = 'risk_acceptance'
                      AND x.status = 'ACTIVE' AND x.approved_by_user_id IS NOT NULL)
            THEN
                RAISE EXCEPTION 'an accepted problem needs an approved acceptance'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        END IF;
        RETURN NEW;
    END IF;
    may_change := CASE TG_TABLE_NAME || ':' || (o ->> 'status')
        WHEN 'client_fix_updates:OPEN' THEN ARRAY['status', 'reviewed_by_user_id',
            'reviewed_at', 'review_note']
        WHEN 'client_fix_shares:SHARED' THEN ARRAY['status', 'ended_by_user_id', 'ended_at',
            'seen']
        WHEN 'client_fix_shares:CHECKED' THEN ARRAY['seen']
        ELSE ARRAY[]::text[]
    END;
    IF (n - may_change) IS DISTINCT FROM (o - may_change) THEN
        RAISE EXCEPTION '% (%) is frozen', TG_TABLE_NAME, o ->> 'status'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""


def upgrade() -> None:
    """Upgrade schema."""
    # ### commands auto generated by Alembic - please adjust! ###
    op.create_unique_constraint(
        "uq_finding_id_audit_org", "technical_findings", ["id", "audit_id", "organization_id"]
    )
    op.create_unique_constraint(
        "uq_vuln_match_id_audit_org", "vulnerability_matches", ["id", "audit_id", "organization_id"]
    )
    op.create_table(
        "client_fixes",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "finding", "vulnerability", name="client_fix_kind", native_enum=False, length=32
            ),
            nullable=False,
        ),
        sa.Column("identity", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("rule_id", sa.String(length=80), nullable=True),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=True),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("target", sa.String(length=300), nullable=False),
        sa.Column("recommendation", sa.Text(), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "OPEN",
                "IN_PROGRESS",
                "DECLARED_FIXED",
                "ACCEPTED",
                "VERIFIED",
                name="client_fix_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("plan", sa.Text(), nullable=True),
        sa.Column("owner_user_id", sa.Uuid(), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("declared_fixed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("accepted_until", sa.Date(), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("client_risk_id", sa.Uuid(), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(kind = 'finding') = (rule_id IS NOT NULL)",
            name=op.f("ck_client_fixes_rule_when_finding"),
        ),
        sa.CheckConstraint(
            "(kind = 'vulnerability') = (vulnerability_id IS NOT NULL)",
            name=op.f("ck_client_fixes_kind_matches"),
        ),
        sa.CheckConstraint(
            "(status = 'ACCEPTED') = (accepted_until IS NOT NULL)",
            name=op.f("ck_client_fixes_until_dated"),
        ),
        sa.CheckConstraint(
            "(status = 'DECLARED_FIXED') = (declared_fixed_at IS NOT NULL)",
            name=op.f("ck_client_fixes_declared_dated"),
        ),
        sa.CheckConstraint(
            "(status = 'VERIFIED') = (verified_at IS NOT NULL)",
            name=op.f("ck_client_fixes_verified_dated"),
        ),
        sa.CheckConstraint(
            "identity ~ '^[0-9a-f]{64}$'", name=op.f("ck_client_fixes_identity_format")
        ),
        sa.CheckConstraint("number >= 1", name=op.f("ck_client_fixes_number_positive")),
        sa.CheckConstraint("version >= 1", name=op.f("ck_client_fixes_version_positive")),
        sa.ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            name="fk_client_fixes_asset_same_org",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["client_risk_id", "organization_id"],
            ["client_risks.id", "client_risks.organization_id"],
            name="fk_client_fixes_risk_same_org",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_client_fixes_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name=op.f("fk_client_fixes_owner_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_client_fixes_vulnerability_id_vulnerabilities"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_client_fixes")),
        sa.UniqueConstraint("id", "organization_id", name="uq_client_fixes_id_org"),
        sa.UniqueConstraint("organization_id", "identity", name="uq_client_fixes_identity"),
        sa.UniqueConstraint("organization_id", "number", name="uq_client_fixes_number"),
    )
    op.create_index(
        "ix_client_fixes_org_status", "client_fixes", ["organization_id", "status"], unique=False
    )
    op.create_index(
        "ix_client_fixes_vulnerability", "client_fixes", ["vulnerability_id"], unique=False
    )
    op.create_table(
        "client_fix_events",
        sa.Column("client_fix_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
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
            name=op.f("fk_client_fix_events_actor_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["client_fix_id", "organization_id"],
            ["client_fixes.id", "client_fixes.organization_id"],
            name="fk_client_fix_events_entry",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_client_fix_events")),
    )
    op.create_index(
        "ix_client_fix_events_entry",
        "client_fix_events",
        ["client_fix_id", "created_at"],
        unique=False,
    )
    op.create_table(
        "client_fix_shares",
        sa.Column("client_fix_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "SHARED",
                "CHECKED",
                "WITHDRAWN",
                "UNUSED",
                name="client_fix_share_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("shared_by_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "shared_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("ended_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("seen", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(status = 'SHARED') = (ended_at IS NULL)",
            name=op.f("ck_client_fix_shares_ended_when_final"),
        ),
        sa.ForeignKeyConstraint(
            ["audit_id", "organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_client_fix_shares_audit",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["client_fix_id", "organization_id"],
            ["client_fixes.id", "client_fixes.organization_id"],
            name="fk_client_fix_shares_entry",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["ended_by_user_id"],
            ["users.id"],
            name=op.f("fk_client_fix_shares_ended_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["shared_by_user_id"],
            ["users.id"],
            name=op.f("fk_client_fix_shares_shared_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_client_fix_shares")),
    )
    op.create_index(
        "ix_client_fix_shares_audit", "client_fix_shares", ["audit_id", "status"], unique=False
    )
    op.create_index(
        "uq_client_fix_shares_active",
        "client_fix_shares",
        ["client_fix_id", "audit_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('SHARED', 'CHECKED')"),
    )
    op.create_table(
        "client_fix_updates",
        sa.Column("client_fix_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column(
            "kind",
            sa.Enum(
                "progress",
                "due_date",
                "done",
                "reopen",
                name="client_fix_update_kind",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("proposed_due_date", sa.Date(), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "OPEN",
                "APPLIED",
                "DECLINED",
                "NOTED",
                name="risk_update_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("author_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("reviewed_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(kind = 'due_date') = (proposed_due_date IS NOT NULL)",
            name=op.f("ck_client_fix_updates_date_when_proposed"),
        ),
        sa.CheckConstraint(
            "kind = 'due_date' OR status = 'NOTED'",
            name=op.f("ck_client_fix_updates_only_dates_decided"),
        ),
        sa.ForeignKeyConstraint(
            ["author_user_id"],
            ["users.id"],
            name=op.f("fk_client_fix_updates_author_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["client_fix_id", "organization_id"],
            ["client_fixes.id", "client_fixes.organization_id"],
            name="fk_client_fix_updates_entry",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by_user_id"],
            ["users.id"],
            name=op.f("fk_client_fix_updates_reviewed_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_client_fix_updates")),
    )
    op.create_index(
        "ix_client_fix_updates_entry",
        "client_fix_updates",
        ["client_fix_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "uq_client_fix_updates_open",
        "client_fix_updates",
        ["client_fix_id"],
        unique=True,
        postgresql_where=sa.text("status = 'OPEN'"),
    )
    op.create_table(
        "client_fix_occurrences",
        sa.Column("client_fix_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=True),
        sa.Column("match_id", sa.Uuid(), nullable=True),
        sa.Column(
            "severity",
            sa.Enum(
                "info",
                "low",
                "medium",
                "high",
                "critical",
                name="finding_severity",
                native_enum=False,
                length=32,
            ),
            nullable=True,
        ),
        sa.Column(
            "priority",
            sa.Enum(
                "P1",
                "P2",
                "P3",
                "P4",
                "UNSET",
                name="remediation_priority",
                native_enum=False,
                length=32,
            ),
            nullable=True,
        ),
        sa.Column("cvss_score", sa.Numeric(precision=3, scale=1), nullable=True),
        sa.Column("kev_listed", sa.Boolean(), nullable=True),
        sa.Column("owner_name", sa.String(length=200), nullable=True),
        sa.Column(
            "left_as",
            sa.Enum(
                "OPEN",
                "IN_PROGRESS",
                "DECLARED_FIXED",
                "ACCEPTED",
                "VERIFIED",
                name="client_fix_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("concluded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(finding_id IS NULL) <> (match_id IS NULL)",
            name=op.f("ck_client_fix_occurrences_one_source"),
        ),
        sa.ForeignKeyConstraint(
            ["audit_id", "organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_client_fix_occurrences_audit",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["client_fix_id", "organization_id"],
            ["client_fixes.id", "client_fixes.organization_id"],
            name="fk_client_fix_occurrences_entry",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id", "audit_id", "organization_id"],
            [
                "technical_findings.id",
                "technical_findings.audit_id",
                "technical_findings.organization_id",
            ],
            name="fk_client_fix_occurrences_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["match_id", "audit_id", "organization_id"],
            [
                "vulnerability_matches.id",
                "vulnerability_matches.audit_id",
                "vulnerability_matches.organization_id",
            ],
            name="fk_client_fix_occurrences_match",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_client_fix_occurrences")),
        sa.UniqueConstraint("finding_id", name="uq_client_fix_occurrences_finding"),
        sa.UniqueConstraint("match_id", name="uq_client_fix_occurrences_match"),
    )
    op.create_index(
        "ix_client_fix_occurrences_audit", "client_fix_occurrences", ["audit_id"], unique=False
    )
    op.create_index(
        "ix_client_fix_occurrences_entry",
        "client_fix_occurrences",
        ["client_fix_id", "concluded_at"],
        unique=False,
    )
    op.create_table(
        "client_fix_verifications",
        sa.Column("client_fix_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "result",
            sa.Enum(
                "FIXED",
                "NOT_FIXED",
                "NOT_VERIFIED",
                name="client_fix_result",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("evidence_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("file_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("retest_id", sa.Uuid(), nullable=True),
        sa.Column("verified_by_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "result <> 'FIXED' OR retest_id IS NOT NULL OR jsonb_array_length(evidence_ids) + jsonb_array_length(file_ids) > 0",
            name=op.f("ck_client_fix_verifications_fixed_needs_evidence"),
        ),
        sa.ForeignKeyConstraint(
            ["audit_id", "organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_client_fix_verifications_audit",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["client_fix_id", "organization_id"],
            ["client_fixes.id", "client_fixes.organization_id"],
            name="fk_client_fix_verifications_entry",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["retest_id"],
            ["vulnerability_retests.id"],
            name=op.f("fk_client_fix_verifications_retest_id_vulnerability_retests"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["verified_by_user_id"],
            ["users.id"],
            name=op.f("fk_client_fix_verifications_verified_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_client_fix_verifications")),
        sa.UniqueConstraint("retest_id", name="uq_client_fix_verifications_retest"),
    )
    op.create_index(
        "ix_client_fix_verifications_entry",
        "client_fix_verifications",
        ["client_fix_id", "created_at"],
        unique=False,
    )
    # ### end Alembic commands ###
    op.execute(GUARD)
    for table in GUARDED:
        op.execute(f"""
            CREATE TRIGGER {table}_guard
            BEFORE INSERT OR UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION client_fix_guard();
        """)
        op.execute(f"""
            CREATE TRIGGER {table}_no_truncate
            BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION client_fix_guard();
        """)
    # The argument is the one column that may become NULL; occurrences have none.
    for table, column in (
        ("client_fix_events", "actor_user_id"),
        ("client_fix_verifications", "verified_by_user_id"),
        ("client_fix_occurrences", "id"),
    ):
        op.execute(f"""
            CREATE TRIGGER {table}_no_update_delete
            BEFORE UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION vuln_append_only_guard('{column}');
        """)
        op.execute(f"""
            CREATE TRIGGER {table}_no_truncate
            BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION vuln_append_only_guard('{column}');
        """)


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("DELETE FROM operation_files WHERE owner_kind = 'client_fix'")
    # ### commands auto generated by Alembic - please adjust! ###
    op.drop_index("ix_client_fix_verifications_entry", table_name="client_fix_verifications")
    op.drop_table("client_fix_verifications")
    op.drop_index("ix_client_fix_occurrences_entry", table_name="client_fix_occurrences")
    op.drop_index("ix_client_fix_occurrences_audit", table_name="client_fix_occurrences")
    op.drop_table("client_fix_occurrences")
    op.drop_index(
        "uq_client_fix_updates_open",
        table_name="client_fix_updates",
        postgresql_where=sa.text("status = 'OPEN'"),
    )
    op.drop_index("ix_client_fix_updates_entry", table_name="client_fix_updates")
    op.drop_table("client_fix_updates")
    op.drop_index(
        "uq_client_fix_shares_active",
        table_name="client_fix_shares",
        postgresql_where=sa.text("status IN ('SHARED', 'CHECKED')"),
    )
    op.drop_index("ix_client_fix_shares_audit", table_name="client_fix_shares")
    op.drop_table("client_fix_shares")
    op.drop_index("ix_client_fix_events_entry", table_name="client_fix_events")
    op.drop_table("client_fix_events")
    op.drop_index("ix_client_fixes_vulnerability", table_name="client_fixes")
    op.drop_index("ix_client_fixes_org_status", table_name="client_fixes")
    op.drop_table("client_fixes")
    op.drop_constraint("uq_vuln_match_id_audit_org", "vulnerability_matches", type_="unique")
    op.drop_constraint("uq_finding_id_audit_org", "technical_findings", type_="unique")
    op.execute("DROP FUNCTION IF EXISTS client_fix_guard()")
    # ### end Alembic commands ###
