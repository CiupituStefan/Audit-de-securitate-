"""Sprint 17: compliance that can be proven and followed.

New tables: ``audit_control_lists`` (the list an audit uses for a framework, append-only),
``control_list_offers`` (a client's list offered to one audit; trigger
``control_list_offer_guard``: withdrawn once, never deleted) and
``compliance_assessment_sources`` (what a conclusion rests on, append-only).

``compliance_assessments`` gains the deferred trigger ``compliance_needs_source``: a new
"compliant" or "partially compliant" conclusion must have a source when its transaction
commits, and a new "not compliant" or "partially compliant" one a recommendation. The
trigger runs on INSERT only, so the assessments recorded earlier stay as they are.

The client's list of problems to fix takes a third kind, ``compliance``: two columns on
``client_fixes``, two on ``client_fix_occurrences``, one on ``client_fix_verifications``.
No row is created or changed.

The downgrade removes the entries of the third kind, with what the client recorded on
them, and the new tables. Assessments and reports stay.

Revision ID: 0022
Revises: 0021
Create Date: 2026-12-29 18:34:48.807995

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0022"
down_revision: str | Sequence[str] | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Every function: fixed search_path, invoker rights (see tests/test_db_roles.py).

# As in revision 0021; only the frozen columns of an entry differ (%IDENTITY%).
FIX_GUARD = """
CREATE OR REPLACE FUNCTION client_fix_guard() RETURNS trigger AS $$
DECLARE
    o jsonb;
    n jsonb;
    users text[] := ARRAY['shared_by_user_id', 'ended_by_user_id', 'author_user_id',
                          'reviewed_by_user_id'];
    identity_of text[] := ARRAY['id', 'organization_id', 'number', 'kind', 'identity',
                                'rule_id', 'vulnerability_id', 'created_at'%IDENTITY%];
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

OFFER_GUARD = """
CREATE FUNCTION control_list_offer_guard() RETURNS trigger AS $$
DECLARE
    may_change text[] := ARRAY['status', 'withdrawn_by_user_id', 'withdrawn_at'];
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'OFFERED' THEN
            RAISE EXCEPTION 'an offer cannot start as %', NEW.status
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'offers are withdrawn, never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.status <> 'OFFERED'
       OR (to_jsonb(NEW) - may_change) IS DISTINCT FROM (to_jsonb(OLD) - may_change) THEN
        RAISE EXCEPTION 'an offer can only be withdrawn, once'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

NEEDS_SOURCE = """
CREATE FUNCTION compliance_needs_source() RETURNS trigger AS $$
BEGIN
    IF NEW.status IN ('COMPLIANT', 'PARTIALLY_COMPLIANT') AND NOT EXISTS (
        SELECT 1 FROM compliance_assessment_sources s WHERE s.assessment_id = NEW.id)
    THEN
        RAISE EXCEPTION 'a compliant conclusion needs a source'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.status IN ('NON_COMPLIANT', 'PARTIALLY_COMPLIANT')
       AND length(btrim(coalesce(NEW.recommendation, ''))) = 0 THEN
        RAISE EXCEPTION 'a non-compliance needs a recommendation'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

# Whose list an audit may use, and that its conclusions name no other (the second function
# replaces the one of migration 0009, which knew only the client's lists).
LIST_GUARD = """
CREATE FUNCTION audit_control_list_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.catalog_id IS NOT NULL AND NOT EXISTS (
           SELECT 1 FROM compliance_catalogs c JOIN audits a ON a.id = NEW.audit_id
           WHERE c.id = NEW.catalog_id AND c.framework = NEW.framework
             AND (c.organization_id = a.provider_organization_id
                  OR EXISTS (SELECT 1 FROM control_list_offers o
                             WHERE o.audit_id = a.id AND o.catalog_id = c.id
                               AND o.status = 'OFFERED'))) THEN
        RAISE EXCEPTION 'the list is not available to this audit'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""
ASSESSMENT_GUARD = """
CREATE OR REPLACE FUNCTION compliance_assessments_insert_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.catalog_id IS NOT NULL AND NOT EXISTS (
           SELECT 1 FROM compliance_catalogs c
           JOIN compliance_catalog_controls x ON x.catalog_id = c.id
           WHERE c.id = NEW.catalog_id AND x.control_id = NEW.control_id
             AND c.framework = NEW.framework
             AND c.verification_status <> 'REJECTED'
             AND (c.organization_id IS NULL
                  OR %OWN%)) THEN
        RAISE EXCEPTION 'the control is not in a catalogue available to this organisation'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""
OWN_BEFORE = "c.organization_id = NEW.organization_id"
OWN_NOW = """EXISTS (SELECT 1 FROM audit_control_lists l
                             WHERE l.audit_id = NEW.audit_id AND l.framework = NEW.framework
                               AND l.catalog_id = c.id)"""

KIND_CHECK = "num_nonnulls(framework, control_id) = CASE WHEN kind = 'compliance' THEN 2 ELSE 0 END"
EVIDENCE_CHECK = (
    "result <> 'FIXED' OR retest_id IS NOT NULL {also}"
    "OR jsonb_array_length(evidence_ids) + jsonb_array_length(file_ids) > 0"
)
APPEND_ONLY = ("audit_control_lists", "compliance_assessment_sources")
FIX_TABLES = (
    "client_fix_events",
    "client_fix_shares",
    "client_fix_updates",
    "client_fix_verifications",
    "client_fix_occurrences",
    "client_fixes",
)


def upgrade() -> None:
    """Upgrade schema."""
    op.create_unique_constraint(
        "uq_compliance_id_audit_org",
        "compliance_assessments",
        ["id", "audit_id", "organization_id"],
    )
    op.create_unique_constraint(
        "uq_compliance_catalogs_id_org", "compliance_catalogs", ["id", "organization_id"]
    )
    op.create_table(
        "audit_control_lists",
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("framework", sa.String(length=32), nullable=False),
        sa.Column("catalog_id", sa.Uuid(), nullable=True),
        sa.Column("list_version", sa.String(length=60), nullable=False),
        sa.Column("fixed_by_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "fixed_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["audit_id", "organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_audit_control_lists_audit",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["catalog_id"],
            ["compliance_catalogs.id"],
            name=op.f("fk_audit_control_lists_catalog_id_compliance_catalogs"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["fixed_by_user_id"],
            ["users.id"],
            name=op.f("fk_audit_control_lists_fixed_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_control_lists")),
        sa.UniqueConstraint("audit_id", "framework", name="uq_audit_control_lists_framework"),
    )
    op.create_index(
        "ix_audit_control_lists_catalog", "audit_control_lists", ["catalog_id"], unique=False
    )
    op.create_table(
        "control_list_offers",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("catalog_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("offered_by_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "offered_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("withdrawn_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("withdrawn_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(status = 'WITHDRAWN') = (withdrawn_at IS NOT NULL)",
            name=op.f("ck_control_list_offers_withdrawn_dated"),
        ),
        sa.CheckConstraint(
            "status IN ('OFFERED','WITHDRAWN')", name=op.f("ck_control_list_offers_status_known")
        ),
        sa.ForeignKeyConstraint(
            ["audit_id", "organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_control_list_offers_audit",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["catalog_id", "organization_id"],
            ["compliance_catalogs.id", "compliance_catalogs.organization_id"],
            name="fk_control_list_offers_catalog",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["offered_by_user_id"],
            ["users.id"],
            name=op.f("fk_control_list_offers_offered_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["withdrawn_by_user_id"],
            ["users.id"],
            name=op.f("fk_control_list_offers_withdrawn_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_control_list_offers")),
    )
    op.create_index(
        "ix_control_list_offers_catalog", "control_list_offers", ["catalog_id"], unique=False
    )
    op.create_index(
        "uq_control_list_offers_active",
        "control_list_offers",
        ["audit_id", "catalog_id"],
        unique=True,
        postgresql_where=sa.text("status = 'OFFERED'"),
    )
    op.create_table(
        "compliance_assessment_sources",
        sa.Column("assessment_id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=True),
        sa.Column("label", sa.String(length=300), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column("method", sa.String(length=20), nullable=True),
        sa.Column("observed_on", sa.Date(), nullable=True),
        sa.Column("observed_who", sa.String(length=200), nullable=True),
        sa.Column("observed_text", sa.Text(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(kind = 'observation') = (source_id IS NULL)",
            name=op.f("ck_compliance_assessment_sources_source_unless_seen"),
        ),
        sa.CheckConstraint(
            "CASE WHEN kind = 'observation' THEN num_nonnulls(method, observed_on, observed_who, observed_text) = 4 AND method IN ('interview','inspection') AND length(observed_text) >= 10 ELSE num_nonnulls(method, observed_on, observed_who, observed_text) = 0 END",
            name=op.f("ck_compliance_assessment_sources_observation_complete"),
        ),
        sa.CheckConstraint(
            "kind IN ('evidence','document','answer','observation')",
            name=op.f("ck_compliance_assessment_sources_kind_known"),
        ),
        sa.CheckConstraint(
            "position >= 1", name=op.f("ck_compliance_assessment_sources_position_positive")
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id", "audit_id", "organization_id"],
            [
                "compliance_assessments.id",
                "compliance_assessments.audit_id",
                "compliance_assessments.organization_id",
            ],
            name="fk_compliance_sources_assessment",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_compliance_assessment_sources")),
        sa.UniqueConstraint(
            "assessment_id", "kind", "source_id", name="uq_compliance_sources_once"
        ),
        sa.UniqueConstraint("assessment_id", "position", name="uq_compliance_sources_position"),
    )
    op.create_index(
        "ix_compliance_sources_audit", "compliance_assessment_sources", ["audit_id"], unique=False
    )
    op.add_column("client_fix_occurrences", sa.Column("assessment_id", sa.Uuid(), nullable=True))
    op.add_column(
        "client_fix_occurrences",
        sa.Column(
            "conclusion",
            sa.Enum(
                "COMPLIANT",
                "PARTIALLY_COMPLIANT",
                "NON_COMPLIANT",
                "NOT_ASSESSED",
                "NOT_APPLICABLE",
                "INSUFFICIENT_EVIDENCE",
                name="compliance_status",
                native_enum=False,
                length=32,
            ),
            nullable=True,
        ),
    )
    op.create_unique_constraint(
        "uq_client_fix_occurrences_assessment", "client_fix_occurrences", ["assessment_id"]
    )
    op.create_foreign_key(
        "fk_client_fix_occurrences_assessment",
        "client_fix_occurrences",
        "compliance_assessments",
        ["assessment_id", "audit_id", "organization_id"],
        ["id", "audit_id", "organization_id"],
        ondelete="RESTRICT",
    )
    op.add_column("client_fix_verifications", sa.Column("assessment_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_client_fix_verifications_assessment",
        "client_fix_verifications",
        "compliance_assessments",
        ["assessment_id", "audit_id", "organization_id"],
        ["id", "audit_id", "organization_id"],
        ondelete="RESTRICT",
    )
    op.add_column("client_fixes", sa.Column("framework", sa.String(length=32), nullable=True))
    op.add_column("client_fixes", sa.Column("control_id", sa.String(length=40), nullable=True))
    # Checks, which autogenerate does not compare.
    op.create_check_constraint(
        op.f("ck_client_fixes_control_when_compliance"), "client_fixes", KIND_CHECK
    )
    op.drop_constraint(
        op.f("ck_client_fix_occurrences_one_source"), "client_fix_occurrences", type_="check"
    )
    op.create_check_constraint(
        op.f("ck_client_fix_occurrences_one_source"),
        "client_fix_occurrences",
        "num_nonnulls(finding_id, match_id, assessment_id) = 1",
    )
    op.create_check_constraint(
        op.f("ck_client_fix_occurrences_conclusion_when_assessed"),
        "client_fix_occurrences",
        "(assessment_id IS NULL) = (conclusion IS NULL)",
    )
    op.drop_constraint(
        op.f("ck_client_fix_verifications_fixed_needs_evidence"),
        "client_fix_verifications",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_client_fix_verifications_fixed_needs_evidence"),
        "client_fix_verifications",
        EVIDENCE_CHECK.format(also="OR assessment_id IS NOT NULL "),
    )

    op.execute(FIX_GUARD.replace("%IDENTITY%", ", 'framework', 'control_id'"))
    op.execute(OFFER_GUARD)
    op.execute("""
        CREATE TRIGGER control_list_offers_guard
        BEFORE INSERT OR UPDATE OR DELETE ON control_list_offers
        FOR EACH ROW EXECUTE FUNCTION control_list_offer_guard();
    """)
    op.execute("""
        CREATE TRIGGER control_list_offers_no_truncate
        BEFORE TRUNCATE ON control_list_offers
        FOR EACH STATEMENT EXECUTE FUNCTION control_list_offer_guard();
    """)
    op.execute(LIST_GUARD)
    op.execute("""
        CREATE TRIGGER audit_control_lists_guard
        BEFORE INSERT ON audit_control_lists
        FOR EACH ROW EXECUTE FUNCTION audit_control_list_guard();
    """)
    op.execute(ASSESSMENT_GUARD.replace("%OWN%", OWN_NOW))
    op.execute(NEEDS_SOURCE)
    op.execute("""
        CREATE CONSTRAINT TRIGGER compliance_assessments_needs_source
        AFTER INSERT ON compliance_assessments
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION compliance_needs_source();
    """)
    for table in APPEND_ONLY:
        op.execute(f"""
            CREATE TRIGGER {table}_no_update_delete
            BEFORE UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION vuln_append_only_guard('id');
        """)
        op.execute(f"""
            CREATE TRIGGER {table}_no_truncate
            BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION vuln_append_only_guard('id');
        """)


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("DROP TRIGGER compliance_assessments_needs_source ON compliance_assessments")
    op.execute("DROP FUNCTION compliance_needs_source()")
    op.execute(ASSESSMENT_GUARD.replace("%OWN%", OWN_BEFORE))
    # The earlier version cannot read entries of the third kind.
    mine = "(SELECT id FROM client_fixes WHERE kind = 'compliance')"
    op.execute(
        f"DELETE FROM operation_files WHERE owner_kind = 'client_fix' AND owner_id IN {mine}"
    )
    for table in FIX_TABLES:
        op.execute(f"ALTER TABLE {table} DISABLE TRIGGER USER")
        column = "id" if table == "client_fixes" else "client_fix_id"
        op.execute(f"DELETE FROM {table} WHERE {column} IN {mine}")
        op.execute(f"ALTER TABLE {table} ENABLE TRIGGER USER")
    op.drop_constraint(
        op.f("ck_client_fix_verifications_fixed_needs_evidence"),
        "client_fix_verifications",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_client_fix_occurrences_conclusion_when_assessed"),
        "client_fix_occurrences",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_client_fix_occurrences_one_source"), "client_fix_occurrences", type_="check"
    )
    op.drop_constraint(
        op.f("ck_client_fixes_control_when_compliance"), "client_fixes", type_="check"
    )
    op.drop_column("client_fixes", "control_id")
    op.drop_column("client_fixes", "framework")
    op.drop_constraint(
        "fk_client_fix_verifications_assessment", "client_fix_verifications", type_="foreignkey"
    )
    op.drop_column("client_fix_verifications", "assessment_id")
    op.drop_constraint(
        "fk_client_fix_occurrences_assessment", "client_fix_occurrences", type_="foreignkey"
    )
    op.drop_constraint(
        "uq_client_fix_occurrences_assessment", "client_fix_occurrences", type_="unique"
    )
    op.drop_column("client_fix_occurrences", "conclusion")
    op.drop_column("client_fix_occurrences", "assessment_id")
    op.drop_index("ix_compliance_sources_audit", table_name="compliance_assessment_sources")
    op.drop_table("compliance_assessment_sources")
    op.drop_index(
        "uq_control_list_offers_active",
        table_name="control_list_offers",
        postgresql_where=sa.text("status = 'OFFERED'"),
    )
    op.drop_index("ix_control_list_offers_catalog", table_name="control_list_offers")
    op.drop_table("control_list_offers")
    op.drop_index("ix_audit_control_lists_catalog", table_name="audit_control_lists")
    op.drop_table("audit_control_lists")
    op.drop_constraint("uq_compliance_catalogs_id_org", "compliance_catalogs", type_="unique")
    op.drop_constraint("uq_compliance_id_audit_org", "compliance_assessments", type_="unique")
    op.create_check_constraint(
        op.f("ck_client_fix_occurrences_one_source"),
        "client_fix_occurrences",
        "(finding_id IS NULL) <> (match_id IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_client_fix_verifications_fixed_needs_evidence"),
        "client_fix_verifications",
        EVIDENCE_CHECK.format(also=""),
    )
    op.execute(FIX_GUARD.replace("%IDENTITY%", ""))
    op.execute("DROP FUNCTION audit_control_list_guard()")
    op.execute("DROP FUNCTION control_list_offer_guard()")
