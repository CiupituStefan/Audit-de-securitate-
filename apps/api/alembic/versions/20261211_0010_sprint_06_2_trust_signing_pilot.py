"""Sprint 06.2: EU trusted lists, signing stages, signer identity, DB integrity.

* ``trusted_list_snapshots`` / ``trusted_list_services`` (append-only): every LOTL and
  national trusted list download, accepted or refused, with the checks made; the
  services of accepted lists.
* ``db_integrity_baselines`` (append-only, written by the migrator only: READ_ONLY class
  for the application roles): hashes of functions, triggers, privileges and role
  attributes, compared by the watchdog (R27).
* ``report_signer_profiles``: who may sign for an audit provider with a provider; the
  certificate identifier is kept only as a SHA-256. Never deleted, revoked once, never
  self-registered.
* ``report_signing_policies``: one row per provider organisation (signer rule).
* ``report_signatures``: ``stage`` REQUESTED -> PROVIDER_AUTHORIZATION ->
  SIGNATURE_PROCESSING -> SIGNED / FAILED / CANCELLED (only forward); the document hash
  the requester confirmed (must equal the approved PDF); the signer profile (required
  for every provider except the test-only sandbox, active, of the requester, of the
  report's provider organisation); the policy applied; the independent validation.
  A signature of a real provider is SIGNED only with an independent validation
  TOTAL_PASSED, and qualified only if that validation says QESig.
* Publication (``report_versions_publication_guard``): the sandbox (test only) or a
  qualified signature with an independent validation TOTAL_PASSED / QESig.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-11
"""

import importlib.util
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0010"
down_revision: str | Sequence[str] | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APPEND_ONLY = ("trusted_list_snapshots", "trusted_list_services", "db_integrity_baselines")


def _rev_0009():  # type: ignore[no-untyped-def]
    path = Path(__file__).with_name("20261211_0009_sprint_06_1_production_hardening.py")
    spec = importlib.util.spec_from_file_location("rev_0009", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SIGNATURES_GUARD = """
    CREATE OR REPLACE FUNCTION report_signatures_guard() RETURNS trigger AS $$
    DECLARE
        tracking text[] := ARRAY['external_ref', 'provider_status', 'attempts',
                                 'last_checked_at', 'request_ref', 'stage'];
        completion text[] := ARRAY['external_ref', 'provider_status', 'attempts',
                                   'last_checked_at', 'request_ref', 'stage', 'status',
                                   'signature', 'signature_algorithm', 'certificate',
                                   'error_code', 'completed_at', 'signed_document_key',
                                   'signed_document_sha256', 'validation', 'validated_at',
                                   'qualified', 'legal_effect', 'independent_validation',
                                   'independent_validated_at', 'cancelled_by_user_id'];
        ranks text[] := ARRAY['REQUESTED', 'PROVIDER_AUTHORIZATION', 'SIGNATURE_PROCESSING'];
        real_provider boolean := NEW.provider <> 'sandbox'
                                 AND NEW.confirmed_document_sha256 IS NOT NULL;
    BEGIN
        IF TG_OP = 'UPDATE' AND OLD.status = 'PENDING' AND NEW.attempts >= OLD.attempts THEN
            IF NEW.status = 'PENDING'
               AND (to_jsonb(NEW) - tracking) = (to_jsonb(OLD) - tracking) THEN
                IF array_position(ranks, NEW.stage) IS NULL
                   OR array_position(ranks, NEW.stage) < array_position(ranks, OLD.stage) THEN
                    RAISE EXCEPTION 'signing stages only move forward'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                RETURN NEW;
            END IF;
            IF NEW.status IN ('SIGNED', 'FAILED')
               AND (to_jsonb(NEW) - completion) = (to_jsonb(OLD) - completion) THEN
                IF (NEW.status = 'SIGNED' AND NEW.stage <> 'SIGNED')
                   OR (NEW.status = 'FAILED' AND NEW.stage NOT IN ('FAILED', 'CANCELLED'))
                   OR (NEW.cancelled_by_user_id IS NOT NULL AND NEW.stage <> 'CANCELLED') THEN
                    RAISE EXCEPTION 'the signing stage must match the outcome'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.status = 'SIGNED' AND (NEW.validated_at IS NULL
                       OR NEW.validation ->> 'result' IS DISTINCT FROM 'PASSED') THEN
                    RAISE EXCEPTION 'a signature is SIGNED only after a passed validation'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.status = 'SIGNED' AND real_provider AND (
                       NEW.independent_validated_at IS NULL
                       OR NEW.independent_validation ->> 'indication'
                          IS DISTINCT FROM 'TOTAL_PASSED') THEN
                    RAISE EXCEPTION 'a signature is SIGNED only after a passed independent validation'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.qualified AND (NEW.status <> 'SIGNED'
                       OR NEW.validation ->> 'qualified' IS DISTINCT FROM 'true'
                       OR (real_provider AND NEW.independent_validation ->> 'qualification'
                           IS DISTINCT FROM 'QESig')) THEN
                    RAISE EXCEPTION 'qualified only as the result of the platform validation'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                RETURN NEW;
            END IF;
        END IF;
        RAISE EXCEPTION 'report signatures are immutable once completed (operation % blocked)',
            TG_OP USING ERRCODE = 'insufficient_privilege';
    END;
    $$ LANGUAGE plpgsql;
"""

SIGNATURES_INSERT_EXTRA = """
        IF NEW.stage <> 'REQUESTED'
           OR NEW.confirmed_document_sha256 IS DISTINCT FROM NEW.artifact_sha256
           OR NEW.independent_validation <> '{}'::jsonb
           OR NEW.independent_validated_at IS NOT NULL
           OR NEW.cancelled_by_user_id IS NOT NULL THEN
            RAISE EXCEPTION 'a signature request starts REQUESTED, for the confirmed document'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.provider <> 'sandbox' AND NEW.signer_profile_id IS NULL THEN
            RAISE EXCEPTION 'a signer profile is required for this provider'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.signer_profile_id IS NOT NULL AND NOT EXISTS (
               SELECT 1 FROM report_signer_profiles p
               JOIN reports r ON r.id = v.report_id
               WHERE p.id = NEW.signer_profile_id
                 AND p.user_id = NEW.requested_by_user_id
                 AND p.provider = NEW.provider
                 AND p.organization_id = r.provider_organization_id
                 AND p.revoked_at IS NULL) THEN
            RAISE EXCEPTION 'the signer profile is not an active profile of the requester'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
"""

SIGNER_PROFILES_GUARD = """
    CREATE OR REPLACE FUNCTION report_signer_profiles_guard() RETURNS trigger AS $$
    BEGIN
        IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
           AND NEW.revoked_by_user_id IS NOT NULL
           AND (to_jsonb(NEW) - ARRAY['revoked_at', 'revoked_by_user_id'])
               = (to_jsonb(OLD) - ARRAY['revoked_at', 'revoked_by_user_id']) THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'signer profiles are only revoked, once (operation % blocked)', TG_OP
            USING ERRCODE = 'insufficient_privilege';
    END;
    $$ LANGUAGE plpgsql;
"""

PUBLICATION_GUARD = """
    CREATE OR REPLACE FUNCTION report_versions_publication_guard() RETURNS trigger AS $$
    BEGIN
        IF NEW.status = 'PUBLISHED' AND OLD.status <> 'PUBLISHED' AND NOT EXISTS (
               SELECT 1 FROM report_signatures s
               WHERE s.version_id = NEW.id AND s.status = 'SIGNED'
                 AND s.artifact_sha256 = NEW.artifact_pdf_sha256
                 AND (s.provider = 'sandbox'
                      OR (s.qualified
                          AND s.independent_validation ->> 'indication' = 'TOTAL_PASSED'
                          AND s.independent_validation ->> 'qualification' = 'QESig'))) THEN
            RAISE EXCEPTION 'publication requires a qualified signature that passed independent validation'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
"""


def upgrade() -> None:
    """Upgrade schema."""
    # ### commands auto generated by Alembic - please adjust! ###
    op.create_table(
        "db_integrity_baselines",
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("objects", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("recorded_by", sa.String(length=63), nullable=False),
        sa.Column("schema_revision", sa.String(length=32), nullable=True),
        sa.Column(
            "recorded_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_db_integrity_baselines")),
    )
    op.create_table(
        "trusted_list_snapshots",
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("territory", sa.String(length=8), nullable=False),
        sa.Column("location", sa.String(length=500), nullable=False),
        sa.Column("status", sa.String(length=10), nullable=False),
        sa.Column("reason", sa.String(length=300), nullable=True),
        sa.Column("sequence_number", sa.Integer(), nullable=True),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_update", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column("size", sa.Integer(), nullable=True),
        sa.Column("signer_sha256", sa.String(length=64), nullable=True),
        sa.Column("signer_subject", sa.Text(), nullable=True),
        sa.Column("verified_with", sa.String(length=300), nullable=True),
        sa.Column("parent_id", sa.Uuid(), nullable=True),
        sa.Column("content", sa.LargeBinary(), nullable=True),
        sa.Column("service_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "checks",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "kind IN ('LOTL', 'TL')", name=op.f("ck_trusted_list_snapshots_kind_values")
        ),
        sa.CheckConstraint(
            "status <> 'ACCEPTED' OR (sha256 IS NOT NULL AND signer_sha256 IS NOT NULL "
            "AND content IS NOT NULL AND sequence_number IS NOT NULL)",
            name=op.f("ck_trusted_list_snapshots_accepted_is_complete"),
        ),
        sa.CheckConstraint(
            "status IN ('ACCEPTED', 'REJECTED')",
            name=op.f("ck_trusted_list_snapshots_status_values"),
        ),
        sa.ForeignKeyConstraint(
            ["parent_id"],
            ["trusted_list_snapshots.id"],
            name=op.f("fk_trusted_list_snapshots_parent_id_trusted_list_snapshots"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_trusted_list_snapshots")),
    )
    op.create_index(
        "ix_trusted_list_snapshots_latest",
        "trusted_list_snapshots",
        ["kind", "territory", "fetched_at"],
        unique=False,
    )
    op.create_table(
        "report_signer_profiles",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(length=40), nullable=False),
        sa.Column("identifier_sha256", sa.String(length=64), nullable=False),
        sa.Column("identifier_hint", sa.String(length=20), nullable=False),
        sa.Column("registered_by_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "registered_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "identifier_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_report_signer_profiles_identifier_format"),
        ),
        sa.CheckConstraint(
            "registered_by_user_id <> user_id",
            name=op.f("ck_report_signer_profiles_not_self_registered"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_report_signer_profiles_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["registered_by_user_id"],
            ["users.id"],
            name=op.f("fk_report_signer_profiles_registered_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_user_id"],
            ["users.id"],
            name=op.f("fk_report_signer_profiles_revoked_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_report_signer_profiles_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_report_signer_profiles")),
    )
    op.create_index(
        "uq_report_signer_profiles_active",
        "report_signer_profiles",
        ["organization_id", "user_id", "provider"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_table(
        "report_signing_policies",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("signer_rule", sa.String(length=30), nullable=False),
        sa.Column("require_signer_profile", sa.Boolean(), nullable=False),
        sa.Column("updated_by_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "signer_rule IN ('ANY_REPORT_MANAGER', 'APPROVER', 'NOT_APPROVER')",
            name=op.f("ck_report_signing_policies_signer_rule_values"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_report_signing_policies_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_user_id"],
            ["users.id"],
            name=op.f("fk_report_signing_policies_updated_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("organization_id", name=op.f("pk_report_signing_policies")),
    )
    op.create_table(
        "trusted_list_services",
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("territory", sa.String(length=8), nullable=False),
        sa.Column("tsp_name", sa.Text(), nullable=False),
        sa.Column("tsp_trade_names", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("service_type", sa.String(length=200), nullable=False),
        sa.Column("service_name", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=200), nullable=False),
        sa.Column("status_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("additional", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("qualifiers", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("certificate_sha256", postgresql.ARRAY(sa.String(length=64)), nullable=False),
        sa.Column("certificates", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("certificate_subjects", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("subject_names", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("skis", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("history", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["snapshot_id"],
            ["trusted_list_snapshots.id"],
            name=op.f("fk_trusted_list_services_snapshot_id_trusted_list_snapshots"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_trusted_list_services")),
    )
    op.create_index(
        "ix_trusted_list_services_cert",
        "trusted_list_services",
        ["certificate_sha256"],
        unique=False,
        postgresql_using="gin",
    )
    op.create_index(
        "ix_trusted_list_services_snapshot",
        "trusted_list_services",
        ["snapshot_id", "service_type"],
        unique=False,
    )
    op.add_column(
        "report_signatures",
        sa.Column(
            "stage", sa.String(length=30), server_default=sa.text("'REQUESTED'"), nullable=False
        ),
    )
    op.add_column(
        "report_signatures",
        sa.Column("confirmed_document_sha256", sa.String(length=64), nullable=True),
    )
    op.add_column("report_signatures", sa.Column("signer_profile_id", sa.Uuid(), nullable=True))
    op.add_column(
        "report_signatures",
        sa.Column(
            "signing_policy",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
    )
    op.add_column(
        "report_signatures",
        sa.Column(
            "independent_validation",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
    )
    op.add_column(
        "report_signatures",
        sa.Column("independent_validated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("report_signatures", sa.Column("cancelled_by_user_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_report_signatures_cancelled_by_user_id_users"),
        "report_signatures",
        "users",
        ["cancelled_by_user_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        op.f("fk_report_signatures_signer_profile_id_report_signer_profiles"),
        "report_signatures",
        "report_signer_profiles",
        ["signer_profile_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    # ### end Alembic commands ###
    op.create_check_constraint(
        op.f("ck_report_signatures_stage_values"),
        "report_signatures",
        "stage IN ('REQUESTED', 'PROVIDER_AUTHORIZATION', 'SIGNATURE_PROCESSING', "
        "'SIGNED', 'FAILED', 'CANCELLED')",
    )
    # Completed signatures from before this revision get the stage of their outcome
    # (the guard is replaced afterwards; the old one allows no update of completed rows,
    # so it is disabled for this one statement).
    op.execute("ALTER TABLE report_signatures DISABLE TRIGGER report_signatures_guard")
    op.execute(
        "UPDATE report_signatures SET stage = CASE status WHEN 'SIGNED' THEN 'SIGNED' "
        "WHEN 'FAILED' THEN 'FAILED' ELSE 'REQUESTED' END"
    )
    op.execute("ALTER TABLE report_signatures ENABLE TRIGGER report_signatures_guard")

    rev9 = _rev_0009()
    op.execute(SIGNATURES_GUARD)
    insert_guard = (
        rev9._SIGNATURES_INSERT_HEAD
        + """
        IF NEW.qualified OR NEW.validated_at IS NOT NULL OR NEW.signature IS NOT NULL THEN
            RAISE EXCEPTION 'a signature request starts unsigned and unvalidated'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
"""
        + SIGNATURES_INSERT_EXTRA
        + rev9._SIGNATURES_INSERT_TAIL
    )
    op.execute(insert_guard)
    op.execute(SIGNER_PROFILES_GUARD)
    op.execute("""
        CREATE TRIGGER report_signer_profiles_guard
        BEFORE UPDATE OR DELETE ON report_signer_profiles
        FOR EACH ROW EXECUTE FUNCTION report_signer_profiles_guard();
    """)
    op.execute("""
        CREATE TRIGGER report_signer_profiles_no_truncate
        BEFORE TRUNCATE ON report_signer_profiles
        FOR EACH STATEMENT EXECUTE FUNCTION vuln_append_only_guard('id');
    """)
    op.execute(PUBLICATION_GUARD)
    op.execute("""
        CREATE TRIGGER report_versions_publication_guard
        BEFORE UPDATE ON report_versions
        FOR EACH ROW EXECUTE FUNCTION report_versions_publication_guard();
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
    op.execute(rev9.PIN_SEARCH_PATH.format(value="SET search_path = pg_catalog, public, pg_temp"))


def downgrade() -> None:
    """Downgrade schema."""
    rev9 = _rev_0009()
    for table in APPEND_ONLY:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update_delete ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
    op.execute("DROP TRIGGER IF EXISTS report_versions_publication_guard ON report_versions")
    op.execute("DROP FUNCTION IF EXISTS report_versions_publication_guard()")
    for trig in ("guard", "no_truncate"):
        op.execute(
            f"DROP TRIGGER IF EXISTS report_signer_profiles_{trig} ON report_signer_profiles"
        )
    op.execute("DROP FUNCTION IF EXISTS report_signer_profiles_guard()")
    # Back to the Sprint 06.1 guards (same text as migration 0009).
    op.execute(rev9.SIGNATURES_GUARD)
    op.execute(rev9.SIGNATURES_INSERT_GUARD)
    op.drop_constraint(
        op.f("ck_report_signatures_stage_values"), "report_signatures", type_="check"
    )
    # ### commands auto generated by Alembic - please adjust! ###
    op.drop_constraint(
        op.f("fk_report_signatures_signer_profile_id_report_signer_profiles"),
        "report_signatures",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("fk_report_signatures_cancelled_by_user_id_users"),
        "report_signatures",
        type_="foreignkey",
    )
    op.drop_column("report_signatures", "cancelled_by_user_id")
    op.drop_column("report_signatures", "independent_validated_at")
    op.drop_column("report_signatures", "independent_validation")
    op.drop_column("report_signatures", "signing_policy")
    op.drop_column("report_signatures", "signer_profile_id")
    op.drop_column("report_signatures", "confirmed_document_sha256")
    op.drop_column("report_signatures", "stage")
    op.drop_index("ix_trusted_list_services_snapshot", table_name="trusted_list_services")
    op.drop_index(
        "ix_trusted_list_services_cert",
        table_name="trusted_list_services",
        postgresql_using="gin",
    )
    op.drop_table("trusted_list_services")
    op.drop_table("report_signing_policies")
    op.drop_index(
        "uq_report_signer_profiles_active",
        table_name="report_signer_profiles",
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.drop_table("report_signer_profiles")
    op.drop_index("ix_trusted_list_snapshots_latest", table_name="trusted_list_snapshots")
    op.drop_table("trusted_list_snapshots")
    op.drop_table("db_integrity_baselines")
    # ### end Alembic commands ###
