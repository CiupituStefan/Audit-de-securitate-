"""Sprint 06.1: production hardening of the reporting system.

* R27: every function of the schema gets a fixed ``search_path`` (``pg_catalog, public,
  pg_temp``); none is SECURITY DEFINER. Grants are applied separately
  (``python -m app.cli db-grants``, ``app/db/roles.py``).
* R29: ``report_render_jobs`` (one rendering by a worker) and their append-only events.
  ``report_render_jobs_guard``: never deleted; identity fixed; status QUEUED -> RUNNING
  -> COMPLETED / FAILED / CANCELLED (RUNNING -> QUEUED for a retry); results written
  once, on completion; finished jobs frozen except the purge marker of expired drafts.
  At most one active job per version, kind and format. On insert, the job's snapshot
  hash, report and organisation must be those of the version, and an approval job is
  accepted only while the version waits for approval.
* ``report_versions``: ``artifact_profile`` and ``artifact_validation`` (PDF/A result),
  written once on approval. A version approved from now on needs a COMPLETED approval
  job of the approver with exactly the stored artifact hashes and a stored PDF/A
  validation result. Versions approved before keep NULL (Sprint 06 pipeline).
* R24: ``report_signatures`` gets the columns of asynchronous providers. A PENDING
  request may update its tracking columns (provider status, attempts, external
  reference) and complete once, to SIGNED or FAILED. SIGNED requires a PASSED
  validation by the platform; ``qualified`` cannot be set on insert, only together with
  that validation. One PENDING request per version; idempotency keys are unique.
  Provider callbacks / polls are kept in ``report_signature_events`` (append-only; a
  provider event id is accepted once).
* Publication: PUBLISHED requires a SIGNED signature of the approved PDF that passed
  validation and is either qualified or the test-only sandbox (which the application
  refuses outside the test environment).
* R25: versioned compliance catalogues (``compliance_catalogs``, controls, events,
  mappings; all append-only). A catalogue without the source text cannot store control
  titles or text; mappings and assessments may only use catalogues visible to their
  organisation; an assessment's control must exist in its catalogue.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0009"
down_revision: str | Sequence[str] | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MUTABLE_0008 = (
    "status",
    "status_changed_at",
    "executive_summary",
    "auditor_conclusion",
    "recommendations",
    "limitations_note",
    "editor_user_ids",
    "submitted_by_user_id",
    "auditor_reviewed_by_user_id",
    "approved_by_user_id",
    "approved_at",
    "artifact_html_sha256",
    "artifact_html_key",
    "artifact_pdf_sha256",
    "artifact_pdf_key",
    "artifact_pdf_size",
    "published_by_user_id",
    "published_at",
)
MUTABLE_COLUMNS = (*MUTABLE_0008, "artifact_profile", "artifact_validation")
TRANSITION_PAIRS = (
    "DRAFT>AUDITOR_REVIEW",
    "DRAFT>SUPERSEDED",
    "AUDITOR_REVIEW>REVIEWER_APPROVAL",
    "AUDITOR_REVIEW>DRAFT",
    "AUDITOR_REVIEW>SUPERSEDED",
    "REVIEWER_APPROVAL>APPROVED",
    "REVIEWER_APPROVAL>DRAFT",
    "REVIEWER_APPROVAL>SUPERSEDED",
    "APPROVED>SIGNATURE_PENDING",
    "APPROVED>INVALIDATED",
    "SIGNATURE_PENDING>SIGNED",
    "SIGNATURE_PENDING>SIGNATURE_FAILED",
    "SIGNATURE_FAILED>SIGNATURE_PENDING",
    "SIGNATURE_FAILED>INVALIDATED",
    "SIGNED>PUBLISHED",
)
# Must stay identical to RENDER_JOB_TRANSITIONS in app/core/reports.py.
JOB_TRANSITION_PAIRS = (
    "QUEUED>RUNNING",
    "QUEUED>CANCELLED",
    "QUEUED>FAILED",
    "RUNNING>COMPLETED",
    "RUNNING>FAILED",
    "RUNNING>CANCELLED",
    "RUNNING>QUEUED",
)
JOB_MUTABLE = (
    "status",
    "attempts",
    "started_at",
    "lease_expires_at",
    "worker_ref",
    "finished_at",
    "cancel_requested_at",
    "cancel_requested_by_user_id",
    "error_code",
    "result_pdf_key",
    "result_pdf_sha256",
    "result_pdf_size",
    "result_html_key",
    "result_html_sha256",
    "result_sha256",
    "artifact_profile",
    "pdfa_validation",
    "expires_at",
    "purged_at",
)


def _sql_list(items: Sequence[str]) -> str:
    return ", ".join(f"'{c}'" for c in items)


MUTABLE = _sql_list(MUTABLE_COLUMNS)
MUTABLE_0008_SQL = _sql_list(MUTABLE_0008)
TRANSITIONS = _sql_list(TRANSITION_PAIRS)
APPEND_ONLY = (
    "report_render_job_events",
    "report_signature_events",
    "compliance_catalogs",
    "compliance_catalog_controls",
    "compliance_catalog_events",
    "compliance_mappings",
)

PIN_SEARCH_PATH = """
    DO $$
    DECLARE f record;
    BEGIN
        FOR f IN
            SELECT p.oid::regprocedure AS sig FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'public'
              AND NOT EXISTS (SELECT 1 FROM pg_depend d
                              WHERE d.objid = p.oid AND d.deptype = 'e')
        LOOP
            EXECUTE format('ALTER FUNCTION %s {value}', f.sig);
        END LOOP;
    END $$;
"""

_VERSIONS_GUARD_HEAD = """
    CREATE OR REPLACE FUNCTION report_versions_guard() RETURNS trigger AS $$
    DECLARE
        mutable text[] := ARRAY[{mutable}];
    BEGIN
        IF TG_OP <> 'UPDATE' THEN
            RAISE EXCEPTION 'report versions are never deleted (operation % blocked)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF (to_jsonb(NEW) - mutable) IS DISTINCT FROM (to_jsonb(OLD) - mutable) THEN
            RAISE EXCEPTION 'report version identity, snapshot and template are immutable'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.status IS DISTINCT FROM OLD.status
           AND NOT (OLD.status || '>' || NEW.status) = ANY (ARRAY[{transitions}]) THEN
            RAISE EXCEPTION 'report version transition % -> % is not allowed',
                OLD.status, NEW.status USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF OLD.status <> 'DRAFT' AND (
               NEW.executive_summary, NEW.auditor_conclusion, NEW.recommendations,
               NEW.limitations_note, NEW.editor_user_ids
           ) IS DISTINCT FROM (
               OLD.executive_summary, OLD.auditor_conclusion, OLD.recommendations,
               OLD.limitations_note, OLD.editor_user_ids
           ) THEN
            RAISE EXCEPTION 'report text can only change while the version is a draft'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
"""
_VERSIONS_GUARD_TAIL = """
        IF (NEW.submitted_by_user_id, NEW.auditor_reviewed_by_user_id)
           IS DISTINCT FROM (OLD.submitted_by_user_id, OLD.auditor_reviewed_by_user_id)
           AND (NEW.status = OLD.status
                OR OLD.status NOT IN ('DRAFT', 'AUDITOR_REVIEW', 'REVIEWER_APPROVAL')) THEN
            RAISE EXCEPTION 'review markers change only with a review transition'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF (NEW.published_by_user_id, NEW.published_at)
           IS DISTINCT FROM (OLD.published_by_user_id, OLD.published_at)
           AND NOT (OLD.status = 'SIGNED' AND NEW.status = 'PUBLISHED'
                    AND OLD.published_at IS NULL) THEN
            RAISE EXCEPTION 'publication is recorded once, on publication'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
"""

VERSIONS_GUARD_0008 = (
    _VERSIONS_GUARD_HEAD
    + """
        IF (NEW.approved_by_user_id, NEW.approved_at, NEW.artifact_html_sha256,
            NEW.artifact_html_key, NEW.artifact_pdf_sha256, NEW.artifact_pdf_key,
            NEW.artifact_pdf_size)
           IS DISTINCT FROM
           (OLD.approved_by_user_id, OLD.approved_at, OLD.artifact_html_sha256,
            OLD.artifact_html_key, OLD.artifact_pdf_sha256, OLD.artifact_pdf_key,
            OLD.artifact_pdf_size)
           AND NOT (OLD.status = 'REVIEWER_APPROVAL' AND NEW.status = 'APPROVED'
                    AND OLD.approved_by_user_id IS NULL
                    AND OLD.artifact_pdf_sha256 IS NULL) THEN
            RAISE EXCEPTION 'approval and final artifacts are written once, on approval'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
"""
    + _VERSIONS_GUARD_TAIL
    + """
        -- SIGNED needs a completed signature over exactly the approved PDF.
        IF NEW.status = 'SIGNED' AND OLD.status <> 'SIGNED' AND NOT EXISTS (
               SELECT 1 FROM report_signatures s
               WHERE s.version_id = NEW.id AND s.status = 'SIGNED'
                 AND s.artifact_sha256 = NEW.artifact_pdf_sha256) THEN
            RAISE EXCEPTION 'a version is SIGNED only with a completed signature of its PDF'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
"""
)

VERSIONS_GUARD = (
    _VERSIONS_GUARD_HEAD
    + """
        IF (NEW.approved_by_user_id, NEW.approved_at, NEW.artifact_html_sha256,
            NEW.artifact_html_key, NEW.artifact_pdf_sha256, NEW.artifact_pdf_key,
            NEW.artifact_pdf_size, NEW.artifact_profile, NEW.artifact_validation)
           IS DISTINCT FROM
           (OLD.approved_by_user_id, OLD.approved_at, OLD.artifact_html_sha256,
            OLD.artifact_html_key, OLD.artifact_pdf_sha256, OLD.artifact_pdf_key,
            OLD.artifact_pdf_size, OLD.artifact_profile, OLD.artifact_validation)
           AND NOT (OLD.status = 'REVIEWER_APPROVAL' AND NEW.status = 'APPROVED'
                    AND OLD.approved_by_user_id IS NULL
                    AND OLD.artifact_pdf_sha256 IS NULL) THEN
            RAISE EXCEPTION 'approval and final artifacts are written once, on approval'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        -- Sprint 06.1: an approval is the result of a completed render job of the
        -- approver, with exactly these artifacts and a stored PDF/A validation result.
        IF NEW.status = 'APPROVED' AND OLD.status <> 'APPROVED' AND (
               NEW.artifact_profile IS NULL
               OR NEW.artifact_validation IS NULL
               OR NEW.artifact_validation ->> 'status' NOT IN ('PASSED', 'NOT_EXECUTED')
               OR NOT EXISTS (
                   SELECT 1 FROM report_render_jobs j
                   WHERE j.version_id = NEW.id AND j.kind = 'approval'
                     AND j.status = 'COMPLETED'
                     AND j.requested_by_user_id = NEW.approved_by_user_id
                     AND j.result_pdf_sha256 = NEW.artifact_pdf_sha256
                     AND j.result_html_sha256 = NEW.artifact_html_sha256
                     AND j.snapshot_sha256 = NEW.snapshot_sha256)) THEN
            RAISE EXCEPTION 'an approval needs a completed render job with these artifacts'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
"""
    + _VERSIONS_GUARD_TAIL
    + """
        -- SIGNED needs a completed, validated signature over exactly the approved PDF.
        IF NEW.status = 'SIGNED' AND OLD.status <> 'SIGNED' AND NOT EXISTS (
               SELECT 1 FROM report_signatures s
               WHERE s.version_id = NEW.id AND s.status = 'SIGNED'
                 AND s.artifact_sha256 = NEW.artifact_pdf_sha256
                 AND s.validated_at IS NOT NULL
                 AND s.validation ->> 'result' = 'PASSED') THEN
            RAISE EXCEPTION 'a version is SIGNED only with a validated signature of its PDF'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        -- Publication policy: a validated signature that is qualified, or the test-only
        -- sandbox (refused by the application outside the test environment).
        IF NEW.status = 'PUBLISHED' AND OLD.status <> 'PUBLISHED' AND NOT EXISTS (
               SELECT 1 FROM report_signatures s
               WHERE s.version_id = NEW.id AND s.status = 'SIGNED'
                 AND s.artifact_sha256 = NEW.artifact_pdf_sha256
                 AND s.validated_at IS NOT NULL
                 AND s.validation ->> 'result' = 'PASSED'
                 AND (s.qualified OR s.provider = 'sandbox')) THEN
            RAISE EXCEPTION 'publication requires the signature the publication policy demands'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
"""
)

SIGNATURES_GUARD_0008 = """
    CREATE OR REPLACE FUNCTION report_signatures_guard() RETURNS trigger AS $$
    BEGIN
        IF TG_OP = 'UPDATE' AND OLD.status = 'PENDING'
           AND NEW.status IN ('SIGNED', 'FAILED')
           AND (to_jsonb(NEW) - ARRAY['status','signature','signature_algorithm',
                'certificate','error_code','completed_at','request_ref'])
               = (to_jsonb(OLD) - ARRAY['status','signature','signature_algorithm',
                'certificate','error_code','completed_at','request_ref']) THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'report signatures are immutable once completed (operation % blocked)',
            TG_OP USING ERRCODE = 'insufficient_privilege';
    END;
    $$ LANGUAGE plpgsql;
"""

SIGNATURES_GUARD = """
    CREATE OR REPLACE FUNCTION report_signatures_guard() RETURNS trigger AS $$
    DECLARE
        tracking text[] := ARRAY['external_ref', 'provider_status', 'attempts',
                                 'last_checked_at', 'request_ref'];
        completion text[] := ARRAY['external_ref', 'provider_status', 'attempts',
                                   'last_checked_at', 'request_ref', 'status', 'signature',
                                   'signature_algorithm', 'certificate', 'error_code',
                                   'completed_at', 'signed_document_key',
                                   'signed_document_sha256', 'validation', 'validated_at',
                                   'qualified', 'legal_effect'];
    BEGIN
        IF TG_OP = 'UPDATE' AND OLD.status = 'PENDING' AND NEW.attempts >= OLD.attempts THEN
            IF NEW.status = 'PENDING'
               AND (to_jsonb(NEW) - tracking) = (to_jsonb(OLD) - tracking) THEN
                RETURN NEW;
            END IF;
            IF NEW.status IN ('SIGNED', 'FAILED')
               AND (to_jsonb(NEW) - completion) = (to_jsonb(OLD) - completion) THEN
                IF NEW.status = 'SIGNED' AND (NEW.validated_at IS NULL
                       OR NEW.validation ->> 'result' IS DISTINCT FROM 'PASSED') THEN
                    RAISE EXCEPTION 'a signature is SIGNED only after a passed validation'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.qualified AND (NEW.status <> 'SIGNED'
                       OR NEW.validation ->> 'qualified' IS DISTINCT FROM 'true') THEN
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

_SIGNATURES_INSERT_HEAD = """
    CREATE OR REPLACE FUNCTION report_signatures_insert_guard() RETURNS trigger AS $$
    DECLARE
        v report_versions%ROWTYPE;
    BEGIN
        SELECT * INTO v FROM report_versions WHERE id = NEW.version_id;
        IF v.organization_id IS DISTINCT FROM NEW.organization_id THEN
            RAISE EXCEPTION 'organisation mismatch'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF v.status <> 'SIGNATURE_PENDING' OR NEW.status <> 'PENDING'
           OR NEW.artifact_sha256 IS DISTINCT FROM v.artifact_pdf_sha256 THEN
            RAISE EXCEPTION 'a signature request covers the approved PDF of a pending version'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
"""
_SIGNATURES_INSERT_TAIL = """
        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
"""
SIGNATURES_INSERT_GUARD_0008 = _SIGNATURES_INSERT_HEAD + _SIGNATURES_INSERT_TAIL
SIGNATURES_INSERT_GUARD = (
    _SIGNATURES_INSERT_HEAD
    + """
        IF NEW.qualified OR NEW.validated_at IS NOT NULL OR NEW.signature IS NOT NULL THEN
            RAISE EXCEPTION 'a signature request starts unsigned and unvalidated'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
"""
    + _SIGNATURES_INSERT_TAIL
)

RENDER_JOBS_GUARD = f"""
    CREATE OR REPLACE FUNCTION report_render_jobs_guard() RETURNS trigger AS $$
    DECLARE
        mutable text[] := ARRAY[{_sql_list(JOB_MUTABLE)}];
    BEGIN
        IF TG_OP <> 'UPDATE' THEN
            RAISE EXCEPTION 'render jobs are never deleted (operation % blocked)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF (to_jsonb(NEW) - mutable) IS DISTINCT FROM (to_jsonb(OLD) - mutable) THEN
            RAISE EXCEPTION 'render job identity is immutable'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF OLD.status IN ('COMPLETED', 'FAILED', 'CANCELLED') THEN
            IF OLD.purged_at IS NULL AND NEW.purged_at IS NOT NULL
               AND (to_jsonb(NEW) - 'purged_at') = (to_jsonb(OLD) - 'purged_at') THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'finished render jobs are frozen'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.status IS DISTINCT FROM OLD.status
           AND NOT (OLD.status || '>' || NEW.status)
               = ANY (ARRAY[{_sql_list(JOB_TRANSITION_PAIRS)}]) THEN
            RAISE EXCEPTION 'render job transition % -> % is not allowed',
                OLD.status, NEW.status USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.attempts < OLD.attempts OR NEW.purged_at IS NOT NULL
           OR (OLD.cancel_requested_at IS NOT NULL
               AND NEW.cancel_requested_at IS DISTINCT FROM OLD.cancel_requested_at) THEN
            RAISE EXCEPTION 'render job counters and markers only move forward'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF (NEW.result_pdf_key, NEW.result_pdf_sha256, NEW.result_pdf_size,
            NEW.result_html_key, NEW.result_html_sha256, NEW.result_sha256,
            NEW.artifact_profile, NEW.expires_at)
           IS DISTINCT FROM
           (OLD.result_pdf_key, OLD.result_pdf_sha256, OLD.result_pdf_size,
            OLD.result_html_key, OLD.result_html_sha256, OLD.result_sha256,
            OLD.artifact_profile, OLD.expires_at)
           AND NOT (OLD.status = 'RUNNING' AND NEW.status = 'COMPLETED') THEN
            RAISE EXCEPTION 'render results are written once, on completion'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        -- The PDF/A validation result is kept for a completed and for a failed job.
        IF NEW.pdfa_validation IS DISTINCT FROM OLD.pdfa_validation
           AND NOT (OLD.status = 'RUNNING' AND NEW.status IN ('COMPLETED', 'FAILED')) THEN
            RAISE EXCEPTION 'render results are written once, on completion'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
"""

RENDER_JOBS_INSERT_GUARD = """
    CREATE OR REPLACE FUNCTION report_render_jobs_insert_guard() RETURNS trigger AS $$
    DECLARE
        v report_versions%ROWTYPE;
    BEGIN
        SELECT * INTO v FROM report_versions WHERE id = NEW.version_id;
        IF v.organization_id IS DISTINCT FROM NEW.organization_id
           OR v.report_id IS DISTINCT FROM NEW.report_id
           OR v.snapshot_sha256 IS DISTINCT FROM NEW.snapshot_sha256 THEN
            RAISE EXCEPTION 'a render job renders the snapshot of its own version'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.status <> 'QUEUED' OR NEW.attempts <> 0 OR NEW.result_sha256 IS NOT NULL
           OR NEW.purged_at IS NOT NULL THEN
            RAISE EXCEPTION 'a render job starts queued and empty'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.kind = 'approval' AND v.status <> 'REVIEWER_APPROVAL' THEN
            RAISE EXCEPTION 'an approval render job needs a version waiting for approval'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
"""

CATALOG_INSERT_GUARDS = {
    "compliance_catalog_controls": """
        IF EXISTS (SELECT 1 FROM compliance_catalogs c
                   WHERE c.id = NEW.catalog_id AND NOT c.text_included)
           AND (NEW.title IS NOT NULL OR NEW.body IS NOT NULL
                OR NEW.title_translations <> '{}'::jsonb) THEN
            RAISE EXCEPTION 'this catalogue holds identifiers only (no title or text)'
                USING ERRCODE = 'insufficient_privilege';
        END IF;""",
    "compliance_catalog_events": """
        IF NOT EXISTS (SELECT 1 FROM compliance_catalogs c WHERE c.id = NEW.catalog_id
                       AND c.organization_id IS NOT DISTINCT FROM NEW.organization_id) THEN
            RAISE EXCEPTION 'organisation mismatch'
                USING ERRCODE = 'insufficient_privilege';
        END IF;""",
    "compliance_mappings": """
        IF EXISTS (SELECT 1 FROM compliance_catalogs c
                   WHERE c.id IN (NEW.from_catalog_id, NEW.to_catalog_id)
                     AND c.organization_id IS NOT NULL
                     AND c.organization_id IS DISTINCT FROM NEW.organization_id)
           OR (NEW.organization_id IS NULL AND NEW.content_class <> 'INTERNAL_MAPPING') THEN
            RAISE EXCEPTION 'a mapping uses catalogues visible to its organisation'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM compliance_catalog_controls x
                       WHERE x.catalog_id = NEW.from_catalog_id
                         AND x.control_id = NEW.from_control_id)
           OR NOT EXISTS (SELECT 1 FROM compliance_catalog_controls x
                          WHERE x.catalog_id = NEW.to_catalog_id
                            AND x.control_id = NEW.to_control_id) THEN
            RAISE EXCEPTION 'a mapping links controls that exist in their catalogues'
                USING ERRCODE = 'insufficient_privilege';
        END IF;""",
    "compliance_assessments": """
        IF NEW.catalog_id IS NOT NULL AND NOT EXISTS (
               SELECT 1 FROM compliance_catalogs c
               JOIN compliance_catalog_controls x ON x.catalog_id = c.id
               WHERE c.id = NEW.catalog_id AND x.control_id = NEW.control_id
                 AND c.framework = NEW.framework
                 AND c.verification_status <> 'REJECTED'
                 AND (c.organization_id IS NULL
                      OR c.organization_id = NEW.organization_id)) THEN
            RAISE EXCEPTION 'the control is not in a catalogue available to this organisation'
                USING ERRCODE = 'insufficient_privilege';
        END IF;""",
}


def upgrade() -> None:
    """Upgrade schema."""
    # ### commands auto generated by Alembic - please adjust! ###
    op.create_table(
        "compliance_catalogs",
        sa.Column("framework", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("version", sa.String(length=40), nullable=False),
        sa.Column("language", sa.String(length=8), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("content_class", sa.String(length=32), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=True),
        sa.Column("publisher", sa.String(length=200), nullable=False),
        sa.Column("source_url", sa.String(length=500), nullable=False),
        sa.Column("source_document", sa.String(length=300), nullable=True),
        sa.Column("source_sha256", sa.String(length=64), nullable=True),
        sa.Column("source_retrieved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("published_on", sa.String(length=40), nullable=True),
        sa.Column("licence", sa.String(length=200), nullable=False),
        sa.Column("usage_rights", sa.Text(), nullable=False),
        sa.Column("text_included", sa.Boolean(), nullable=False),
        sa.Column("verification_status", sa.String(length=20), nullable=False),
        sa.Column("verification_note", sa.Text(), nullable=True),
        sa.Column("completeness", sa.String(length=20), nullable=False),
        sa.Column("completeness_note", sa.Text(), nullable=True),
        sa.Column("requires_human_interpretation", sa.Boolean(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("supersedes_id", sa.Uuid(), nullable=True),
        sa.Column("imported_by_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "imported_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(organization_id IS NULL) = (content_class IN ('OFFICIAL','PLATFORM_GENERATED'))",
            name=op.f("ck_compliance_catalogs_global_iff_official_or_platform"),
        ),
        sa.CheckConstraint(
            "completeness IN ('COMPLETE','PARTIAL','IDENTIFIERS_ONLY')",
            name=op.f("ck_compliance_catalogs_completeness_known"),
        ),
        sa.CheckConstraint(
            "content_class IN ('OFFICIAL','LICENSED','CLIENT_PROVIDED','INTERNAL_MAPPING','PLATFORM_GENERATED')",
            name=op.f("ck_compliance_catalogs_content_class_known"),
        ),
        sa.CheckConstraint(
            "text_included OR completeness <> 'COMPLETE'",
            name=op.f("ck_compliance_catalogs_no_text_not_complete"),
        ),
        sa.CheckConstraint(
            "verification_status <> 'VERIFIED' OR (source_sha256 ~ '^[0-9a-f]{64}$' AND source_retrieved_at IS NOT NULL)",
            name=op.f("ck_compliance_catalogs_verified_has_source_hash"),
        ),
        sa.CheckConstraint(
            "verification_status IN ('VERIFIED','UNVERIFIED','REJECTED')",
            name=op.f("ck_compliance_catalogs_verification_status_known"),
        ),
        sa.CheckConstraint(
            "length(licence) > 0 AND length(usage_rights) > 0",
            name=op.f("ck_compliance_catalogs_rights_stated"),
        ),
        sa.CheckConstraint("revision >= 1", name=op.f("ck_compliance_catalogs_revision_positive")),
        sa.ForeignKeyConstraint(
            ["imported_by_user_id"],
            ["users.id"],
            name=op.f("fk_compliance_catalogs_imported_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_compliance_catalogs_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["supersedes_id"],
            ["compliance_catalogs.id"],
            name=op.f("fk_compliance_catalogs_supersedes_id_compliance_catalogs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_compliance_catalogs")),
        sa.UniqueConstraint(
            "organization_id",
            "framework",
            "version",
            "language",
            "content_class",
            "revision",
            name="uq_compliance_catalog_identity",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(
        "ix_compliance_catalogs_framework",
        "compliance_catalogs",
        ["framework", "version"],
        unique=False,
    )
    op.create_index(
        op.f("ix_compliance_catalogs_organization_id"),
        "compliance_catalogs",
        ["organization_id"],
        unique=False,
    )
    op.create_table(
        "compliance_catalog_controls",
        sa.Column("catalog_id", sa.Uuid(), nullable=False),
        sa.Column("control_id", sa.String(length=60), nullable=False),
        sa.Column("parent_control_id", sa.String(length=60), nullable=True),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("title", sa.Text(), nullable=True),
        sa.Column("body", sa.Text(), nullable=True),
        sa.Column(
            "title_translations",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("requires_interpretation", sa.Boolean(), nullable=False),
        sa.Column("source_ref", sa.String(length=200), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "kind IN ('NORMATIVE','RECOMMENDATION','INFORMATIVE')",
            name=op.f("ck_compliance_catalog_controls_kind_known"),
        ),
        sa.ForeignKeyConstraint(
            ["catalog_id"],
            ["compliance_catalogs.id"],
            name=op.f("fk_compliance_catalog_controls_catalog_id_compliance_catalogs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_compliance_catalog_controls")),
        sa.UniqueConstraint("catalog_id", "control_id", name="uq_compliance_catalog_control"),
    )
    op.create_table(
        "compliance_catalog_events",
        sa.Column("catalog_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=True),
        sa.Column("kind", sa.String(length=40), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_compliance_catalog_events_actor_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["catalog_id"],
            ["compliance_catalogs.id"],
            name=op.f("fk_compliance_catalog_events_catalog_id_compliance_catalogs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_compliance_catalog_events")),
    )
    op.create_index(
        op.f("ix_compliance_catalog_events_catalog_id"),
        "compliance_catalog_events",
        ["catalog_id"],
        unique=False,
    )
    op.create_table(
        "compliance_mappings",
        sa.Column("organization_id", sa.Uuid(), nullable=True),
        sa.Column("content_class", sa.String(length=32), nullable=False),
        sa.Column("from_catalog_id", sa.Uuid(), nullable=False),
        sa.Column("from_control_id", sa.String(length=60), nullable=False),
        sa.Column("to_catalog_id", sa.Uuid(), nullable=False),
        sa.Column("to_control_id", sa.String(length=60), nullable=False),
        sa.Column("relation", sa.String(length=20), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("requires_interpretation", sa.Boolean(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "content_class IN ('INTERNAL_MAPPING','CLIENT_PROVIDED')",
            name=op.f("ck_compliance_mappings_never_official"),
        ),
        sa.CheckConstraint(
            "relation IN ('EQUIVALENT','RELATED','SUBSET','SUPERSET')",
            name=op.f("ck_compliance_mappings_relation_known"),
        ),
        sa.CheckConstraint(
            "length(rationale) >= 10", name=op.f("ck_compliance_mappings_rationale_required")
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_compliance_mappings_created_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["from_catalog_id"],
            ["compliance_catalogs.id"],
            name=op.f("fk_compliance_mappings_from_catalog_id_compliance_catalogs"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_compliance_mappings_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["to_catalog_id"],
            ["compliance_catalogs.id"],
            name=op.f("fk_compliance_mappings_to_catalog_id_compliance_catalogs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_compliance_mappings")),
    )
    op.create_index(
        "ix_compliance_mappings_from",
        "compliance_mappings",
        ["from_catalog_id", "from_control_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_compliance_mappings_organization_id"),
        "compliance_mappings",
        ["organization_id"],
        unique=False,
    )
    op.create_table(
        "report_render_jobs",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("report_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("snapshot_sha256", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("output_format", sa.String(length=10), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "QUEUED",
                "RUNNING",
                "COMPLETED",
                "FAILED",
                "CANCELLED",
                name="report_render_job_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.String(length=100), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("requested_by_user_id", sa.Uuid(), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("worker_ref", sa.String(length=120), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancel_requested_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("error_code", sa.String(length=80), nullable=True),
        sa.Column("result_pdf_key", sa.String(length=300), nullable=True),
        sa.Column("result_pdf_sha256", sa.String(length=64), nullable=True),
        sa.Column("result_pdf_size", sa.BigInteger(), nullable=True),
        sa.Column("result_html_key", sa.String(length=300), nullable=True),
        sa.Column("result_html_sha256", sa.String(length=64), nullable=True),
        sa.Column("result_sha256", sa.String(length=64), nullable=True),
        sa.Column("artifact_profile", sa.String(length=40), nullable=True),
        sa.Column("pdfa_validation", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("purged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "kind <> 'approval' OR output_format = 'both'",
            name=op.f("ck_report_render_jobs_approval_both"),
        ),
        sa.CheckConstraint(
            "kind IN ('approval','draft')", name=op.f("ck_report_render_jobs_kind_known")
        ),
        sa.CheckConstraint(
            "output_format IN ('pdf','html','both')",
            name=op.f("ck_report_render_jobs_format_known"),
        ),
        sa.CheckConstraint(
            "status <> 'COMPLETED' OR (result_sha256 IS NOT NULL AND finished_at IS NOT NULL)",
            name=op.f("ck_report_render_jobs_completed_has_result"),
        ),
        sa.CheckConstraint(
            "attempts >= 0 AND attempts <= max_attempts",
            name=op.f("ck_report_render_jobs_attempts_bounded"),
        ),
        sa.CheckConstraint(
            "timeout_seconds BETWEEN 5 AND 3600", name=op.f("ck_report_render_jobs_timeout_bounded")
        ),
        sa.ForeignKeyConstraint(
            ["cancel_requested_by_user_id"],
            ["users.id"],
            name=op.f("fk_report_render_jobs_cancel_requested_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["report_id"],
            ["reports.id"],
            name=op.f("fk_report_render_jobs_report_id_reports"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"],
            ["users.id"],
            name=op.f("fk_report_render_jobs_requested_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["version_id"],
            ["report_versions.id"],
            name=op.f("fk_report_render_jobs_version_id_report_versions"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_report_render_jobs")),
        sa.UniqueConstraint(
            "requested_by_user_id", "idempotency_key", name="uq_report_render_job_idempotency"
        ),
    )
    op.create_index(
        "ix_report_render_jobs_org_status",
        "report_render_jobs",
        ["organization_id", "status"],
        unique=False,
    )
    op.create_index(
        "ix_report_render_jobs_version",
        "report_render_jobs",
        ["version_id", "requested_at"],
        unique=False,
    )
    op.create_index(
        "uq_report_render_jobs_active",
        "report_render_jobs",
        ["version_id", "kind", "output_format"],
        unique=True,
        postgresql_where=sa.text("status IN ('QUEUED','RUNNING')"),
    )
    op.create_table(
        "report_render_job_events",
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=40), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=True),
        sa.Column("to_status", sa.String(length=32), nullable=True),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_report_render_job_events_actor_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["report_render_jobs.id"],
            name=op.f("fk_report_render_job_events_job_id_report_render_jobs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_report_render_job_events")),
    )
    op.create_index(
        op.f("ix_report_render_job_events_job_id"),
        "report_render_job_events",
        ["job_id"],
        unique=False,
    )
    op.create_table(
        "report_signature_events",
        sa.Column("signature_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(length=40), nullable=False),
        sa.Column("kind", sa.String(length=40), nullable=False),
        sa.Column("provider_event_id", sa.String(length=200), nullable=True),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_report_signature_events_actor_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["signature_id"],
            ["report_signatures.id"],
            name=op.f("fk_report_signature_events_signature_id_report_signatures"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_report_signature_events")),
        sa.UniqueConstraint("provider", "provider_event_id", name="uq_report_signature_event_id"),
    )
    op.create_index(
        "ix_report_signature_events_signature",
        "report_signature_events",
        ["signature_id", "at"],
        unique=False,
    )
    op.add_column("compliance_assessments", sa.Column("catalog_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_compliance_assessments_catalog_id_compliance_catalogs"),
        "compliance_assessments",
        "compliance_catalogs",
        ["catalog_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.add_column("report_signatures", sa.Column("policy", sa.String(length=60), nullable=True))
    op.add_column(
        "report_signatures", sa.Column("idempotency_key", sa.String(length=100), nullable=True)
    )
    op.add_column(
        "report_signatures", sa.Column("external_ref", sa.String(length=200), nullable=True)
    )
    op.add_column(
        "report_signatures", sa.Column("provider_status", sa.String(length=40), nullable=True)
    )
    op.add_column(
        "report_signatures",
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.add_column(
        "report_signatures", sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "report_signatures", sa.Column("signed_document_key", sa.String(length=300), nullable=True)
    )
    op.add_column(
        "report_signatures",
        sa.Column("signed_document_sha256", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "report_signatures",
        sa.Column(
            "validation",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
    )
    op.add_column(
        "report_signatures", sa.Column("validated_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "report_versions", sa.Column("artifact_profile", sa.String(length=40), nullable=True)
    )
    op.add_column(
        "report_versions",
        sa.Column("artifact_validation", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    # ### end Alembic commands ###

    # --- signatures: one pending request per version; idempotent requests ---------------
    op.create_index(
        "uq_report_signatures_pending",
        "report_signatures",
        ["version_id"],
        unique=True,
        postgresql_where=sa.text("status = 'PENDING'"),
    )
    op.create_unique_constraint(
        "uq_report_signatures_idempotency", "report_signatures", ["idempotency_key"]
    )

    # --- integrity triggers -----------------------------------------------------------
    op.execute(VERSIONS_GUARD.format(mutable=MUTABLE, transitions=TRANSITIONS))
    op.execute(SIGNATURES_GUARD)
    op.execute(SIGNATURES_INSERT_GUARD)
    op.execute(RENDER_JOBS_GUARD)
    op.execute(RENDER_JOBS_INSERT_GUARD)
    op.execute("""
        CREATE TRIGGER report_render_jobs_guard
        BEFORE UPDATE OR DELETE ON report_render_jobs
        FOR EACH ROW EXECUTE FUNCTION report_render_jobs_guard();
    """)
    op.execute("""
        CREATE TRIGGER report_render_jobs_insert_guard
        BEFORE INSERT ON report_render_jobs
        FOR EACH ROW EXECUTE FUNCTION report_render_jobs_insert_guard();
    """)
    op.execute("""
        CREATE TRIGGER report_render_jobs_no_truncate
        BEFORE TRUNCATE ON report_render_jobs
        FOR EACH STATEMENT EXECUTE FUNCTION vuln_append_only_guard('id');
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
    for name, body in CATALOG_INSERT_GUARDS.items():
        op.execute(f"""
            CREATE OR REPLACE FUNCTION {name}_insert_guard() RETURNS trigger AS $$
            BEGIN{body}
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute(f"""
            CREATE TRIGGER {name}_insert_guard
            BEFORE INSERT ON {name}
            FOR EACH ROW EXECUTE FUNCTION {name}_insert_guard();
        """)
    # R27: every function runs with a fixed search_path (no lookup through a schema or
    # a temporary table an attacker could have created first). No SECURITY DEFINER.
    op.execute(PIN_SEARCH_PATH.format(value="SET search_path = pg_catalog, public, pg_temp"))


def downgrade() -> None:
    """Downgrade schema."""
    op.execute(PIN_SEARCH_PATH.format(value="RESET search_path"))
    for name in CATALOG_INSERT_GUARDS:
        op.execute(f"DROP TRIGGER IF EXISTS {name}_insert_guard ON {name}")
        op.execute(f"DROP FUNCTION IF EXISTS {name}_insert_guard()")
    for table in APPEND_ONLY:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update_delete ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
    for trig in ("guard", "insert_guard", "no_truncate"):
        op.execute(f"DROP TRIGGER IF EXISTS report_render_jobs_{trig} ON report_render_jobs")
    op.execute("DROP FUNCTION IF EXISTS report_render_jobs_guard()")
    op.execute("DROP FUNCTION IF EXISTS report_render_jobs_insert_guard()")
    # Back to the Sprint 06 guards (same text as migration 0008).
    op.execute(VERSIONS_GUARD_0008.format(mutable=MUTABLE_0008, transitions=TRANSITIONS))
    op.execute(SIGNATURES_GUARD_0008)
    op.execute(SIGNATURES_INSERT_GUARD_0008)
    op.drop_constraint("uq_report_signatures_idempotency", "report_signatures", type_="unique")
    op.drop_index("uq_report_signatures_pending", table_name="report_signatures")
    # ### commands auto generated by Alembic - please adjust! ###
    op.drop_column("report_versions", "artifact_validation")
    op.drop_column("report_versions", "artifact_profile")
    op.drop_column("report_signatures", "validated_at")
    op.drop_column("report_signatures", "validation")
    op.drop_column("report_signatures", "signed_document_sha256")
    op.drop_column("report_signatures", "signed_document_key")
    op.drop_column("report_signatures", "last_checked_at")
    op.drop_column("report_signatures", "attempts")
    op.drop_column("report_signatures", "provider_status")
    op.drop_column("report_signatures", "external_ref")
    op.drop_column("report_signatures", "idempotency_key")
    op.drop_column("report_signatures", "policy")
    op.drop_constraint(
        op.f("fk_compliance_assessments_catalog_id_compliance_catalogs"),
        "compliance_assessments",
        type_="foreignkey",
    )
    op.drop_column("compliance_assessments", "catalog_id")
    op.drop_index("ix_report_signature_events_signature", table_name="report_signature_events")
    op.drop_table("report_signature_events")
    op.drop_index(op.f("ix_report_render_job_events_job_id"), table_name="report_render_job_events")
    op.drop_table("report_render_job_events")
    op.drop_index(
        "uq_report_render_jobs_active",
        table_name="report_render_jobs",
        postgresql_where=sa.text("status IN ('QUEUED','RUNNING')"),
    )
    op.drop_index("ix_report_render_jobs_version", table_name="report_render_jobs")
    op.drop_index("ix_report_render_jobs_org_status", table_name="report_render_jobs")
    op.drop_table("report_render_jobs")
    op.drop_index(op.f("ix_compliance_mappings_organization_id"), table_name="compliance_mappings")
    op.drop_index("ix_compliance_mappings_from", table_name="compliance_mappings")
    op.drop_table("compliance_mappings")
    op.drop_index(
        op.f("ix_compliance_catalog_events_catalog_id"), table_name="compliance_catalog_events"
    )
    op.drop_table("compliance_catalog_events")
    op.drop_table("compliance_catalog_controls")
    op.drop_index(op.f("ix_compliance_catalogs_organization_id"), table_name="compliance_catalogs")
    op.drop_index("ix_compliance_catalogs_framework", table_name="compliance_catalogs")
    op.drop_table("compliance_catalogs")
    # ### end Alembic commands ###
