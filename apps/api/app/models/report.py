"""Audit reporting models (Sprint 06).

Tenant-owned, always tied to one audit and its client organisation (composite foreign
keys, as for vulnerability data):

* ``reports``: one per audit and kind; immutable once created.
* ``report_versions``: the snapshot (canonical JSON + SHA-256), the template and risk
  model versions, the human text, the workflow state and the final artifacts. The
  database trigger ``report_versions_guard`` enforces the state machine and freezes
  the content (migration 0008).
* ``report_version_events``, ``report_item_decisions``, ``compliance_assessments``:
  append-only history (``vuln_append_only_guard``).
* ``report_signatures``: one row per signature request; only PENDING may change once,
  to SIGNED or FAILED.

User references use ON DELETE RESTRICT: authors, reviewers and approvers of a report
must stay identifiable (users are deactivated, never deleted).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.reports import (
    ComplianceStatus,
    ItemDecision,
    ReportKind,
    ReportLanguage,
    SignatureStatus,
    VersionStatus,
)
from app.db.base import Base, UUIDPrimaryKey, utcnow
from app.models.organization import _enum


class Report(UUIDPrimaryKey, Base):
    __tablename__ = "reports"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_reports_id_org"),
        ForeignKeyConstraint(
            ["audit_id", "organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_reports_audit_same_org",
            ondelete="RESTRICT",
        ),
        Index("ix_reports_audit", "audit_id", "kind"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    # The audited (client) organisation: storage prefix and tenant of the report.
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    provider_organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    kind: Mapped[ReportKind] = mapped_column(_enum(ReportKind, "report_kind"), nullable=False)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class ReportVersion(UUIDPrimaryKey, Base):
    __tablename__ = "report_versions"
    __table_args__ = (
        UniqueConstraint("report_id", "number", name="uq_report_version_number"),
        UniqueConstraint("previous_version_id", name="uq_report_version_previous"),
        ForeignKeyConstraint(
            ["report_id", "organization_id"],
            ["reports.id", "reports.organization_id"],
            name="fk_report_versions_report_same_org",
            ondelete="RESTRICT",
        ),
        CheckConstraint("number >= 1", name="number_positive"),
        CheckConstraint(
            "(number = 1) = (previous_version_id IS NULL)", name="previous_iff_not_first"
        ),
        # The stored snapshot always matches its hash (checked by PostgreSQL itself).
        CheckConstraint(
            "snapshot_sha256 = encode(sha256(convert_to(snapshot, 'UTF8')), 'hex')",
            name="snapshot_hash_matches",
        ),
        # Four-eyes: the approver is neither the author, nor an editor of the text, nor
        # the auditor who performed the review.
        CheckConstraint(
            "approved_by_user_id IS NULL OR ("
            "approved_by_user_id <> generated_by_user_id "
            "AND approved_by_user_id IS DISTINCT FROM auditor_reviewed_by_user_id "
            "AND NOT (approved_by_user_id = ANY (editor_user_ids)))",
            name="four_eyes",
        ),
        CheckConstraint(
            "status NOT IN ('APPROVED','SIGNATURE_PENDING','SIGNED','SIGNATURE_FAILED',"
            "'PUBLISHED') OR (approved_by_user_id IS NOT NULL AND approved_at IS NOT NULL "
            "AND artifact_pdf_sha256 IS NOT NULL AND artifact_html_sha256 IS NOT NULL)",
            name="final_has_approval_and_artifacts",
        ),
        CheckConstraint(
            "status <> 'PUBLISHED' OR published_at IS NOT NULL", name="published_has_time"
        ),
        Index("ix_report_versions_audit_status", "audit_id", "status"),
    )

    report_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="RESTRICT"), nullable=False
    )
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    previous_version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("report_versions.id", ondelete="RESTRICT")
    )
    reason: Mapped[str | None] = mapped_column(Text)
    template_key: Mapped[str] = mapped_column(String(40), nullable=False)
    template_version: Mapped[int] = mapped_column(Integer, nullable=False)
    language: Mapped[ReportLanguage] = mapped_column(
        _enum(ReportLanguage, "report_language"), nullable=False
    )
    sections: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    risk_model_version: Mapped[int | None] = mapped_column(Integer)
    snapshot_schema: Mapped[str] = mapped_column(String(40), nullable=False)
    # Canonical JSON text (sorted keys, no whitespace): the exact bytes that were hashed.
    snapshot: Mapped[str] = mapped_column(Text, nullable=False)
    snapshot_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    dataset: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    generated_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    status: Mapped[VersionStatus] = mapped_column(
        _enum(VersionStatus, "report_version_status"), nullable=False
    )
    status_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Human-authored text (editable only in DRAFT).
    executive_summary: Mapped[str | None] = mapped_column(Text)
    auditor_conclusion: Mapped[str | None] = mapped_column(Text)
    recommendations: Mapped[str | None] = mapped_column(Text)
    limitations_note: Mapped[str | None] = mapped_column(Text)
    editor_user_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), default=list, server_default=text("'{}'"), nullable=False
    )
    submitted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    auditor_reviewed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    approved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    artifact_html_sha256: Mapped[str | None] = mapped_column(String(64))
    artifact_html_key: Mapped[str | None] = mapped_column(String(300))
    artifact_pdf_sha256: Mapped[str | None] = mapped_column(String(64))
    artifact_pdf_key: Mapped[str | None] = mapped_column(String(300))
    artifact_pdf_size: Mapped[int | None] = mapped_column(BigInteger)
    published_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ReportVersionEvent(UUIDPrimaryKey, Base):
    __tablename__ = "report_version_events"

    version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("report_versions.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(32))
    to_status: Mapped[str | None] = mapped_column(String(32))
    actor_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    note: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class ReportItemDecision(UUIDPrimaryKey, Base):
    """Append-only: the latest decision per (version, item) is the current one."""

    __tablename__ = "report_item_decisions"
    __table_args__ = (
        CheckConstraint(
            "item_type IN ('finding','vulnerability','evidence')", name="item_type_known"
        ),
        CheckConstraint("length(justification) >= 10", name="justification_required"),
        Index("ix_report_item_decisions_item", "version_id", "item_type", "item_id"),
    )

    version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("report_versions.id", ondelete="RESTRICT"), nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    item_type: Mapped[str] = mapped_column(String(20), nullable=False)
    item_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    decision: Mapped[ItemDecision] = mapped_column(
        _enum(ItemDecision, "report_item_decision"), nullable=False
    )
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    source_status: Mapped[str] = mapped_column(String(40), nullable=False)
    decided_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class ReportSignature(UUIDPrimaryKey, Base):
    __tablename__ = "report_signatures"
    __table_args__ = (
        CheckConstraint("artifact_sha256 ~ '^[0-9a-f]{64}$'", name="artifact_sha256_format"),
        CheckConstraint(
            "status <> 'SIGNED' OR (signature IS NOT NULL AND completed_at IS NOT NULL)",
            name="signed_has_signature",
        ),
        Index("ix_report_signatures_version", "version_id", "requested_at"),
    )

    version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("report_versions.id", ondelete="RESTRICT"), nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    provider_version: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[SignatureStatus] = mapped_column(
        _enum(SignatureStatus, "report_signature_status"), nullable=False
    )
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    request_ref: Mapped[str | None] = mapped_column(String(200))
    signature: Mapped[str | None] = mapped_column(Text)
    signature_algorithm: Mapped[str | None] = mapped_column(String(40))
    certificate: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    qualified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    legal_effect: Mapped[str] = mapped_column(String(40), nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(80))
    requested_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ComplianceAssessment(UUIDPrimaryKey, Base):
    """Append-only: the latest row per (audit, framework, control) is current."""

    __tablename__ = "compliance_assessments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["audit_id", "organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_compliance_audit_same_org",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(status = 'NOT_APPLICABLE') = (NOT applicable)", name="applicability_consistent"
        ),
        CheckConstraint("length(justification) >= 10", name="justification_required"),
        Index(
            "ix_compliance_assessments_control",
            "audit_id",
            "framework",
            "control_id",
            "assessed_at",
        ),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    catalog_version: Mapped[str] = mapped_column(String(40), nullable=False)
    framework: Mapped[str] = mapped_column(String(32), nullable=False)
    framework_version: Mapped[str] = mapped_column(String(40), nullable=False)
    control_id: Mapped[str] = mapped_column(String(40), nullable=False)
    applicable: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[ComplianceStatus] = mapped_column(
        _enum(ComplianceStatus, "compliance_status"), nullable=False
    )
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str | None] = mapped_column(Text)
    evidence_refs: Mapped[list[dict[str, str]]] = mapped_column(JSONB, default=list, nullable=False)
    finding_refs: Mapped[list[dict[str, str]]] = mapped_column(JSONB, default=list, nullable=False)
    assessed_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
