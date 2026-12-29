"""A client's confirmed problems to fix, across audits (Sprint 16).

* ``client_fixes``: ``REM-nnn``, one per problem, with the work as the client runs it now.
  **No severity here**: it is read from the latest occurrence.
* ``client_fix_occurrences``: the finding, the vulnerability or (Sprint 17) the control
  assessment of each completed audit that left the problem unresolved (append-only).
* ``client_fix_updates``: what the client declared.
* ``client_fix_verifications``: what an audit team checked, with evidence (append-only).
* ``client_fix_shares``: entries the client showed to the team of one running audit.
* ``client_fix_events``: append-only history.

Files uploaded as proof are ``operation_files`` with the owner kind ``client_fix``.

Composite foreign keys keep an entry, its asset, the audits that found it and the audits
it is shared with in the same client organisation. The trigger ``client_fix_guard``
refuses every DELETE, freezes what was decided, and lets an entry become verified only
when the verification that says so is stored.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.client_fixes import FixKind, FixResult, FixShareStatus, FixStatus, FixUpdateKind
from app.core.reports import ComplianceStatus
from app.core.risks import UpdateStatus
from app.core.technical import Severity
from app.core.vuln import RemediationPriority
from app.db.base import Base, Timestamps, UUIDPrimaryKey
from app.models.client_risk import _created_at, _user_fk
from app.models.operations import _History
from app.models.organization import _enum


def _entry_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["client_fix_id", "organization_id"],
        ["client_fixes.id", "client_fixes.organization_id"],
        name=name,
        ondelete="RESTRICT",
    )


def _audit_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["audit_id", "organization_id"],
        ["audits.id", "audits.client_organization_id"],
        name=name,
        ondelete="RESTRICT",
    )


def _assessment_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["assessment_id", "audit_id", "organization_id"],
        [
            "compliance_assessments.id",
            "compliance_assessments.audit_id",
            "compliance_assessments.organization_id",
        ],
        name=name,
        ondelete="RESTRICT",
    )


class ClientFix(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "client_fixes"
    __table_args__ = (
        UniqueConstraint("organization_id", "number", name="uq_client_fixes_number"),
        UniqueConstraint("organization_id", "identity", name="uq_client_fixes_identity"),
        UniqueConstraint("id", "organization_id", name="uq_client_fixes_id_org"),
        ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            name="fk_client_fixes_asset_same_org",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["client_risk_id", "organization_id"],
            ["client_risks.id", "client_risks.organization_id"],
            name="fk_client_fixes_risk_same_org",
            ondelete="RESTRICT",
        ),
        CheckConstraint("number >= 1", name="number_positive"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("identity ~ '^[0-9a-f]{64}$'", name="identity_format"),
        CheckConstraint(
            "(kind = 'vulnerability') = (vulnerability_id IS NOT NULL)", name="kind_matches"
        ),
        CheckConstraint("(kind = 'finding') = (rule_id IS NOT NULL)", name="rule_when_finding"),
        CheckConstraint(
            "num_nonnulls(framework, control_id) = CASE WHEN kind = 'compliance' THEN 2 ELSE 0 END",
            name="control_when_compliance",
        ),
        CheckConstraint(
            "(status = 'DECLARED_FIXED') = (declared_fixed_at IS NOT NULL)", name="declared_dated"
        ),
        CheckConstraint("(status = 'ACCEPTED') = (accepted_until IS NOT NULL)", name="until_dated"),
        CheckConstraint("(status = 'VERIFIED') = (verified_at IS NOT NULL)", name="verified_dated"),
        Index("ix_client_fixes_org_status", "organization_id", "status"),
        Index("ix_client_fixes_vulnerability", "vulnerability_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    number: Mapped[int] = mapped_column(Integer, nullable=False)  # REM-<n> of the client
    kind: Mapped[FixKind] = mapped_column(_enum(FixKind, "client_fix_kind"), nullable=False)
    # What makes two problems the same one (see app/core/client_fixes.py).
    identity: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(80))
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="RESTRICT")
    )
    # Sprint 17: the control that is not met.
    framework: Mapped[str | None] = mapped_column(String(32))
    control_id: Mapped[str | None] = mapped_column(String(40))
    asset_id: Mapped[uuid.UUID | None] = mapped_column()
    target: Mapped[str] = mapped_column(String(300), nullable=False)
    recommendation: Mapped[str | None] = mapped_column(Text)
    status: Mapped[FixStatus] = mapped_column(
        _enum(FixStatus, "client_fix_status"), default=FixStatus.OPEN, nullable=False
    )
    plan: Mapped[str | None] = mapped_column(Text)
    owner_user_id: Mapped[uuid.UUID | None] = _user_fk()
    due_date: Mapped[date | None] = mapped_column(Date)
    declared_fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    accepted_until: Mapped[date | None] = mapped_column(Date)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    client_risk_id: Mapped[uuid.UUID | None] = mapped_column()  # information only
    version: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)


class ClientFixOccurrence(UUIDPrimaryKey, Base):
    """The problem as one completed audit left it. Append-only."""

    __tablename__ = "client_fix_occurrences"
    __table_args__ = (
        _entry_fk("fk_client_fix_occurrences_entry"),
        _audit_fk("fk_client_fix_occurrences_audit"),
        ForeignKeyConstraint(
            ["finding_id", "audit_id", "organization_id"],
            [
                "technical_findings.id",
                "technical_findings.audit_id",
                "technical_findings.organization_id",
            ],
            name="fk_client_fix_occurrences_finding",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["match_id", "audit_id", "organization_id"],
            [
                "vulnerability_matches.id",
                "vulnerability_matches.audit_id",
                "vulnerability_matches.organization_id",
            ],
            name="fk_client_fix_occurrences_match",
            ondelete="RESTRICT",
        ),
        _assessment_fk("fk_client_fix_occurrences_assessment"),
        CheckConstraint("num_nonnulls(finding_id, match_id, assessment_id) = 1", name="one_source"),
        CheckConstraint(
            "(assessment_id IS NULL) = (conclusion IS NULL)", name="conclusion_when_assessed"
        ),
        UniqueConstraint("assessment_id", name="uq_client_fix_occurrences_assessment"),
        UniqueConstraint("finding_id", name="uq_client_fix_occurrences_finding"),
        UniqueConstraint("match_id", name="uq_client_fix_occurrences_match"),
        Index("ix_client_fix_occurrences_entry", "client_fix_id", "concluded_at"),
        Index("ix_client_fix_occurrences_audit", "audit_id"),
    )

    client_fix_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    finding_id: Mapped[uuid.UUID | None] = mapped_column()
    match_id: Mapped[uuid.UUID | None] = mapped_column()
    assessment_id: Mapped[uuid.UUID | None] = mapped_column()
    # Not met, or partly met; a non-compliance has no severity.
    conclusion: Mapped[ComplianceStatus | None] = mapped_column(
        _enum(ComplianceStatus, "compliance_status")
    )
    # NULL: the audit could not calculate the risk (never shown as low).
    severity: Mapped[Severity | None] = mapped_column(_enum(Severity, "finding_severity"))
    priority: Mapped[RemediationPriority | None] = mapped_column(
        _enum(RemediationPriority, "remediation_priority")
    )
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    kev_listed: Mapped[bool | None] = mapped_column(Boolean)
    owner_name: Mapped[str | None] = mapped_column(String(200))  # as the audit wrote it
    left_as: Mapped[FixStatus] = mapped_column(
        _enum(FixStatus, "client_fix_status"), nullable=False
    )
    # When the audit was completed (a later import does not change it).
    concluded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = _created_at()


class ClientFixUpdate(UUIDPrimaryKey, Base):
    __tablename__ = "client_fix_updates"
    __table_args__ = (
        _entry_fk("fk_client_fix_updates_entry"),
        CheckConstraint(
            "(kind = 'due_date') = (proposed_due_date IS NOT NULL)", name="date_when_proposed"
        ),
        CheckConstraint("kind = 'due_date' OR status = 'NOTED'", name="only_dates_decided"),
        Index("ix_client_fix_updates_entry", "client_fix_id", "created_at"),
        Index(
            "uq_client_fix_updates_open",
            "client_fix_id",
            unique=True,
            postgresql_where=text("status = 'OPEN'"),
        ),
    )

    client_fix_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[FixUpdateKind] = mapped_column(
        _enum(FixUpdateKind, "client_fix_update_kind"), nullable=False
    )
    body: Mapped[str] = mapped_column(Text, nullable=False)
    proposed_due_date: Mapped[date | None] = mapped_column(Date)
    status: Mapped[UpdateStatus] = mapped_column(
        _enum(UpdateStatus, "risk_update_status"), nullable=False
    )
    author_user_id: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created_at()
    reviewed_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(Text)


class ClientFixVerification(UUIDPrimaryKey, Base):
    """What an audit team checked. Append-only; "fixed" needs evidence."""

    __tablename__ = "client_fix_verifications"
    __table_args__ = (
        _entry_fk("fk_client_fix_verifications_entry"),
        _audit_fk("fk_client_fix_verifications_audit"),
        CheckConstraint(
            "result <> 'FIXED' OR retest_id IS NOT NULL "
            "OR assessment_id IS NOT NULL "
            "OR jsonb_array_length(evidence_ids) + jsonb_array_length(file_ids) > 0",
            name="fixed_needs_evidence",
        ),
        _assessment_fk("fk_client_fix_verifications_assessment"),
        UniqueConstraint("retest_id", name="uq_client_fix_verifications_retest"),
        Index("ix_client_fix_verifications_entry", "client_fix_id", "created_at"),
    )

    client_fix_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    result: Mapped[FixResult] = mapped_column(_enum(FixResult, "client_fix_result"), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_ids: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    file_ids: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    # A retest recorded on the vulnerability itself, with its own evidence.
    retest_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("vulnerability_retests.id", ondelete="RESTRICT")
    )
    # Sprint 17: the control assessed again by this audit, with its own sources.
    assessment_id: Mapped[uuid.UUID | None] = mapped_column()
    verified_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created_at()


class ClientFixShare(UUIDPrimaryKey, Base):
    __tablename__ = "client_fix_shares"
    __table_args__ = (
        _entry_fk("fk_client_fix_shares_entry"),
        _audit_fk("fk_client_fix_shares_audit"),
        CheckConstraint("(status = 'SHARED') = (ended_at IS NULL)", name="ended_when_final"),
        Index(
            "uq_client_fix_shares_active",
            "client_fix_id",
            "audit_id",
            unique=True,
            postgresql_where=text("status IN ('SHARED', 'CHECKED')"),
        ),
        Index("ix_client_fix_shares_audit", "audit_id", "status"),
    )

    client_fix_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    status: Mapped[FixShareStatus] = mapped_column(
        _enum(FixShareStatus, "client_fix_share_status"), nullable=False
    )
    shared_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    shared_at: Mapped[datetime] = _created_at()
    ended_by_user_id: Mapped[uuid.UUID | None] = _user_fk()  # first checked, withdrawn
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # What the team saw, kept when the audit ends: later client work is not theirs to see.
    seen: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class ClientFixEvent(_History, Base):
    __tablename__ = "client_fix_events"
    __table_args__ = (
        _entry_fk("fk_client_fix_events_entry"),
        Index("ix_client_fix_events_entry", "client_fix_id", "created_at"),
    )

    client_fix_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
