"""Organisational risk register (Sprint 09).

* ``risk_methodologies`` / ``risk_methodology_versions``: a provider organisation's
  versioned methodology (scales, matrix, categories, acceptance threshold). A version
  that is not DRAFT is frozen by the trigger ``risk_methodology_version_guard``.
* ``risk_registers``: one per audit, bound to one exact published methodology version.
* ``audit_risks``: the risks (``RSK-nnn``) with their current inherent and residual
  ratings, treatment, owner and status.
* ``risk_ratings``: every rating ever given (append-only); a re-assessment adds a row and
  never overwrites one.
* ``risk_sources``: evidence links (vulnerability, finding, compliance assessment,
  questionnaire answer). A link never changes the risk.
* ``risk_acceptances``: acceptance requests of the client owner and the reviewer's
  decision (four-eyes above the threshold).
* ``risk_client_updates``: the owner's comments, treatment proposals and progress notes.
* ``risk_methodology_events`` / ``risk_events``: append-only history.

Tenant consistency is enforced by composite foreign keys: everything below a register
belongs to the same audit and client organisation.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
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
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.risks import (
    AcceptanceStatus,
    MethodologyStatus,
    OrgRiskLevel,
    RegisterStatus,
    RiskStatus,
    SourceKind,
    Treatment,
    UpdateKind,
    UpdateStatus,
)
from app.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow
from app.models.operations import _audit_fk, _History, _idempotency_index
from app.models.organization import _enum


def _risk_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["risk_id", "audit_id", "client_organization_id"],
        ["audit_risks.id", "audit_risks.audit_id", "audit_risks.client_organization_id"],
        name=name,
        ondelete="CASCADE",
    )


class RiskMethodology(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "risk_methodologies"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_risk_methodologies_id_org"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class RiskMethodologyVersion(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "risk_methodology_versions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["methodology_id", "organization_id"],
            ["risk_methodologies.id", "risk_methodologies.organization_id"],
            name="fk_risk_methodology_versions_org",
            ondelete="CASCADE",
        ),
        UniqueConstraint("methodology_id", "number", name="uq_risk_methodology_versions_number"),
        CheckConstraint("number >= 1", name="number_positive"),
        CheckConstraint("revision >= 1", name="revision_positive"),
        CheckConstraint(
            "(status = 'DRAFT') = (definition_sha256 IS NULL)", name="hash_when_published"
        ),
        Index(
            "uq_risk_methodology_versions_one_draft",
            "methodology_id",
            unique=True,
            postgresql_where=text("status = 'DRAFT'"),
        ),
    )

    methodology_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[MethodologyStatus] = mapped_column(
        _enum(MethodologyStatus, "risk_methodology_status"),
        default=MethodologyStatus.DRAFT,
        nullable=False,
    )
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    definition_sha256: Mapped[str | None] = mapped_column(String(64))
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    published_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class RiskMethodologyEvent(_History, Base):
    __tablename__ = "risk_methodology_events"
    __table_args__ = (Index("ix_risk_methodology_events", "methodology_id", "created_at"),)

    methodology_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("risk_methodologies.id", ondelete="CASCADE"), nullable=False
    )
    version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("risk_methodology_versions.id", ondelete="CASCADE")
    )


class RiskRegister(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "risk_registers"
    __table_args__ = (
        _audit_fk("fk_risk_registers_audit_client"),
        UniqueConstraint("audit_id", name="uq_risk_registers_audit"),
        UniqueConstraint(
            "id", "audit_id", "client_organization_id", name="uq_risk_registers_tenant"
        ),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("(status = 'SHARED') = (shared_at IS NOT NULL)", name="shared_consistent"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    methodology_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("risk_methodology_versions.id", ondelete="RESTRICT"), nullable=False
    )
    status: Mapped[RegisterStatus] = mapped_column(
        _enum(RegisterStatus, "risk_register_status"),
        default=RegisterStatus.DRAFT,
        nullable=False,
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    shared_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    shared_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class AuditRisk(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "audit_risks"
    __table_args__ = (
        ForeignKeyConstraint(
            ["register_id", "audit_id", "client_organization_id"],
            [
                "risk_registers.id",
                "risk_registers.audit_id",
                "risk_registers.client_organization_id",
            ],
            name="fk_audit_risks_register_tenant",
            ondelete="CASCADE",
        ),
        # Sprint 14: the entry of the client's list this risk assesses again. The same
        # client organisation, and once per audit.
        ForeignKeyConstraint(
            ["origin_client_risk_id", "client_organization_id"],
            ["client_risks.id", "client_risks.organization_id"],
            name="fk_audit_risks_origin",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("audit_id", "origin_client_risk_id", name="uq_audit_risks_origin"),
        UniqueConstraint("audit_id", "number", name="uq_audit_risks_number"),
        UniqueConstraint("id", "audit_id", "client_organization_id", name="uq_audit_risks_tenant"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint(
            "(inherent_likelihood IS NULL) = (inherent_level IS NULL)"
            " AND (inherent_impact IS NULL) = (inherent_level IS NULL)",
            name="inherent_consistent",
        ),
        CheckConstraint(
            "(residual_likelihood IS NULL) = (residual_level IS NULL)"
            " AND (residual_impact IS NULL) = (residual_level IS NULL)",
            name="residual_consistent",
        ),
        CheckConstraint(
            "status = 'IDENTIFIED' OR inherent_level IS NOT NULL", name="assessed_has_rating"
        ),
        CheckConstraint(
            "status <> 'CLOSED' OR closed_reason IS NOT NULL", name="closed_has_reason"
        ),
        Index("ix_audit_risks_audit_status", "audit_id", "status"),
        Index("ix_audit_risks_client_status", "client_organization_id", "status"),
        _idempotency_index("audit_risks"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    register_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)  # RSK-<n> within the audit
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    threat: Mapped[str | None] = mapped_column(Text)
    vulnerability: Mapped[str | None] = mapped_column(Text)
    consequence: Mapped[str | None] = mapped_column(Text)
    categories: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    asset_ids: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    existing_controls: Mapped[str | None] = mapped_column(Text)
    control_refs: Mapped[list[dict[str, str]]] = mapped_column(JSONB, default=list, nullable=False)
    inherent_likelihood: Mapped[int | None] = mapped_column(Integer)
    inherent_impact: Mapped[int | None] = mapped_column(Integer)
    inherent_level: Mapped[OrgRiskLevel | None] = mapped_column(
        _enum(OrgRiskLevel, "org_risk_level")
    )
    residual_likelihood: Mapped[int | None] = mapped_column(Integer)
    residual_impact: Mapped[int | None] = mapped_column(Integer)
    residual_level: Mapped[OrgRiskLevel | None] = mapped_column(
        _enum(OrgRiskLevel, "org_risk_level")
    )
    # Who chose the current residual rating: they cannot approve its acceptance.
    residual_rated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    treatment: Mapped[Treatment | None] = mapped_column(_enum(Treatment, "risk_treatment"))
    treatment_plan: Mapped[str | None] = mapped_column(Text)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    due_date: Mapped[date | None] = mapped_column(Date)
    status: Mapped[RiskStatus] = mapped_column(
        _enum(RiskStatus, "risk_status"), default=RiskStatus.IDENTIFIED, nullable=False
    )
    closed_reason: Mapped[str | None] = mapped_column(Text)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(100))
    due_notified_on: Mapped[date | None] = mapped_column(Date)
    origin_client_risk_id: Mapped[uuid.UUID | None] = mapped_column()
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class RiskRating(UUIDPrimaryKey, Base):
    """One likelihood x impact rating. Append-only: a re-assessment adds a row."""

    __tablename__ = "risk_ratings"
    __table_args__ = (
        _risk_fk("fk_risk_ratings_risk_tenant"),
        CheckConstraint("kind IN ('inherent', 'residual')", name="kind_valid"),
        CheckConstraint("likelihood >= 1 AND impact >= 1", name="rating_positive"),
        Index("ix_risk_ratings_risk", "risk_id", "created_at"),
    )

    risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    likelihood: Mapped[int] = mapped_column(Integer, nullable=False)
    impact: Mapped[int] = mapped_column(Integer, nullable=False)
    level: Mapped[OrgRiskLevel] = mapped_column(
        _enum(OrgRiskLevel, "org_risk_level"), nullable=False
    )
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    methodology_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("risk_methodology_versions.id", ondelete="RESTRICT"), nullable=False
    )
    rated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class RiskSource(UUIDPrimaryKey, Base):
    """Evidence shown next to a risk. A link never changes the risk."""

    __tablename__ = "risk_sources"
    __table_args__ = (
        _risk_fk("fk_risk_sources_risk_tenant"),
        Index(
            "uq_risk_sources_active",
            "risk_id",
            "kind",
            "source_id",
            unique=True,
            postgresql_where=text("removed_at IS NULL"),
        ),
        Index("ix_risk_sources_audit_source", "audit_id", "kind", "source_id"),
    )

    risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[SourceKind] = mapped_column(_enum(SourceKind, "risk_source_kind"), nullable=False)
    source_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    # Label frozen when linked (a later change of the source is not rewritten here).
    label: Mapped[str] = mapped_column(String(300), nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    added_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    removed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class RiskAcceptance(UUIDPrimaryKey, Base):
    __tablename__ = "risk_acceptances"
    __table_args__ = (
        _risk_fk("fk_risk_acceptances_risk_tenant"),
        Index(
            "uq_risk_acceptances_one_pending",
            "risk_id",
            unique=True,
            postgresql_where=text("status = 'PENDING'"),
        ),
        CheckConstraint(
            "(status IN ('PENDING', 'WITHDRAWN')) = (decided_at IS NULL)",
            name="decision_consistent",
        ),
        CheckConstraint(
            "decided_by_user_id IS NULL OR decided_by_user_id <> requested_by_user_id",
            name="four_eyes",
        ),
    )

    risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    level: Mapped[OrgRiskLevel] = mapped_column(
        _enum(OrgRiskLevel, "org_risk_level"), nullable=False
    )
    requires_approval: Mapped[bool] = mapped_column(Boolean, nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    review_until: Mapped[date | None] = mapped_column(Date)
    status: Mapped[AcceptanceStatus] = mapped_column(
        _enum(AcceptanceStatus, "risk_acceptance_status"), nullable=False
    )
    requested_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(Text)


class RiskClientUpdate(UUIDPrimaryKey, Base):
    __tablename__ = "risk_client_updates"
    __table_args__ = (
        _risk_fk("fk_risk_client_updates_risk_tenant"),
        Index("ix_risk_client_updates_risk", "risk_id", "created_at"),
    )

    risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[UpdateKind] = mapped_column(_enum(UpdateKind, "risk_update_kind"), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    proposed_treatment: Mapped[Treatment | None] = mapped_column(_enum(Treatment, "risk_treatment"))
    proposed_due_date: Mapped[date | None] = mapped_column(Date)
    status: Mapped[UpdateStatus] = mapped_column(
        _enum(UpdateStatus, "risk_update_status"), nullable=False
    )
    author_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    reviewed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(Text)


class RiskEvent(_History, Base):
    __tablename__ = "risk_events"
    __table_args__ = (
        Index("ix_risk_events_register", "register_id", "created_at"),
        Index("ix_risk_events_risk", "risk_id", "created_at"),
    )

    register_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("risk_registers.id", ondelete="CASCADE"), nullable=False
    )
    risk_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("audit_risks.id", ondelete="CASCADE")
    )
