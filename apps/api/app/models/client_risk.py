"""A client's risks across audits (Sprint 14, R60).

* ``client_risks``: ``CRK-nnn``, one per risk the client follows, with the treatment as
  the client runs it now. **No level here**: it is read from the latest assessment.
* ``client_risk_assessments``: what each completed audit concluded (append-only).
* ``client_risk_updates``: what the client declared between audits.
* ``client_risk_shares``: entries the client showed to the team of one running audit.
* ``client_risk_events``: append-only history.

Composite foreign keys keep an entry, the audits that assessed it and the audits it is
shared with in the same client organisation. The trigger ``client_risk_guard`` refuses
every DELETE, freezes what was decided, and lets an entry become accepted or closed only
when its latest assessment says so.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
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

from app.core.client_risks import FollowStatus, FollowUpdateKind, ShareStatus
from app.core.risks import OrgRiskLevel, RiskStatus, Treatment, UpdateStatus
from app.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow
from app.models.operations import _History
from app.models.organization import _enum


def _user_fk() -> Mapped[uuid.UUID | None]:
    return mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


def _created_at() -> Mapped[datetime]:
    return mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


def _entry_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["client_risk_id", "organization_id"],
        ["client_risks.id", "client_risks.organization_id"],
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


def _audit_risk_fk(name: str, column: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        [column, "audit_id", "organization_id"],
        ["audit_risks.id", "audit_risks.audit_id", "audit_risks.client_organization_id"],
        name=name,
        ondelete="RESTRICT",
    )


class ClientRisk(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "client_risks"
    __table_args__ = (
        UniqueConstraint("organization_id", "number", name="uq_client_risks_number"),
        UniqueConstraint("id", "organization_id", name="uq_client_risks_id_org"),
        ForeignKeyConstraint(
            ["merged_into_id", "organization_id"],
            ["client_risks.id", "client_risks.organization_id"],
            name="fk_client_risks_merged_into",
            ondelete="RESTRICT",
        ),
        CheckConstraint("number >= 1", name="number_positive"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("merged_into_id IS NULL OR merged_into_id <> id", name="not_itself"),
        CheckConstraint(
            "(status = 'DECLARED_DONE') = (declared_done_at IS NOT NULL)", name="done_dated"
        ),
        CheckConstraint(
            "accepted_until IS NULL OR status = 'ACCEPTED'", name="until_when_accepted"
        ),
        Index("ix_client_risks_org_status", "organization_id", "status"),
        Index("ix_client_risks_merged_into", "merged_into_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    number: Mapped[int] = mapped_column(Integer, nullable=False)  # CRK-<n> of the client
    # As the last audit team wrote them.
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    threat: Mapped[str | None] = mapped_column(Text)
    vulnerability: Mapped[str | None] = mapped_column(Text)
    consequence: Mapped[str | None] = mapped_column(Text)
    existing_controls: Mapped[str | None] = mapped_column(Text)
    # As the client runs them now.
    status: Mapped[FollowStatus] = mapped_column(
        _enum(FollowStatus, "client_risk_status"), default=FollowStatus.OPEN, nullable=False
    )
    treatment: Mapped[Treatment | None] = mapped_column(_enum(Treatment, "risk_treatment"))
    treatment_plan: Mapped[str | None] = mapped_column(Text)
    owner_user_id: Mapped[uuid.UUID | None] = _user_fk()
    due_date: Mapped[date | None] = mapped_column(Date)
    declared_done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    accepted_until: Mapped[date | None] = mapped_column(Date)
    merged_into_id: Mapped[uuid.UUID | None] = mapped_column()
    version: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)


class ClientRiskAssessment(UUIDPrimaryKey, Base):
    """The conclusion of one completed audit. Append-only."""

    __tablename__ = "client_risk_assessments"
    __table_args__ = (
        _entry_fk("fk_client_risk_assessments_entry"),
        _audit_risk_fk("fk_client_risk_assessments_audit_risk", "audit_risk_id"),
        UniqueConstraint("client_risk_id", "number", name="uq_client_risk_assessments_number"),
        UniqueConstraint("audit_risk_id", name="uq_client_risk_assessments_audit_risk"),
        CheckConstraint("number >= 1", name="number_positive"),
    )

    client_risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    # Residual level when there is one, otherwise inherent.
    level: Mapped[OrgRiskLevel] = mapped_column(
        _enum(OrgRiskLevel, "org_risk_level"), nullable=False
    )
    inherent_level: Mapped[OrgRiskLevel] = mapped_column(
        _enum(OrgRiskLevel, "org_risk_level"), nullable=False
    )
    residual_level: Mapped[OrgRiskLevel | None] = mapped_column(
        _enum(OrgRiskLevel, "org_risk_level")
    )
    outcome: Mapped[RiskStatus] = mapped_column(_enum(RiskStatus, "risk_status"), nullable=False)
    closed_reason: Mapped[str | None] = mapped_column(Text)
    methodology_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey(
            "risk_methodology_versions.id",
            name="fk_client_risk_assessments_methodology",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    # When the audit was completed (a later import does not change it).
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ClientRiskUpdate(UUIDPrimaryKey, Base):
    __tablename__ = "client_risk_updates"
    __table_args__ = (
        _entry_fk("fk_client_risk_updates_entry"),
        CheckConstraint(
            "(kind = 'due_date') = (proposed_due_date IS NOT NULL)", name="date_when_proposed"
        ),
        CheckConstraint("kind = 'due_date' OR status = 'NOTED'", name="only_dates_decided"),
        Index("ix_client_risk_updates_entry", "client_risk_id", "created_at"),
        Index(
            "uq_client_risk_updates_open",
            "client_risk_id",
            unique=True,
            postgresql_where=text("status = 'OPEN'"),
        ),
    )

    client_risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[FollowUpdateKind] = mapped_column(
        _enum(FollowUpdateKind, "client_risk_update_kind"), nullable=False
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


class ClientRiskShare(UUIDPrimaryKey, Base):
    __tablename__ = "client_risk_shares"
    __table_args__ = (
        _entry_fk("fk_client_risk_shares_entry"),
        _audit_fk("fk_client_risk_shares_audit"),
        _audit_risk_fk("fk_client_risk_shares_audit_risk", "audit_risk_id"),
        CheckConstraint(
            "(status = 'PICKED') = (audit_risk_id IS NOT NULL)", name="risk_when_picked"
        ),
        CheckConstraint("(status = 'SHARED') = (ended_at IS NULL)", name="ended_when_final"),
        Index(
            "uq_client_risk_shares_active",
            "client_risk_id",
            "audit_id",
            unique=True,
            postgresql_where=text("status IN ('SHARED', 'PICKED')"),
        ),
        Index("ix_client_risk_shares_audit", "audit_id", "status"),
    )

    client_risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    status: Mapped[ShareStatus] = mapped_column(
        _enum(ShareStatus, "client_risk_share_status"), nullable=False
    )
    shared_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    shared_at: Mapped[datetime] = _created_at()
    ended_by_user_id: Mapped[uuid.UUID | None] = _user_fk()  # picked, withdrawn
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    audit_risk_id: Mapped[uuid.UUID | None] = mapped_column()
    # What the team saw, kept when the audit ends: later client work is not theirs to see.
    seen: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class ClientRiskEvent(_History, Base):
    __tablename__ = "client_risk_events"
    __table_args__ = (
        _entry_fk("fk_client_risk_events_entry"),
        Index("ix_client_risk_events_entry", "client_risk_id", "created_at"),
    )

    client_risk_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
