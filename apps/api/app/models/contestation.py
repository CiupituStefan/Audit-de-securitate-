"""Formal contestation of findings (Sprint 11, R51).

* ``finding_contestations``: the client's position on one confirmed technical finding or
  vulnerability match (``CTS-nnn`` per audit), the audit team's response and the
  independent reviewer's decision. At most one open contestation per item. What the
  client wrote never changes and a closed row is frozen (trigger
  ``finding_contestation_guard``).
* ``contestation_documents``: library versions (through their share with the audit)
  cited as evidence. Uploaded evidence is an ``operation_files`` row.
* ``contestation_events``: append-only history.

Four eyes in the database: the decider differs from the person who confirmed the item,
who wrote the response and who opened the contestation.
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

from app.core.contestations import ContestStatus, Grounds, TargetKind
from app.db.base import Base, UUIDPrimaryKey, utcnow
from app.models.operations import _audit_fk, _History, _idempotency_index
from app.models.organization import _enum

_OPEN = "status IN ('OPEN', 'MORE_INFO', 'RESPONDED')"


def _user_fk() -> Mapped[uuid.UUID | None]:
    return mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class FindingContestation(UUIDPrimaryKey, Base):
    __tablename__ = "finding_contestations"
    __table_args__ = (
        _audit_fk("fk_contestations_audit_client"),
        ForeignKeyConstraint(
            ["match_id", "client_organization_id"],
            ["vulnerability_matches.id", "vulnerability_matches.organization_id"],
            name="fk_contestations_match_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint("audit_id", "number", name="uq_contestations_number"),
        UniqueConstraint(
            "id", "audit_id", "client_organization_id", name="uq_contestations_id_tenant"
        ),
        CheckConstraint(
            "(target_kind = 'finding' AND finding_id IS NOT NULL AND match_id IS NULL)"
            " OR (target_kind = 'vulnerability' AND match_id IS NOT NULL"
            " AND finding_id IS NULL)",
            name="target_shape",
        ),
        CheckConstraint(
            "decided_by_user_id IS NULL OR ("
            "decided_by_user_id IS DISTINCT FROM confirmed_by_user_id"
            " AND decided_by_user_id IS DISTINCT FROM responded_by_user_id"
            " AND decided_by_user_id IS DISTINCT FROM created_by_user_id)",
            name="four_eyes",
        ),
        CheckConstraint(
            "status NOT IN ('UPHELD', 'PARTIALLY_UPHELD', 'DISMISSED')"
            " OR (decided_at IS NOT NULL AND decision_note IS NOT NULL)",
            name="decision_reasoned",
        ),
        CheckConstraint(
            "(change IS NOT NULL) = (status IN ('UPHELD', 'PARTIALLY_UPHELD'))",
            name="change_only_when_upheld",
        ),
        # One open contestation per item.
        Index(
            "uq_contestations_open_finding",
            "finding_id",
            unique=True,
            postgresql_where=text(f"finding_id IS NOT NULL AND {_OPEN}"),
        ),
        Index(
            "uq_contestations_open_match",
            "match_id",
            unique=True,
            postgresql_where=text(f"match_id IS NOT NULL AND {_OPEN}"),
        ),
        Index("ix_contestations_audit_status", "audit_id", "status"),
        _idempotency_index("contestations"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    target_kind: Mapped[TargetKind] = mapped_column(
        _enum(TargetKind, "contestation_target"), nullable=False
    )
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("technical_findings.id", ondelete="CASCADE")
    )
    match_id: Mapped[uuid.UUID | None] = mapped_column()
    # Frozen when opened: the item as the client saw it.
    target_label: Mapped[str] = mapped_column(String(300), nullable=False)
    target_status: Mapped[str] = mapped_column(String(32), nullable=False)
    confirmed_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    # The client's position.
    grounds: Mapped[Grounds] = mapped_column(_enum(Grounds, "contestation_grounds"), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    proposed_outcome: Mapped[str | None] = mapped_column(Text)
    created_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    status: Mapped[ContestStatus] = mapped_column(
        _enum(ContestStatus, "contestation_status"), nullable=False
    )
    # Deadlines: information and reminders only, nothing is decided when one passes.
    response_due_on: Mapped[date] = mapped_column(Date, nullable=False)
    decision_due_on: Mapped[date | None] = mapped_column(Date)
    response_extended: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    decision_extended: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    # The team may ask the client for more evidence once.
    info_note: Mapped[str | None] = mapped_column(Text)
    info_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    info_reply: Mapped[str | None] = mapped_column(Text)
    info_replied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The team's response (shown to the client without its author).
    response: Mapped[str | None] = mapped_column(Text)
    response_internal_note: Mapped[str | None] = mapped_column(Text)  # never for the client
    responded_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    responded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The independent reviewer's decision.
    decision_note: Mapped[str | None] = mapped_column(Text)
    decision_internal_note: Mapped[str | None] = mapped_column(Text)  # never for the client
    decided_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The applied change: ``{"kind", "from", "to", ...}`` (only when upheld).
    change: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    withdrawn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    withdraw_note: Mapped[str | None] = mapped_column(Text)
    idempotency_key: Mapped[str | None] = mapped_column(String(100))
    version: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)


class ContestationDocument(UUIDPrimaryKey, Base):
    """A shared library version cited as evidence. The file is read through the share,
    so the library's own rules (restricted downloads, revocation) keep applying."""

    __tablename__ = "contestation_documents"
    __table_args__ = (
        ForeignKeyConstraint(
            ["contestation_id", "audit_id", "client_organization_id"],
            [
                "finding_contestations.id",
                "finding_contestations.audit_id",
                "finding_contestations.client_organization_id",
            ],
            name="fk_contestation_documents_contestation",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["share_id", "audit_id", "client_organization_id"],
            ["library_shares.id", "library_shares.audit_id", "library_shares.organization_id"],
            name="fk_contestation_documents_share",
            ondelete="CASCADE",
        ),
        UniqueConstraint("contestation_id", "share_id", name="uq_contestation_documents_share"),
    )

    contestation_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    share_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    added_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class ContestationEvent(_History, Base):
    __tablename__ = "contestation_events"
    __table_args__ = (
        Index("ix_contestation_events_contestation", "contestation_id", "created_at"),
    )

    contestation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("finding_contestations.id", ondelete="CASCADE"), nullable=False
    )
