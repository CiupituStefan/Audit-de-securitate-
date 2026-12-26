"""Data retention, legal hold and controlled disposal (Sprint 12, R64).

* ``retention_policies``: the provider's periods per class of data, in versions. One
  draft and one approved version at most; the approver is never the author.
* ``legal_holds``: ``HLD-nnn`` on one audit or on one client; released only by a second
  administrator.
* ``disposal_lists`` and ``disposal_items``: ``DSP-nnn``, what may be deleted, reviewed
  by one administrator and approved by another; the items keep name, size and SHA-256.
* ``retention_events``: append-only history of all three.

The trigger ``retention_guard`` refuses every DELETE, freezes what was decided and what
describes an item, and freezes a closed row.
"""

from __future__ import annotations

import uuid
from datetime import datetime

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
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.retention import (
    HoldScope,
    HoldStatus,
    ItemStatus,
    ListStatus,
    PolicyStatus,
    RetentionClass,
)
from app.db.base import Base, UUIDPrimaryKey, utcnow
from app.models.operations import _History
from app.models.organization import _enum


def _user_fk() -> Mapped[uuid.UUID | None]:
    return mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


def _org_fk() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False)


def _created_at() -> Mapped[datetime]:
    return mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


def _when() -> Mapped[datetime | None]:
    return mapped_column(DateTime(timezone=True))


def _version() -> Mapped[int]:
    return mapped_column(Integer, default=1, server_default="1", nullable=False)


class RetentionPolicy(UUIDPrimaryKey, Base):
    __tablename__ = "retention_policies"
    __table_args__ = (
        UniqueConstraint("organization_id", "number", name="uq_retention_policies_number"),
        CheckConstraint(
            "approved_by_user_id IS NULL OR approved_by_user_id IS DISTINCT FROM author_user_id",
            name="four_eyes",
        ),
        CheckConstraint("(status = 'DRAFT') = (approved_at IS NULL)", name="approved_when_final"),
        Index(
            "uq_retention_policies_draft",
            "organization_id",
            unique=True,
            postgresql_where=text("status = 'DRAFT'"),
        ),
        Index(
            "uq_retention_policies_approved",
            "organization_id",
            unique=True,
            postgresql_where=text("status = 'APPROVED'"),
        ),
    )

    organization_id: Mapped[uuid.UUID] = _org_fk()
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[PolicyStatus] = mapped_column(
        _enum(PolicyStatus, "retention_policy_status"), nullable=False
    )
    periods: Mapped[dict[str, int]] = mapped_column(JSONB, nullable=False)  # class -> months
    note: Mapped[str | None] = mapped_column(Text)
    # The last person who wrote the periods: whoever edits a draft becomes its author.
    author_user_id: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created_at()
    approved_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    approved_at: Mapped[datetime | None] = _when()
    replaced_at: Mapped[datetime | None] = _when()
    version: Mapped[int] = _version()


class LegalHold(UUIDPrimaryKey, Base):
    __tablename__ = "legal_holds"
    __table_args__ = (
        UniqueConstraint("organization_id", "number", name="uq_legal_holds_number"),
        ForeignKeyConstraint(
            ["organization_id", "client_organization_id"],
            [
                "provider_client_links.provider_organization_id",
                "provider_client_links.client_organization_id",
            ],
            name="fk_legal_holds_link",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["audit_id", "client_organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_legal_holds_audit_client",
            ondelete="RESTRICT",
        ),
        CheckConstraint("(scope = 'audit') = (audit_id IS NOT NULL)", name="scope_shape"),
        CheckConstraint(
            "released_by_user_id IS NULL"
            " OR released_by_user_id IS DISTINCT FROM release_requested_by_user_id",
            name="four_eyes",
        ),
        CheckConstraint("(status = 'RELEASED') = (released_at IS NOT NULL)", name="released"),
        Index(
            "ix_legal_holds_blocking",
            "client_organization_id",
            "organization_id",
            postgresql_where=text("status <> 'RELEASED'"),
        ),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)  # the provider
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID | None] = mapped_column()
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    scope: Mapped[HoldScope] = mapped_column(_enum(HoldScope, "legal_hold_scope"), nullable=False)
    status: Mapped[HoldStatus] = mapped_column(
        _enum(HoldStatus, "legal_hold_status"), nullable=False
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)  # never for the client
    case_reference: Mapped[str | None] = mapped_column(String(120))  # never for the client
    placed_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    placed_at: Mapped[datetime] = _created_at()
    release_requested_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    release_requested_at: Mapped[datetime | None] = _when()
    release_note: Mapped[str | None] = mapped_column(Text)
    released_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    released_at: Mapped[datetime | None] = _when()
    version: Mapped[int] = _version()


class DisposalList(UUIDPrimaryKey, Base):
    __tablename__ = "disposal_lists"
    __table_args__ = (
        UniqueConstraint("organization_id", "number", name="uq_disposal_lists_number"),
        UniqueConstraint("id", "organization_id", name="uq_disposal_lists_id_org"),
        CheckConstraint(
            "decided_by_user_id IS NULL"
            " OR decided_by_user_id IS DISTINCT FROM submitted_by_user_id",
            name="four_eyes",
        ),
        CheckConstraint(
            "status NOT IN ('APPROVED', 'COMPLETED', 'REJECTED')"
            " OR (submitted_at IS NOT NULL AND decided_at IS NOT NULL)",
            name="decided_when_final",
        ),
        # One list under review per provider. An approved one may stay open while a file
        # the storage refuses is retried; the next list leaves that file out.
        Index(
            "uq_disposal_lists_open",
            "organization_id",
            unique=True,
            postgresql_where=text("status IN ('DRAFT', 'SUBMITTED')"),
        ),
    )

    organization_id: Mapped[uuid.UUID] = _org_fk()
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[ListStatus] = mapped_column(
        _enum(ListStatus, "disposal_list_status"), nullable=False
    )
    policy_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("retention_policies.id", ondelete="RESTRICT"), nullable=False
    )
    # Null when the monthly job built it.
    created_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created_at()
    submitted_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    submitted_at: Mapped[datetime | None] = _when()
    decided_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    decided_at: Mapped[datetime | None] = _when()
    decision_note: Mapped[str | None] = mapped_column(Text)
    completed_at: Mapped[datetime | None] = _when()
    reminded_at: Mapped[datetime | None] = _when()  # one reminder per list
    version: Mapped[int] = _version()


class DisposalItem(UUIDPrimaryKey, Base):
    __tablename__ = "disposal_items"
    __table_args__ = (
        ForeignKeyConstraint(
            ["list_id", "organization_id"],
            ["disposal_lists.id", "disposal_lists.organization_id"],
            name="fk_disposal_items_list",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["audit_id", "client_organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_disposal_items_audit_client",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("list_id", "kind", "target_id", name="uq_disposal_items_target"),
        CheckConstraint(
            "(status = 'DISPOSED') = (disposed_at IS NOT NULL)", name="disposed_when_gone"
        ),
        Index("ix_disposal_items_client", "client_organization_id", "status"),
        # A file is disposed of once.
        Index(
            "uq_disposal_items_disposed",
            "kind",
            "target_id",
            unique=True,
            postgresql_where=text("status = 'DISPOSED'"),
        ),
    )

    list_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)  # the provider
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    # The file's audit; for a library version, the last audit it was shared with.
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[RetentionClass] = mapped_column(
        _enum(RetentionClass, "retention_class"), nullable=False
    )
    target_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    label: Mapped[str] = mapped_column(String(300), nullable=False)
    # False for what the client could never open (internal conversations, unconfirmed
    # vulnerabilities, raw evidence): the client sees that it is gone, not its name.
    client_visible: Mapped[bool] = mapped_column(Boolean, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    eligible_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[ItemStatus] = mapped_column(
        _enum(ItemStatus, "disposal_item_status"), nullable=False
    )
    note: Mapped[str | None] = mapped_column(Text)  # why it was excluded
    error: Mapped[str | None] = mapped_column(String(64))
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    disposed_at: Mapped[datetime | None] = _when()


class RetentionEvent(_History, Base):
    __tablename__ = "retention_events"
    __table_args__ = (
        Index("ix_retention_events_subject", "subject_id", "created_at"),
        Index("ix_retention_events_org", "organization_id", "created_at"),
    )

    organization_id: Mapped[uuid.UUID] = _org_fk()
    # A policy, a hold or a disposal list (never deleted, so a plain id is enough).
    subject_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
