"""A person's own account when it changes (Sprint 21): the address, and the right of
platform administrator."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.accounts import EmailChangeOutcome, GrantOutcome, GrantVia
from app.db.base import Base, UUIDPrimaryKey, utcnow


def _values(kind: Any) -> str:
    return ",".join(repr(v.value) for v in kind)


def _when() -> Any:
    return mapped_column(DateTime(timezone=True))


def _now() -> Any:
    return mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class EmailChange(UUIDPrimaryKey, Base):
    """A request to change the address of an account. Nothing changes until the link sent to
    the new address is opened; the link sent to the old one stops it. Only the sums of the
    links are kept. Deleted with the technical data (``technical_data_days``)."""

    __tablename__ = "email_changes"
    __table_args__ = (
        CheckConstraint(f"outcome IN ({_values(EmailChangeOutcome)})", name="outcome_known"),
        CheckConstraint("(closed_at IS NULL) = (outcome IS NULL)", name="closed_complete"),
        Index(
            "uq_email_changes_open",
            "user_id",
            unique=True,
            postgresql_where=text("outcome IS NULL"),
        ),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    old_email: Mapped[str] = mapped_column(String(320), nullable=False)
    new_email: Mapped[str] = mapped_column(String(320), nullable=False)
    confirm_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    stop_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    requested_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    closed_at: Mapped[datetime | None] = _when()
    outcome: Mapped[str | None] = mapped_column(String(16))


class PlatformAdminGrant(UUIDPrimaryKey, Base):
    """Who has, had or is proposed for the right of platform administrator, by whose
    decision, from when to when. ``users.is_platform_admin`` is what is checked; this is how
    it came to be so.

    From the application one proposes, another approves and the person accepts. The address
    and the name are kept only until there is an account to point to."""

    __tablename__ = "platform_admin_grants"
    __table_args__ = (
        CheckConstraint(f"via IN ({_values(GrantVia)})", name="via_known"),
        CheckConstraint(f"outcome IN ({_values(GrantOutcome)})", name="outcome_known"),
        CheckConstraint("(closed_at IS NULL) = (outcome IS NULL)", name="closed_complete"),
        CheckConstraint("(decided_by_user_id IS NULL) = (decided_at IS NULL)", name="decided"),
        # Never one person's decision, whatever the application does.
        CheckConstraint("decided_by_user_id <> proposed_by_user_id", name="two_people"),
        CheckConstraint(
            "via <> 'application' OR accepted_at IS NULL OR "
            "(proposed_by_user_id IS NOT NULL AND decided_by_user_id IS NOT NULL)",
            name="accepted_after_two",
        ),
        CheckConstraint(
            "user_id IS NOT NULL OR (accepted_at IS NULL AND (email IS NOT NULL OR "
            "outcome IS NOT NULL))",
            name="somebody",
        ),
        Index(
            "uq_platform_admin_grants_open",
            "user_id",
            unique=True,
            postgresql_where=text("outcome IS NULL AND user_id IS NOT NULL"),
        ),
        Index(
            "uq_platform_admin_grants_open_email",
            "email",
            unique=True,
            postgresql_where=text("outcome IS NULL AND email IS NOT NULL"),
        ),
    )

    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), index=True
    )
    email: Mapped[str | None] = mapped_column(String(320))
    full_name: Mapped[str | None] = mapped_column(String(200))
    locale: Mapped[str] = mapped_column(String(5), default="ro", nullable=False)
    via: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)
    proposed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    proposed_at: Mapped[datetime] = _now()
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    decided_at: Mapped[datetime | None] = _when()
    expires_at: Mapped[datetime | None] = _when()  # until it is accepted
    accepted_at: Mapped[datetime | None] = _when()
    closed_at: Mapped[datetime | None] = _when()
    outcome: Mapped[str | None] = mapped_column(String(16))
    closed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    end_reason: Mapped[str | None] = mapped_column(Text)
