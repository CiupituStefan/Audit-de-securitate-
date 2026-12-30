"""A person who leaves an organisation, and removing one from the platform (Sprint 19).

Guards of migration 0024: a removal only moves along ``REMOVAL_TRANSITIONS``, what was
asked never changes, and whoever prepared it is not who approved it; both histories are
append-only; nothing is deleted. None of the rows holds the name or the address: they point
to the account, whose name is replaced (``users.removed_at``).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.personal_data import OPEN_REMOVAL, RemovalEventKind, RemovalStatus
from app.db.base import Base, UUIDPrimaryKey, utcnow

_OPEN = ",".join(repr(s.value) for s in OPEN_REMOVAL)


def _one_of(column: str, values: type[RemovalStatus | RemovalEventKind]) -> str:
    return f"{column} IN ({','.join(repr(v.value) for v in values)})"


def _user(*, nullable: bool = False) -> Any:
    return mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=nullable)


def _when() -> Any:
    return mapped_column(DateTime(timezone=True))


def _now() -> Any:
    return mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class PersonRemoval(UUIDPrimaryKey, Base):
    __tablename__ = "person_removals"
    __table_args__ = (
        CheckConstraint(_one_of("status", RemovalStatus), name="status_known"),
        CheckConstraint(
            "status NOT IN ('PREPARED','SCHEDULED','DONE') OR "
            "(prepared_by_user_id IS NOT NULL AND prepared_at IS NOT NULL)",
            name="prepared_complete",
        ),
        CheckConstraint(
            "status NOT IN ('SCHEDULED','DONE') OR (approved_by_user_id IS NOT NULL AND "
            "approved_at IS NOT NULL AND execute_after IS NOT NULL)",
            name="approved_complete",
        ),
        CheckConstraint(
            "approved_by_user_id IS NULL OR (approved_by_user_id <> prepared_by_user_id AND "
            "approved_by_user_id <> user_id AND prepared_by_user_id <> user_id)",
            name="two_people",
        ),
        CheckConstraint(
            "(status IN ('DONE','REFUSED','CANCELLED')) = (ended_at IS NOT NULL)",
            name="ended_dated",
        ),
        Index("uq_person_removals_code", "code", unique=True),
        Index(
            "uq_person_removals_open",
            "user_id",
            unique=True,
            postgresql_where=text(f"status IN ({_OPEN})"),
        ),
        Index(
            "ix_person_removals_due",
            "execute_after",
            postgresql_where=text("status = 'SCHEDULED'"),
        ),
        Index("ix_person_removals_user_id", "user_id"),
        Index("ix_person_removals_organization_id", "organization_id"),
    )

    user_id: Mapped[uuid.UUID] = _user()
    # What stays in place of the name: "Former user <code>".
    code: Mapped[str] = mapped_column(String(12), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    requested_by_user_id: Mapped[uuid.UUID] = _user()
    # The organisation whose administrator asked; none when the person or the platform did.
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT")
    )
    requested_at: Mapped[datetime] = _now()
    prepared_by_user_id: Mapped[uuid.UUID | None] = _user(nullable=True)
    prepared_at: Mapped[datetime | None] = _when()
    approved_by_user_id: Mapped[uuid.UUID | None] = _user(nullable=True)
    approved_at: Mapped[datetime | None] = _when()
    # Until then anybody who may ask for it can also stop it.
    execute_after: Mapped[datetime | None] = _when()
    decision_note: Mapped[str | None] = mapped_column(Text)
    ended_at: Mapped[datetime | None] = _when()
    ended_by_user_id: Mapped[uuid.UUID | None] = _user(nullable=True)
    # What stood in the way when its day came.
    blocked: Mapped[list[str] | None] = mapped_column(JSONB(none_as_null=True))
    # What was done, in numbers.
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))


class PersonRemovalEvent(UUIDPrimaryKey, Base):
    __tablename__ = "person_removal_events"
    __table_args__ = (
        CheckConstraint(_one_of("kind", RemovalEventKind), name="kind_known"),
        Index("ix_person_removal_events_removal", "removal_id", "occurred_at"),
    )

    removal_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("person_removals.id", ondelete="RESTRICT"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    actor_user_id: Mapped[uuid.UUID | None] = _user(nullable=True)
    occurred_at: Mapped[datetime] = _now()
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb"), nullable=False
    )


class MembershipDeparture(UUIDPrimaryKey, Base):
    """Somebody's open work in an organisation went to others: how much, and to whom."""

    __tablename__ = "membership_departures"
    __table_args__ = (
        Index("ix_membership_departures_org", "organization_id", "occurred_at"),
        Index("ix_membership_departures_user_id", "user_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = _user()
    actor_user_id: Mapped[uuid.UUID] = _user()
    occurred_at: Mapped[datetime] = _now()
    items: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb"), nullable=False
    )
