from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Index,
    SmallInteger,
    String,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, utcnow


class AuditEvent(Base):
    """Append-only security & activity log.

    UPDATE and DELETE are blocked at the database level by a trigger created in
    the initial migration, so application bugs cannot rewrite history.
    """

    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_events_org_time", "organization_id", "occurred_at"),
        # Sprint 20: an organisation's log is read by number, newest first.
        Index("ix_audit_events_org_id", "organization_id", "id"),
        # and what one person did lately is counted at each of their downloads.
        Index("ix_audit_events_actor_time", "actor_user_id", "occurred_at"),
        CheckConstraint("outcome IN ('success', 'failure', 'denied')", name="outcome_valid"),
        # Audit engagement history (Sprint 02) is read by details->>'audit_id'.
        Index("ix_audit_events_audit_id", text("(details->>'audit_id')")),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        default=utcnow,
        nullable=False,
        index=True,
    )
    # Deliberately no foreign keys: the log must outlive deleted users/organisations
    # and cascading SET NULL would require UPDATEs, which the trigger forbids.
    organization_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    actor_email: Mapped[str | None] = mapped_column(String(320))
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)  # success|failure|denied
    target_type: Mapped[str | None] = mapped_column(String(64))
    target_id: Mapped[str | None] = mapped_column(String(64))
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(500))
    request_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    # Sprint 20: the actor was a platform administrator at that moment. Empty for events
    # recorded before, and when nobody acted.
    by_platform_admin: Mapped[bool | None] = mapped_column()

    about: Mapped[list[AuditEventOrganization]] = relationship(
        primaryjoin="AuditEvent.id == foreign(AuditEventOrganization.event_id)"
    )


class AuditEventOrganization(Base):
    """Sprint 20: an organisation other than the one an event was recorded for, which it
    is about and which may see it: the client whose file the audit firm opened, or the
    organisations a person had access to when they signed in.

    Written with the event, append-only like it. Who may see what is decided by
    ``app/core/security_log.py`` when the event is read, not by this row alone."""

    __tablename__ = "audit_event_organizations"

    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    # Not a foreign key in the database: nothing is ever deleted from ``audit_events``, and
    # a reference to it would answer a TRUNCATE before the trigger that forbids it.
    event_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)


class SecurityLogState(Base):
    """One row, written by migration 0025: from which event on ``AuditEventOrganization``
    is kept. Earlier events are found through the audit they name."""

    __tablename__ = "security_log_state"
    __table_args__ = (CheckConstraint("id = 1", name="one_row"),)

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    since: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_event_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
