"""Outgoing email suppression list (Sprint 06.4, R32).

A recipient whose mailbox does not exist (hard bounce) or who reported a message as
spam (complaint) receives no further email: retrying would hurt the sending domain's
reputation and, for a complaint, ignore the person's wish. Only a SHA-256 of the
normalised address is stored (the platform does not need the address to compare it);
the diagnostic is the SMTP enhanced status code only (e.g. ``5.1.1``), never the text
of the bounce, which can quote the message.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, utcnow

SUPPRESSION_REASONS = ("hard_bounce", "complaint")
SUPPRESSION_SOURCES = ("webhook", "dsn")


class EmailSuppression(Base):
    __tablename__ = "email_suppressions"
    __table_args__ = (
        CheckConstraint("reason IN ('hard_bounce', 'complaint')", name="reason_values"),
        CheckConstraint("source IN ('webhook', 'dsn')", name="source_values"),
        CheckConstraint("address_sha256 ~ '^[0-9a-f]{64}$'", name="address_hash_format"),
    )

    address_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    reason: Mapped[str] = mapped_column(String(20), nullable=False)
    source: Mapped[str] = mapped_column(String(20), nullable=False)
    status_code: Mapped[str | None] = mapped_column(String(16))
    recipient_domain: Mapped[str] = mapped_column(String(253), nullable=False)
    events: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_message_id: Mapped[str | None] = mapped_column(String(255))
    # Lifted by a platform administrator (audited): the row is kept as history.
    lifted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lifted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
