"""In-app notifications and per-user preferences (Sprint 03)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.audit_domain import NotificationKind
from app.db.base import Base, UUIDPrimaryKey
from app.models.organization import _enum


class Notification(UUIDPrimaryKey, Base):
    """One notification for one user.

    ``dedupe_key`` identifies the operation that caused it (e.g. the scope version that
    was submitted); the unique constraint guarantees at most one notification per user
    and operation, even when a request is retried.
    """

    __tablename__ = "notifications"
    __table_args__ = (
        UniqueConstraint("user_id", "dedupe_key", name="uq_notification_user_dedupe"),
        Index("ix_notifications_user_unread", "user_id", "read_at"),
        Index("ix_notifications_email_status", "email_status"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[NotificationKind] = mapped_column(
        _enum(NotificationKind, "notification_kind"), nullable=False
    )
    audit_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("audits.id", ondelete="CASCADE"))
    # Sprint 13: for notifications without an audit, so that a session limited to one
    # organisation shows only that organisation's.
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE")
    )
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    link: Mapped[str | None] = mapped_column(String(300))
    dedupe_key: Mapped[str] = mapped_column(String(200), nullable=False)
    # The row is also the de-duplication record: it exists even when the user turned
    # in-app delivery off for this kind (then in_app=false and it is not listed).
    in_app: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    emailed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Sprint 07: e-mail delivery state. ``disabled`` (preference off), ``unavailable``
    # (no SMTP relay configured: in-app only), ``rate_limited`` (per-user e-mail budget
    # exhausted), ``queued``, ``sent``, ``suppressed`` (bounce list) or ``failed``.
    email_status: Mapped[str | None] = mapped_column(String(20))
    email_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    email_error: Mapped[str | None] = mapped_column(String(64))
    email_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    kind: Mapped[NotificationKind] = mapped_column(
        _enum(NotificationKind, "notification_kind"), primary_key=True
    )
    in_app: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    email: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
