"""Passkeys and security keys (Sprint 22). Only their public half is ever here."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    LargeBinary,
    String,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKey, utcnow


class UserKey(UUIDPrimaryKey, Base):
    __tablename__ = "user_keys"
    __table_args__ = (
        CheckConstraint("length(credential_id) BETWEEN 1 AND 1023", name="credential_id_length"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, unique=True, nullable=False)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    # What the key says it signed so far; 0 for those that do not count.
    sign_count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    # As it said when it was added: it remembers the account and checks the person, so it
    # signs in without a password. What decides is each sign-in, not this.
    alone: Mapped[bool] = mapped_column(Boolean, nullable=False)
    # May be copied to the person's other devices by whoever made it.
    synced: Mapped[bool] = mapped_column(Boolean, nullable=False)
    transports: Mapped[str | None] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UserKeyChallenge(UUIDPrimaryKey, Base):
    """What a key was asked to sign: once, within minutes, for one purpose and, except when
    nobody is signed in yet, in one session. Answering deletes it."""

    __tablename__ = "user_key_challenges"
    __table_args__ = (
        CheckConstraint("purpose IN ('add','second','confirm','alone')", name="purpose_known"),
        CheckConstraint(
            "(purpose = 'alone') = (user_id IS NULL) AND (user_id IS NULL) = (session_id IS NULL)",
            name="whose",
        ),
    )

    challenge_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    purpose: Mapped[str] = mapped_column(String(16), nullable=False)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("user_sessions.id", ondelete="CASCADE"), index=True
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )
