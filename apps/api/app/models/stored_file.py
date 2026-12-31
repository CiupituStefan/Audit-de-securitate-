"""The stored files as a whole (Sprint 23): the last check of each, and the keys that open
them. Neither changes anything in the records of the files themselves."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, Index, LargeBinary, String, Uuid, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, utcnow

RESULTS = ("ok", "missing", "damaged", "no_key", "refused")


class StoredFileCheck(Base):
    """What the regular check last found, for a place in the store. The row goes when no
    record names that place any more. What was found stays in the security log."""

    __tablename__ = "stored_file_checks"
    __table_args__ = (
        CheckConstraint(f"result IN {RESULTS}", name="result_known"),
        CheckConstraint("(result = 'ok') = (problem_since IS NULL)", name="problem_dated"),
        Index("ix_stored_file_checks_checked_at", "checked_at"),
    )

    storage_key: Mapped[str] = mapped_column(String(500), primary_key=True)
    source: Mapped[str] = mapped_column(String(40), nullable=False)
    row_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    # The name of its key, as the file says it.
    key_name: Mapped[str | None] = mapped_column(String(32))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    result: Mapped[str] = mapped_column(String(10), nullable=False)
    problem_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class StorageKey(Base):
    """A key the application stored files with, by name. ``sample`` is a fixed text
    encrypted with it: it shows at the start whether the key is still the same."""

    __tablename__ = "storage_keys"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    sample: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    # No stored file needs it: the application starts without it.
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
