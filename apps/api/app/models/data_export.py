"""A client's data export and the end of a relationship (Sprint 18).

Guards of migration 0023: an export only moves along ``EXPORT_TRANSITIONS`` and what was
asked never changes; a part is erased once; history is append-only; nothing is deleted.
The archives themselves are in the file store, under the client's prefix, and are erased
for good (``data_export_parts.erased_at``) when the export ends.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.data_export import EndingStatus, ExportEventKind, ExportStatus
from app.db.base import Base, UUIDPrimaryKey, utcnow


def _one_of(column: str, values: type[ExportStatus | ExportEventKind | EndingStatus]) -> str:
    return f"{column} IN ({','.join(repr(v.value) for v in values)})"


def _export_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["export_id", "organization_id"],
        ["data_exports.id", "data_exports.organization_id"],
        name=name,
        ondelete="RESTRICT",
    )


class DataExport(UUIDPrimaryKey, Base):
    __tablename__ = "data_exports"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_data_exports_id_org"),
        CheckConstraint(_one_of("status", ExportStatus), name="status_known"),
        CheckConstraint("progress BETWEEN 0 AND 100", name="progress_percent"),
        CheckConstraint(
            "status NOT IN ('READY','EXPIRED') OR (ready_at IS NOT NULL AND "
            "expires_at IS NOT NULL AND snapshot_at IS NOT NULL AND size_bytes IS NOT NULL)",
            name="ready_complete",
        ),
        CheckConstraint(
            "(status IN ('FAILED','EXPIRED','DELETED')) = (ended_at IS NOT NULL)",
            name="ended_dated",
        ),
        Index(
            "uq_data_exports_active",
            "organization_id",
            unique=True,
            postgresql_where=text("status IN ('QUEUED','RUNNING')"),
        ),
        Index("ix_data_exports_org_requested", "organization_id", "requested_at"),
        Index(
            "ix_data_exports_live",
            "status",
            postgresql_where=text("status IN ('QUEUED','RUNNING','READY')"),
        ),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    requested_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    lang: Mapped[str] = mapped_column(String(2), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    progress: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Renewed while a worker is at it; a lapsed one means the worker is gone.
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    worker_ref: Mapped[str | None] = mapped_column(String(120))
    error_code: Mapped[str | None] = mapped_column(String(64))
    # The instant of the database that the export shows.
    snapshot_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ready_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ended_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    format_version: Mapped[int | None] = mapped_column(Integer)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    # Figures only: records per section, files per status.
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class DataExportPart(UUIDPrimaryKey, Base):
    """One archive in the file store. The row is committed before the content is stored,
    so nothing can be left in the store without a row that says so."""

    __tablename__ = "data_export_parts"
    __table_args__ = (
        _export_fk("fk_data_export_parts_export"),
        UniqueConstraint("export_id", "attempt", "number", name="uq_data_export_parts_number"),
        UniqueConstraint("storage_key", name="uq_data_export_parts_key"),
        CheckConstraint("number > 0 AND attempt > 0 AND size_bytes > 0", name="positive"),
        CheckConstraint("char_length(sha256) = 64", name="sha256_length"),
        Index(
            "ix_data_export_parts_kept",
            "export_id",
            postgresql_where=text("erased_at IS NULL"),
        ),
    )

    export_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    storage_key: Mapped[str] = mapped_column(String(500), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    erased_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DataExportEvent(UUIDPrimaryKey, Base):
    """Append-only: every step of an export, every download."""

    __tablename__ = "data_export_events"
    __table_args__ = (
        _export_fk("fk_data_export_events_export"),
        CheckConstraint(_one_of("kind", ExportEventKind), name="kind_known"),
        Index("ix_data_export_events_export", "export_id", "occurred_at"),
    )

    export_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb"), nullable=False
    )


class RelationshipEnding(UUIDPrimaryKey, Base):
    """The date on which a client's access is planned to end. Changes nothing by itself."""

    __tablename__ = "relationship_endings"
    __table_args__ = (
        CheckConstraint(_one_of("status", EndingStatus), name="status_known"),
        CheckConstraint("(status = 'PLANNED') = (closed_at IS NULL)", name="closed_dated"),
        Index(
            "uq_relationship_endings_planned",
            "organization_id",
            unique=True,
            postgresql_where=text("status = 'PLANNED'"),
        ),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    planned_on: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    closed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
