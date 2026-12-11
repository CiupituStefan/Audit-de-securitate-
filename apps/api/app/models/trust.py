"""EU trusted lists and database integrity baselines (Sprint 06.2).

Global (not tenant) data, append-only (``vuln_append_only_guard``, migration 0010):

* ``trusted_list_snapshots``: every download of the LOTL or a national trusted list,
  accepted or refused, with what was checked (signature, signer, sequence, validity).
  An accepted snapshot keeps the exact downloaded bytes (gzip) and their SHA-256.
* ``trusted_list_services``: the services of an accepted national list, one row per
  service, with type, status, status history, identities and extensions.
* ``db_integrity_baselines``: the hashes of the schema's functions, triggers, table
  privileges and role attributes, recorded after a migration (R27 watchdog).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKey, utcnow


class TrustedListSnapshot(UUIDPrimaryKey, Base):
    __tablename__ = "trusted_list_snapshots"
    __table_args__ = (
        CheckConstraint("kind IN ('LOTL', 'TL')", name="kind_values"),
        CheckConstraint("status IN ('ACCEPTED', 'REJECTED')", name="status_values"),
        CheckConstraint(
            "status <> 'ACCEPTED' OR (sha256 IS NOT NULL AND signer_sha256 IS NOT NULL "
            "AND content IS NOT NULL AND sequence_number IS NOT NULL)",
            name="accepted_is_complete",
        ),
        Index("ix_trusted_list_snapshots_latest", "kind", "territory", "fetched_at"),
    )

    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    territory: Mapped[str] = mapped_column(String(8), nullable=False)
    location: Mapped[str] = mapped_column(String(500), nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(300))
    sequence_number: Mapped[int | None] = mapped_column(Integer)
    issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_update: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sha256: Mapped[str | None] = mapped_column(String(64))
    size: Mapped[int | None] = mapped_column(Integer)
    signer_sha256: Mapped[str | None] = mapped_column(String(64))
    signer_subject: Mapped[str | None] = mapped_column(Text)
    # What the signer was checked against: the OJ publication (LOTL) or the LOTL
    # snapshot that announced it (national list).
    verified_with: Mapped[str | None] = mapped_column(String(300))
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("trusted_list_snapshots.id", ondelete="RESTRICT")
    )
    content: Mapped[bytes | None] = mapped_column(LargeBinary)
    service_count: Mapped[int] = mapped_column(
        Integer, default=0, server_default=text("0"), nullable=False
    )
    checks: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'"), nullable=False
    )
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class TrustedListService(UUIDPrimaryKey, Base):
    __tablename__ = "trusted_list_services"
    __table_args__ = (
        Index("ix_trusted_list_services_snapshot", "snapshot_id", "service_type"),
        Index(
            "ix_trusted_list_services_cert",
            "certificate_sha256",
            postgresql_using="gin",
        ),
    )

    snapshot_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("trusted_list_snapshots.id", ondelete="RESTRICT"), nullable=False
    )
    territory: Mapped[str] = mapped_column(String(8), nullable=False)
    tsp_name: Mapped[str] = mapped_column(Text, nullable=False)
    tsp_trade_names: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    service_type: Mapped[str] = mapped_column(String(200), nullable=False)
    service_name: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(200), nullable=False)
    status_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    additional: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    qualifiers: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    certificate_sha256: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), default=list, nullable=False
    )
    certificates: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    certificate_subjects: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    subject_names: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    skis: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    history: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)


class DbIntegrityBaseline(UUIDPrimaryKey, Base):
    __tablename__ = "db_integrity_baselines"

    digest: Mapped[str] = mapped_column(String(64), nullable=False)
    objects: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    recorded_by: Mapped[str] = mapped_column(String(63), nullable=False)
    schema_revision: Mapped[str | None] = mapped_column(String(32))
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
