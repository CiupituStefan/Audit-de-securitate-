"""Versioned compliance catalogues (Sprint 06.1, R25).

All four tables are append-only (``vuln_append_only_guard``): a correction is a new
catalogue that ``supersedes`` the old one, and every status change is an event. See
``app/core/compliance.py`` for the content classes and ``docs/EVIDENCE_MODEL.md``.

Database rules (migration 0009):

* global catalogues (``OFFICIAL``, ``PLATFORM_GENERATED``) have no organisation; all
  other classes belong to exactly one;
* a catalogue that does not include the source text (``text_included = false``, e.g.
  ISO/IEC or CIS identifiers) cannot hold a control title or body;
* a mapping is never ``OFFICIAL`` and always carries a rationale.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKey, utcnow

_CLASSES = "'OFFICIAL','LICENSED','CLIENT_PROVIDED','INTERNAL_MAPPING','PLATFORM_GENERATED'"


class ComplianceCatalog(UUIDPrimaryKey, Base):
    __tablename__ = "compliance_catalogs"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "framework",
            "version",
            "language",
            "content_class",
            "revision",
            name="uq_compliance_catalog_identity",
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint(f"content_class IN ({_CLASSES})", name="content_class_known"),
        CheckConstraint(
            "(organization_id IS NULL) = (content_class IN ('OFFICIAL','PLATFORM_GENERATED'))",
            name="global_iff_official_or_platform",
        ),
        CheckConstraint(
            "verification_status IN ('VERIFIED','UNVERIFIED','REJECTED')",
            name="verification_status_known",
        ),
        CheckConstraint(
            "completeness IN ('COMPLETE','PARTIAL','IDENTIFIERS_ONLY')", name="completeness_known"
        ),
        CheckConstraint(
            "verification_status <> 'VERIFIED' OR (source_sha256 ~ '^[0-9a-f]{64}$' "
            "AND source_retrieved_at IS NOT NULL)",
            name="verified_has_source_hash",
        ),
        CheckConstraint("text_included OR completeness <> 'COMPLETE'", name="no_text_not_complete"),
        CheckConstraint("revision >= 1", name="revision_positive"),
        CheckConstraint("length(licence) > 0 AND length(usage_rights) > 0", name="rights_stated"),
        Index("ix_compliance_catalogs_framework", "framework", "version"),
    )

    # Stable key of the framework ("nist_csf", "iso_27001", ...).
    framework: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    language: Mapped[str] = mapped_column(String(8), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    content_class: Mapped[str] = mapped_column(String(32), nullable=False)
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), index=True
    )
    publisher: Mapped[str] = mapped_column(String(200), nullable=False)
    source_url: Mapped[str] = mapped_column(String(500), nullable=False)
    source_document: Mapped[str | None] = mapped_column(String(300))
    source_sha256: Mapped[str | None] = mapped_column(String(64))
    source_retrieved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    published_on: Mapped[str | None] = mapped_column(String(40))
    licence: Mapped[str] = mapped_column(String(200), nullable=False)
    usage_rights: Mapped[str] = mapped_column(Text, nullable=False)
    text_included: Mapped[bool] = mapped_column(Boolean, nullable=False)
    verification_status: Mapped[str] = mapped_column(String(20), nullable=False)
    verification_note: Mapped[str | None] = mapped_column(Text)
    completeness: Mapped[str] = mapped_column(String(20), nullable=False)
    completeness_note: Mapped[str | None] = mapped_column(Text)
    requires_human_interpretation: Mapped[bool] = mapped_column(Boolean, nullable=False)
    # SHA-256 of the canonical JSON of the imported content (catalogue + controls).
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("compliance_catalogs.id", ondelete="RESTRICT")
    )
    imported_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class ComplianceCatalogControl(UUIDPrimaryKey, Base):
    __tablename__ = "compliance_catalog_controls"
    __table_args__ = (
        UniqueConstraint("catalog_id", "control_id", name="uq_compliance_catalog_control"),
        CheckConstraint(
            "kind IN ('NORMATIVE','RECOMMENDATION','INFORMATIVE')", name="kind_known"
        ),
    )

    catalog_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("compliance_catalogs.id", ondelete="RESTRICT"), nullable=False
    )
    control_id: Mapped[str] = mapped_column(String(60), nullable=False)
    parent_control_id: Mapped[str | None] = mapped_column(String(60))
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str | None] = mapped_column(Text)
    body: Mapped[str | None] = mapped_column(Text)
    # Translated titles are marked as unofficial; the source language is the reference.
    title_translations: Mapped[dict[str, str]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'"), nullable=False
    )
    requires_interpretation: Mapped[bool] = mapped_column(Boolean, nullable=False)
    source_ref: Mapped[str | None] = mapped_column(String(200))


class ComplianceCatalogEvent(UUIDPrimaryKey, Base):
    __tablename__ = "compliance_catalog_events"

    catalog_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("compliance_catalogs.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    organization_id: Mapped[uuid.UUID | None] = mapped_column()
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class ComplianceMapping(UUIDPrimaryKey, Base):
    __tablename__ = "compliance_mappings"
    __table_args__ = (
        CheckConstraint(
            "content_class IN ('INTERNAL_MAPPING','CLIENT_PROVIDED')", name="never_official"
        ),
        CheckConstraint(
            "relation IN ('EQUIVALENT','RELATED','SUBSET','SUPERSET')", name="relation_known"
        ),
        CheckConstraint("length(rationale) >= 10", name="rationale_required"),
        Index("ix_compliance_mappings_from", "from_catalog_id", "from_control_id"),
    )

    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), index=True
    )
    content_class: Mapped[str] = mapped_column(String(32), nullable=False)
    from_catalog_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("compliance_catalogs.id", ondelete="RESTRICT"), nullable=False
    )
    from_control_id: Mapped[str] = mapped_column(String(60), nullable=False)
    to_catalog_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("compliance_catalogs.id", ondelete="RESTRICT"), nullable=False
    )
    to_control_id: Mapped[str] = mapped_column(String(60), nullable=False)
    relation: Mapped[str] = mapped_column(String(20), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    requires_interpretation: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
