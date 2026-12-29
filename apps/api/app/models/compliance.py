"""Versioned compliance catalogues (Sprint 06.1, R25), the lists audits use and the
sources of their assessments (Sprint 17).

The first four tables are append-only (``vuln_append_only_guard``): a correction is a new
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
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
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
        UniqueConstraint("id", "organization_id", name="uq_compliance_catalogs_id_org"),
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
        CheckConstraint("kind IN ('NORMATIVE','RECOMMENDATION','INFORMATIVE')", name="kind_known"),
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


# --- Sprint 17 -------------------------------------------------------------------------------


def _audit_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["audit_id", "organization_id"],
        ["audits.id", "audits.client_organization_id"],
        name=name,
        ondelete="RESTRICT",
    )


class ControlListOffer(UUIDPrimaryKey, Base):
    """A client's own list, offered by its administrator to one audit of that client. The
    composite foreign keys make any other combination impossible."""

    __tablename__ = "control_list_offers"
    __table_args__ = (
        _audit_fk("fk_control_list_offers_audit"),
        ForeignKeyConstraint(
            ["catalog_id", "organization_id"],
            ["compliance_catalogs.id", "compliance_catalogs.organization_id"],
            name="fk_control_list_offers_catalog",
            ondelete="RESTRICT",
        ),
        CheckConstraint("status IN ('OFFERED','WITHDRAWN')", name="status_known"),
        CheckConstraint(
            "(status = 'WITHDRAWN') = (withdrawn_at IS NOT NULL)", name="withdrawn_dated"
        ),
        Index(
            "uq_control_list_offers_active",
            "audit_id",
            "catalog_id",
            unique=True,
            postgresql_where=text("status = 'OFFERED'"),
        ),
        Index("ix_control_list_offers_catalog", "catalog_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    catalog_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    offered_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    offered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    withdrawn_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    withdrawn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditControlList(UUIDPrimaryKey, Base):
    """The list one audit uses for one framework, fixed at its first assessment.
    Append-only. Audits assessed before Sprint 17 have no row: they used the built-in one."""

    __tablename__ = "audit_control_lists"
    __table_args__ = (
        _audit_fk("fk_audit_control_lists_audit"),
        UniqueConstraint("audit_id", "framework", name="uq_audit_control_lists_framework"),
        Index("ix_audit_control_lists_catalog", "catalog_id"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    framework: Mapped[str] = mapped_column(String(32), nullable=False)
    # NULL: the list built into the platform, whose version is in ``list_version``.
    catalog_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("compliance_catalogs.id", ondelete="RESTRICT")
    )
    list_version: Mapped[str] = mapped_column(String(60), nullable=False)
    fixed_by_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    fixed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class ComplianceAssessmentSource(UUIDPrimaryKey, Base):
    """What one conclusion rests on. Append-only: a source that is later rejected or
    withdrawn is marked when read (``services/compliance/sources.py``), never removed."""

    __tablename__ = "compliance_assessment_sources"
    __table_args__ = (
        ForeignKeyConstraint(
            ["assessment_id", "audit_id", "organization_id"],
            [
                "compliance_assessments.id",
                "compliance_assessments.audit_id",
                "compliance_assessments.organization_id",
            ],
            name="fk_compliance_sources_assessment",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "kind IN ('evidence','document','answer','observation')", name="kind_known"
        ),
        CheckConstraint("(kind = 'observation') = (source_id IS NULL)", name="source_unless_seen"),
        CheckConstraint(
            "CASE WHEN kind = 'observation'"
            " THEN num_nonnulls(method, observed_on, observed_who, observed_text) = 4"
            " AND method IN ('interview','inspection') AND length(observed_text) >= 10"
            " ELSE num_nonnulls(method, observed_on, observed_who, observed_text) = 0 END",
            name="observation_complete",
        ),
        CheckConstraint("position >= 1", name="position_positive"),
        UniqueConstraint("assessment_id", "position", name="uq_compliance_sources_position"),
        UniqueConstraint("assessment_id", "kind", "source_id", name="uq_compliance_sources_once"),
        Index("ix_compliance_sources_audit", "audit_id"),
    )

    assessment_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    # Technical evidence, library share or questionnaire answer of the same audit.
    source_id: Mapped[uuid.UUID | None] = mapped_column()
    label: Mapped[str] = mapped_column(String(300), nullable=False)  # frozen when used
    sha256: Mapped[str | None] = mapped_column(String(64))
    method: Mapped[str | None] = mapped_column(String(20))
    observed_on: Mapped[date | None] = mapped_column(Date)
    observed_who: Mapped[str | None] = mapped_column(String(200))
    observed_text: Mapped[str | None] = mapped_column(Text)
