"""Client document library (Sprint 10).

* ``library_documents``: a client organisation's documents (``DOC-nnn``): type,
  classification, owner, tags, review and expiry dates, status.
* ``library_document_versions``: the uploaded files. A version is immutable once
  uploaded (trigger ``library_version_guard``): only the scan may move a PENDING / ERROR
  version to CLEAN or INFECTED, once. A version is never deleted from the application.
* ``library_shares``: a version shared with one audit (the share freezes that version).
  Restricted documents wait for a second client administrator (four eyes).
* ``library_reviews``: the audit team's reviews of a shared version (append-only: the
  latest row is current).
* ``library_evidence_links``: a shared version linked as evidence to a compliance
  control, a finding or a vulnerability. A link never changes its target.
* ``library_events``: append-only history.

Tenant consistency: versions and shares carry the document's organisation through
composite foreign keys, and a share's audit must belong to that same client
organisation (composite key on ``audits``).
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
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.audit_domain import DocumentScanStatus
from app.core.library import (
    Classification,
    DocStatus,
    DocType,
    LinkKind,
    ReviewStatus,
    ShareStatus,
)
from app.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow
from app.models.operations import _History
from app.models.organization import _enum


def _doc_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["document_id", "organization_id"],
        ["library_documents.id", "library_documents.organization_id"],
        name=name,
        ondelete="CASCADE",
    )


def _share_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["share_id", "audit_id", "organization_id"],
        ["library_shares.id", "library_shares.audit_id", "library_shares.organization_id"],
        name=name,
        ondelete="CASCADE",
    )


class LibraryDocument(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "library_documents"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_library_documents_id_org"),
        UniqueConstraint("organization_id", "number", name="uq_library_documents_number"),
        CheckConstraint("number >= 1", name="number_positive"),
        CheckConstraint(
            "expiry_date IS NULL OR review_date IS NULL OR review_date <= expiry_date",
            name="review_before_expiry",
        ),
        Index("ix_library_documents_org_status", "organization_id", "status"),
        Index(
            "uq_library_documents_idempotency",
            "organization_id",
            "created_by_user_id",
            "idempotency_key",
            unique=True,
            postgresql_where=text("idempotency_key IS NOT NULL"),
        ),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    doc_type: Mapped[DocType] = mapped_column(_enum(DocType, "library_doc_type"), nullable=False)
    classification: Mapped[Classification] = mapped_column(
        _enum(Classification, "library_classification"), nullable=False
    )
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    tags: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    review_date: Mapped[date | None] = mapped_column(Date)
    expiry_date: Mapped[date | None] = mapped_column(Date)
    status: Mapped[DocStatus] = mapped_column(
        _enum(DocStatus, "library_doc_status"),
        default=DocStatus.DRAFT,
        server_default=DocStatus.DRAFT.value,
        nullable=False,
    )
    version: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    idempotency_key: Mapped[str | None] = mapped_column(String(100))


class LibraryDocumentVersion(UUIDPrimaryKey, Base):
    """An uploaded file. Immutable: a change of content is a new version."""

    __tablename__ = "library_document_versions"
    __table_args__ = (
        _doc_fk("fk_library_versions_document_tenant"),
        UniqueConstraint("document_id", "number", name="uq_library_versions_number"),
        UniqueConstraint(
            "id", "document_id", "organization_id", name="uq_library_versions_id_doc_org"
        ),
        CheckConstraint("number >= 1", name="number_positive"),
        CheckConstraint("size_bytes > 0", name="size_positive"),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="sha256_format"),
        Index("ix_library_versions_scan", "scan_status"),
    )

    document_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(300), unique=True, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    uploaded_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    scan_status: Mapped[DocumentScanStatus] = mapped_column(
        _enum(DocumentScanStatus, "document_scan_status"),
        default=DocumentScanStatus.PENDING,
        server_default=DocumentScanStatus.PENDING.value,
        nullable=False,
    )
    scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scan_engine: Mapped[str | None] = mapped_column(String(200))
    scan_signature: Mapped[str | None] = mapped_column(String(200))
    scan_error: Mapped[str | None] = mapped_column(String(64))
    scan_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    retain_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    purged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LibraryShare(UUIDPrimaryKey, Base):
    """One version shared with one audit. The version never changes on a share."""

    __tablename__ = "library_shares"
    __table_args__ = (
        ForeignKeyConstraint(
            ["version_id", "document_id", "organization_id"],
            [
                "library_document_versions.id",
                "library_document_versions.document_id",
                "library_document_versions.organization_id",
            ],
            name="fk_library_shares_version_tenant",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["audit_id", "organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_library_shares_audit_client",
            ondelete="CASCADE",
        ),
        UniqueConstraint("id", "audit_id", "organization_id", name="uq_library_shares_id_tenant"),
        # One open share (pending or active) per version and audit.
        Index(
            "uq_library_shares_open",
            "audit_id",
            "version_id",
            unique=True,
            postgresql_where=text("status IN ('PENDING_APPROVAL', 'ACTIVE')"),
        ),
        Index("ix_library_shares_audit_status", "audit_id", "status"),
        Index("ix_library_shares_document", "document_id"),
        CheckConstraint(
            "decided_by_user_id IS NULL OR decided_by_user_id <> requested_by_user_id",
            name="four_eyes",
        ),
    )

    document_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    version_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    status: Mapped[ShareStatus] = mapped_column(
        _enum(ShareStatus, "library_share_status"), nullable=False
    )
    # The classification when shared (a later change of the document is not rewritten).
    classification: Mapped[Classification] = mapped_column(
        _enum(Classification, "library_classification"), nullable=False
    )
    note: Mapped[str | None] = mapped_column(Text)
    # "library", "request" or "questionnaire": how the version reached the audit.
    origin: Mapped[str] = mapped_column(String(20), default="library", nullable=False)
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(Text)
    shared_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoke_note: Mapped[str | None] = mapped_column(Text)
    version: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)


class LibraryReview(UUIDPrimaryKey, Base):
    """The audit team's review of a shared version. Append-only; latest is current."""

    __tablename__ = "library_reviews"
    __table_args__ = (
        _share_fk("fk_library_reviews_share_tenant"),
        Index("ix_library_reviews_share", "share_id", "reviewed_at"),
    )

    share_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    status: Mapped[ReviewStatus] = mapped_column(
        _enum(ReviewStatus, "library_review_status"), nullable=False
    )
    # ``note`` is shown to the client; ``internal_note`` never is.
    note: Mapped[str | None] = mapped_column(Text)
    internal_note: Mapped[str | None] = mapped_column(Text)
    reviewed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class LibraryEvidenceLink(UUIDPrimaryKey, Base):
    """A shared version shown as evidence next to a target. Never changes the target."""

    __tablename__ = "library_evidence_links"
    __table_args__ = (
        _share_fk("fk_library_links_share_tenant"),
        CheckConstraint(
            "(kind = 'compliance' AND framework IS NOT NULL AND control_id IS NOT NULL"
            " AND target_id IS NULL)"
            " OR (kind <> 'compliance' AND target_id IS NOT NULL AND framework IS NULL"
            " AND control_id IS NULL)",
            name="target_shape",
        ),
        Index(
            "uq_library_links_active",
            "share_id",
            "kind",
            "target_key",
            unique=True,
            postgresql_where=text("removed_at IS NULL"),
        ),
        Index("ix_library_links_audit_target", "audit_id", "kind", "target_id"),
        Index("ix_library_links_audit_control", "audit_id", "framework", "control_id"),
    )

    share_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[LinkKind] = mapped_column(_enum(LinkKind, "library_link_kind"), nullable=False)
    target_id: Mapped[uuid.UUID | None] = mapped_column()
    framework: Mapped[str | None] = mapped_column(String(32))
    control_id: Mapped[str | None] = mapped_column(String(40))
    # ``target_id`` as text, or ``framework:control_id``: one active link per target.
    target_key: Mapped[str] = mapped_column(String(80), nullable=False)
    # Label frozen when linked.
    label: Mapped[str] = mapped_column(String(300), nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    added_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    removed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class LibraryEvent(_History, Base):
    __tablename__ = "library_events"
    __table_args__ = (
        Index("ix_library_events_document", "document_id", "created_at"),
        Index("ix_library_events_audit", "audit_id", "created_at"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    document_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("library_documents.id", ondelete="CASCADE")
    )
    audit_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("audits.id", ondelete="CASCADE"))
    share_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("library_shares.id", ondelete="CASCADE")
    )
