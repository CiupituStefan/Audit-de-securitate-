"""Audit engagements, versioned scope and documented authorizations (Sprint 02).

Tenant isolation is enforced in the database as well as in the API:

* an audit can only exist for a provider/client pair that a platform administrator
  linked (composite FK to ``provider_client_links``);
* authorizations carry the audit's client organisation and reference the audit through
  a composite FK, so authorized assets can only be assets of that same client
  (composite FKs on ``authorization_assets``).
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
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.audit_domain import (
    AuditStatus,
    AuthorizationStatus,
    DocumentScanStatus,
    ScopeStatus,
    TeamRole,
)
from app.core.operations import TeamMemberStatus
from app.db.base import Base, Timestamps, UUIDPrimaryKey
from app.models.organization import Organization, _enum
from app.models.user import User


class ProviderClientLink(UUIDPrimaryKey, Timestamps, Base):
    """A provider (audit firm) is engaged by a client organisation.

    Created by a platform administrator. Without a link, a provider cannot see or
    create anything for the client.
    """

    __tablename__ = "provider_client_links"
    __table_args__ = (
        UniqueConstraint(
            "provider_organization_id", "client_organization_id", name="uq_provider_client_pair"
        ),
        CheckConstraint("provider_organization_id <> client_organization_id", name="distinct_orgs"),
    )

    provider_organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    client_organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    # Sprint 03: links are revoked, never deleted (audits reference them).
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    revocation_reason: Mapped[str | None] = mapped_column(Text)

    client_organization: Mapped[Organization] = relationship(foreign_keys=[client_organization_id])
    provider_organization: Mapped[Organization] = relationship(
        foreign_keys=[provider_organization_id]
    )


class Audit(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "audits"
    __table_args__ = (
        UniqueConstraint("provider_organization_id", "reference", name="uq_audits_reference"),
        # Targets for composite FKs from tenant-owned child rows.
        UniqueConstraint("id", "client_organization_id", name="uq_audits_id_client"),
        ForeignKeyConstraint(
            ["provider_organization_id", "client_organization_id"],
            [
                "provider_client_links.provider_organization_id",
                "provider_client_links.client_organization_id",
            ],
            name="fk_audits_provider_client_link",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "end_date IS NULL OR start_date IS NULL OR end_date >= start_date", name="dates_ordered"
        ),
        Index("ix_audits_client_status", "client_organization_id", "status"),
        Index("ix_audits_provider_status", "provider_organization_id", "status"),
    )

    reference: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    provider_organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    client_organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    lead_auditor_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    status: Mapped[AuditStatus] = mapped_column(
        _enum(AuditStatus, "audit_status"), default=AuditStatus.DRAFT, nullable=False
    )
    start_date: Mapped[date | None] = mapped_column(Date)
    end_date: Mapped[date | None] = mapped_column(Date)
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancellation_reason: Mapped[str | None] = mapped_column(Text)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )

    provider_organization: Mapped[Organization] = relationship(
        foreign_keys=[provider_organization_id]
    )
    client_organization: Mapped[Organization] = relationship(foreign_keys=[client_organization_id])
    lead_auditor: Mapped[User] = relationship(foreign_keys=[lead_auditor_id])


class AuditScopeVersion(UUIDPrimaryKey, Timestamps, Base):
    """One immutable-once-submitted version of an audit's scope."""

    __tablename__ = "audit_scope_versions"
    __table_args__ = (
        UniqueConstraint("audit_id", "version", name="uq_scope_audit_version"),
        # At most one open (draft/submitted) and one approved version per audit.
        Index(
            "uq_scope_one_open_per_audit",
            "audit_id",
            unique=True,
            postgresql_where=text("status IN ('DRAFT', 'SUBMITTED')"),
        ),
        Index(
            "uq_scope_one_approved_per_audit",
            "audit_id",
            unique=True,
            postgresql_where=text("status = 'APPROVED'"),
        ),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), index=True, nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[ScopeStatus] = mapped_column(
        _enum(ScopeStatus, "scope_status"), default=ScopeStatus.DRAFT, nullable=False
    )
    objectives: Mapped[str | None] = mapped_column(Text)
    systems: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    infrastructure: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    locations: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    networks: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    domains: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    cloud_services: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    exclusions: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    limitations: Mapped[str | None] = mapped_column(Text)
    methodology: Mapped[str | None] = mapped_column(Text)
    frameworks: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    change_summary: Mapped[str | None] = mapped_column(Text)

    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    submitted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(Text)


class AuditAuthorization(UUIDPrimaryKey, Timestamps, Base):
    """Documented authorization (rules of engagement) for an audit."""

    __tablename__ = "audit_authorizations"
    __table_args__ = (
        UniqueConstraint("audit_id", "version", name="uq_authorization_audit_version"),
        UniqueConstraint("id", "client_organization_id", name="uq_authorizations_id_client"),
        ForeignKeyConstraint(
            ["audit_id", "client_organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_authorizations_audit_client",
            ondelete="CASCADE",
        ),
        CheckConstraint("valid_until >= valid_from", name="validity_ordered"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(index=True, nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[AuthorizationStatus] = mapped_column(
        _enum(AuthorizationStatus, "authorization_status"),
        default=AuthorizationStatus.DRAFT,
        nullable=False,
    )
    scope_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit_scope_versions.id", ondelete="RESTRICT"), nullable=False
    )

    client_signatory_name: Mapped[str] = mapped_column(String(200), nullable=False)
    client_signatory_title: Mapped[str | None] = mapped_column(String(200))
    client_signatory_email: Mapped[str | None] = mapped_column(String(320))
    provider_responsible_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    issued_on: Mapped[date] = mapped_column(Date, nullable=False)
    valid_from: Mapped[date] = mapped_column(Date, nullable=False)
    valid_until: Mapped[date] = mapped_column(Date, nullable=False)
    operational_restrictions: Mapped[str | None] = mapped_column(Text)
    notes: Mapped[str | None] = mapped_column(Text)

    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    approved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revocation_reason: Mapped[str | None] = mapped_column(Text)

    # Sprint 03: explicit request for the client's approval (notification trigger).
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submitted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )

    provider_responsible: Mapped[User] = relationship(foreign_keys=[provider_responsible_user_id])
    asset_links: Mapped[list[AuthorizationAsset]] = relationship(
        cascade="all, delete-orphan", order_by="AuthorizationAsset.created_at"
    )
    documents: Mapped[list[AuthorizationDocument]] = relationship(
        cascade="all, delete-orphan", order_by="AuthorizationDocument.version"
    )


class AuthorizationAsset(Base):
    """Asset explicitly covered by an authorization (same client organisation only)."""

    __tablename__ = "authorization_assets"
    __table_args__ = (
        ForeignKeyConstraint(
            ["authorization_id", "client_organization_id"],
            ["audit_authorizations.id", "audit_authorizations.client_organization_id"],
            name="fk_authorization_assets_authorization",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["asset_id", "client_organization_id"],
            ["assets.id", "assets.organization_id"],
            name="fk_authorization_assets_asset",
            ondelete="CASCADE",
        ),
    )

    authorization_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )


class AuthorizationDocument(UUIDPrimaryKey, Base):
    """A version of the signed authorization document. Never overwritten."""

    __tablename__ = "authorization_documents"
    __table_args__ = (
        UniqueConstraint("authorization_id", "version", name="uq_authorization_document_version"),
    )

    authorization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit_authorizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(300), unique=True, nullable=False)
    uploaded_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    # Sprint 03 — antivirus. Only CLEAN documents can be downloaded or used for approval.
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
    # Sprint 03 — storage retention and lifecycle.
    retain_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    purged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditTeamMember(UUIDPrimaryKey, Base):
    """A provider user assigned to an audit with an engagement role (Sprint 03)."""

    __tablename__ = "audit_team_members"
    __table_args__ = (
        UniqueConstraint("audit_id", "user_id", name="uq_audit_team_member"),
        CheckConstraint(
            "ends_on IS NULL OR starts_on IS NULL OR ends_on >= starts_on",
            name="assignment_dates_ordered",
        ),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), index=True, nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    role: Mapped[TeamRole] = mapped_column(_enum(TeamRole, "audit_team_role"), nullable=False)
    added_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    # Sprint 07: responsibilities, technical domains, assignment period and status.
    # Rights apply only while status = active and today is within the period.
    responsibilities: Mapped[str | None] = mapped_column(Text)
    domains: Mapped[list[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb"), nullable=False
    )
    starts_on: Mapped[date | None] = mapped_column(Date)
    ends_on: Mapped[date | None] = mapped_column(Date)
    status: Mapped[TeamMemberStatus] = mapped_column(
        _enum(TeamMemberStatus, "team_member_status"),
        default=TeamMemberStatus.ACTIVE,
        server_default=TeamMemberStatus.ACTIVE.value,
        nullable=False,
    )
    status_reason: Mapped[str | None] = mapped_column(Text)
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status_changed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )

    user: Mapped[User] = relationship(foreign_keys=[user_id])
