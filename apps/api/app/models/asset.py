"""Asset inventory of a client organisation (Sprint 02).

Declared information (supplied by the client or documented by an auditor) is kept
apart from technical verification: ``source`` records who declared the asset and is
set by the server; ``verification_status`` / ``last_verified_at`` record an explicit
verification by an auditor and are reset whenever a technical identifier changes.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.audit_domain import (
    AssetEnvironment,
    AssetSource,
    AssetType,
    Criticality,
    VerificationStatus,
)
from app.core.vuln import Exposure, ImpactLevel
from app.db.base import Base, Timestamps, UUIDPrimaryKey
from app.models.organization import _enum


def _impact(name: str) -> Mapped[ImpactLevel]:
    return mapped_column(
        _enum(ImpactLevel, name),
        default=ImpactLevel.UNKNOWN,
        server_default=ImpactLevel.UNKNOWN.value,
        nullable=False,
    )


class Asset(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_assets_id_org"),
        # An associated audit must audit this same organisation.
        ForeignKeyConstraint(
            ["audit_id", "organization_id"],
            ["audits.id", "audits.client_organization_id"],
            name="fk_assets_audit_same_org",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(verification_status = 'verified') = (last_verified_at IS NOT NULL)",
            name="verification_consistent",
        ),
        Index("ix_assets_org_type", "organization_id", "asset_type"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    audit_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    asset_type: Mapped[AssetType] = mapped_column(_enum(AssetType, "asset_type"), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    ip_address: Mapped[str | None] = mapped_column(String(45))
    hostname: Mapped[str | None] = mapped_column(String(253))
    operating_system: Mapped[str | None] = mapped_column(String(120))
    environment: Mapped[AssetEnvironment] = mapped_column(
        _enum(AssetEnvironment, "asset_environment"), nullable=False
    )
    criticality: Mapped[Criticality] = mapped_column(
        _enum(Criticality, "asset_criticality"), nullable=False
    )
    owner_name: Mapped[str | None] = mapped_column(String(200))
    owner_email: Mapped[str | None] = mapped_column(String(320))

    source: Mapped[AssetSource] = mapped_column(_enum(AssetSource, "asset_source"), nullable=False)
    verification_status: Mapped[VerificationStatus] = mapped_column(
        _enum(VerificationStatus, "asset_verification_status"),
        default=VerificationStatus.UNVERIFIED,
        nullable=False,
    )
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    verification_method: Mapped[str | None] = mapped_column(Text)

    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )

    # Business context for the risk engine (Sprint 05). "unknown" is a real value: the
    # engine records it as missing instead of assuming anything. Every change is kept in
    # ``asset_criticality_history``.
    exposure: Mapped[Exposure] = mapped_column(
        _enum(Exposure, "asset_exposure"),
        default=Exposure.UNKNOWN,
        server_default=Exposure.UNKNOWN.value,
        nullable=False,
    )
    operational_impact: Mapped[ImpactLevel] = _impact("impact_level")
    financial_impact: Mapped[ImpactLevel] = _impact("impact_level")
    availability_impact: Mapped[ImpactLevel] = _impact("impact_level")
    data_sensitivity: Mapped[ImpactLevel] = _impact("impact_level")
    confidentiality_impact: Mapped[ImpactLevel] = _impact("impact_level")
    integrity_impact: Mapped[ImpactLevel] = _impact("impact_level")
    continuity_importance: Mapped[ImpactLevel] = _impact("impact_level")
    business_context_note: Mapped[str | None] = mapped_column(Text)
