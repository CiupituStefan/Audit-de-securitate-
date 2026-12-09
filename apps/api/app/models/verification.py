"""Proof of control over declared assets (Sprint 03).

* Domains: DNS TXT challenge with a unique, expiring token; every check is recorded
  with the resolver answers as evidence.
* IP ranges: documented attestation (a clean, scanned document plus the statement of
  the client's authorized person), confirmed by a client approver who did not submit
  it. Typing an IP address into the inventory never proves ownership.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.audit_domain import AttestationStatus, DomainCheckOutcome, DomainVerificationStatus
from app.db.base import Base, Timestamps, UUIDPrimaryKey
from app.models.organization import _enum


class DomainVerification(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "domain_verifications"
    __table_args__ = (Index("ix_domain_verifications_org_domain", "organization_id", "domain"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    domain: Mapped[str] = mapped_column(String(253), nullable=False)
    token: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    status: Mapped[DomainVerificationStatus] = mapped_column(
        _enum(DomainVerificationStatus, "domain_verification_status"), nullable=False
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DomainVerificationCheck(UUIDPrimaryKey, Base):
    __tablename__ = "domain_verification_checks"

    verification_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("domain_verifications.id", ondelete="CASCADE"), index=True, nullable=False
    )
    checked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    outcome: Mapped[DomainCheckOutcome] = mapped_column(
        _enum(DomainCheckOutcome, "domain_check_outcome"), nullable=False
    )
    query_name: Mapped[str] = mapped_column(String(300), nullable=False)
    resolver: Mapped[str | None] = mapped_column(String(200))
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)


class IpRangeAttestation(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "ip_range_attestations"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    cidr: Mapped[str] = mapped_column(String(64), nullable=False)
    document_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("authorization_documents.id", ondelete="RESTRICT"), nullable=False
    )
    authorized_person_name: Mapped[str] = mapped_column(String(200), nullable=False)
    authorized_person_title: Mapped[str | None] = mapped_column(String(200))
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[AttestationStatus] = mapped_column(
        _enum(AttestationStatus, "attestation_status"), nullable=False
    )
    submitted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(Text)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
