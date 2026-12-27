"""Locks, history, domains and recipients shared by the single sign-on services."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import DomainVerificationStatus
from app.core.rbac import Permission
from app.core.sso import PUBLIC_MAIL_DOMAINS, ConnectionStatus
from app.db.base import utcnow
from app.models import (
    DomainVerification,
    Membership,
    SsoConnection,
    SsoEvent,
    SsoIdentity,
    User,
)
from app.services import notifications
from app.services.ownership import domain_covers


def lock_org(db: Session, org_id: uuid.UUID) -> None:
    """Serialises numbering, editing, approval and disabling within one organisation."""
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"sso-org:{org_id}", 0))))


def event(
    db: Session,
    org_id: uuid.UUID,
    subject_id: uuid.UUID,
    action: str,
    actor: uuid.UUID | None,
    *,
    before: str | None = None,
    after: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        SsoEvent(
            organization_id=org_id,
            subject_id=subject_id,
            action=action,
            actor_user_id=actor,
            actor_side="member" if actor else "system",
            from_status=before,
            to_status=after,
            details=details or {},
        )
    )


def current(
    db: Session, org_id: uuid.UUID, status: ConnectionStatus, *, lock: bool = False
) -> SsoConnection | None:
    stmt = select(SsoConnection).where(
        SsoConnection.organization_id == org_id, SsoConnection.status == status
    )
    if lock:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    return db.scalar(stmt)


def is_public_domain(domain: str) -> bool:
    return any(domain_covers(domain, d) for d in PUBLIC_MAIL_DOMAINS)


def proofs(db: Session, org_id: uuid.UUID) -> dict[str, datetime]:
    """Proven zones of the organisation and until when each proof counts."""
    rows = db.execute(
        select(DomainVerification.domain, func.max(DomainVerification.valid_until))
        .where(
            DomainVerification.organization_id == org_id,
            DomainVerification.status == DomainVerificationStatus.VERIFIED,
            DomainVerification.valid_until > utcnow(),
        )
        .group_by(DomainVerification.domain)
    )
    return {domain: until for domain, until in rows if until is not None}


def proven_until(domain: str, zones: dict[str, datetime]) -> datetime | None:
    """A proof covers the domain and what is under it."""
    return max((u for z, u in zones.items() if domain_covers(domain, z)), default=None)


def proven_domains(db: Session, connection: SsoConnection) -> set[str]:
    zones = proofs(db, connection.organization_id)
    return {d for d in connection.domains if proven_until(d, zones) is not None}


def managers(db: Session, org_id: uuid.UUID) -> list[User]:
    return notifications.org_users_with(db, org_id, Permission.SSO_MANAGE)


def approvers(db: Session, org_id: uuid.UUID) -> list[User]:
    return notifications.org_users_with(db, org_id, Permission.SSO_APPROVE)


def link(org_id: uuid.UUID) -> str:
    return f"/app/sso?org={org_id}"


def unlinked_members(db: Session, org_id: uuid.UUID) -> int:
    """Active members without a linked identity."""
    linked = select(SsoIdentity.user_id).where(
        SsoIdentity.organization_id == org_id, SsoIdentity.removed_at.is_(None)
    )
    return (
        db.scalar(
            select(func.count())
            .select_from(Membership)
            .join(User, User.id == Membership.user_id)
            .where(
                Membership.organization_id == org_id,
                Membership.is_active.is_(True),
                User.is_active.is_(True),
                User.is_platform_admin.is_(False),
                User.id.not_in(linked),
            )
        )
        or 0
    )


def dashboard_counters(db: Session, org_ids: list[uuid.UUID], me: uuid.UUID) -> dict[str, int]:
    """For the administrators; empty when none of the organisations uses SSO."""
    rows = list(
        db.scalars(
            select(SsoConnection).where(
                SsoConnection.organization_id.in_(org_ids),
                SsoConnection.status.in_([ConnectionStatus.DRAFT, ConnectionStatus.ACTIVE]),
            )
        )
    )
    if not rows:
        return {}
    return {
        "sso_to_approve": sum(
            r.status == ConnectionStatus.DRAFT
            and r.tested_at is not None
            and r.author_user_id != me
            for r in rows
        ),
        "sso_unlinked": sum(
            unlinked_members(db, r.organization_id)
            for r in rows
            if r.status == ConnectionStatus.ACTIVE
        ),
    }
