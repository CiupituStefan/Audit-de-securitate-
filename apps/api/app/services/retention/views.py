"""What the provider's administrators and the client see about retention."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from app.core.retention import (
    BLOCKING_HOLD,
    UPCOMING_DAYS,
    HoldScope,
    ItemStatus,
    ListStatus,
    PolicyStatus,
)
from app.db.base import utcnow
from app.models import (
    Audit,
    DisposalItem,
    DisposalList,
    LegalHold,
    Organization,
    ProviderClientLink,
    RetentionPolicy,
)
from app.services.retention import eligibility


def _count(db: Session, *where: object) -> int:
    return db.scalar(select(func.count()).where(*where)) or 0  # type: ignore[arg-type]


def provider_counters(db: Session, org_ids: Sequence[uuid.UUID], me: uuid.UUID) -> dict[str, int]:
    return {
        "disposal_lists_to_review": _count(
            db,
            DisposalList.organization_id.in_(org_ids),
            DisposalList.status == ListStatus.DRAFT,
        ),
        # What this administrator may approve as the second person.
        "retention_to_approve": _count(
            db,
            DisposalList.organization_id.in_(org_ids),
            DisposalList.status == ListStatus.SUBMITTED,
            DisposalList.submitted_by_user_id.is_distinct_from(me),
        )
        + _count(
            db,
            RetentionPolicy.organization_id.in_(org_ids),
            RetentionPolicy.status == PolicyStatus.DRAFT,
            RetentionPolicy.author_user_id.is_distinct_from(me),
        )
        + _count(
            db,
            LegalHold.organization_id.in_(org_ids),
            LegalHold.release_requested_at.is_not(None),
            LegalHold.status.in_(BLOCKING_HOLD),
            LegalHold.release_requested_by_user_id.is_distinct_from(me),
        ),
        "legal_holds_active": _count(
            db, LegalHold.organization_id.in_(org_ids), LegalHold.status.in_(BLOCKING_HOLD)
        ),
        "disposals_failed": _count(
            db,
            DisposalItem.organization_id.in_(org_ids),
            DisposalItem.status == ItemStatus.FAILED,
        ),
    }


def client_providers(
    db: Session, client_id: uuid.UUID
) -> list[tuple[Organization, RetentionPolicy | None]]:
    """Every provider that ever worked with this client, with its policy in force."""
    return list(
        db.execute(
            select(Organization, RetentionPolicy)
            .join(
                ProviderClientLink, ProviderClientLink.provider_organization_id == Organization.id
            )
            .outerjoin(
                RetentionPolicy,
                and_(
                    RetentionPolicy.organization_id == Organization.id,
                    RetentionPolicy.status == PolicyStatus.APPROVED,
                ),
            )
            .where(ProviderClientLink.client_organization_id == client_id)
            .order_by(Organization.name)
        )
        .tuples()
        .all()
    )


def client_upcoming(
    db: Session, client_id: uuid.UUID, now: datetime | None = None
) -> list[tuple[uuid.UUID, eligibility.Candidate]]:
    """Files whose period ends within 90 days (or has ended), with their provider."""
    until = (now or utcnow()) + timedelta(days=UPCOMING_DAYS)
    out = []
    seen: set[uuid.UUID] = set()
    for org, policy in client_providers(db, client_id):
        if policy is None:
            continue
        for c in eligibility.candidates(db, org.id, until, client_id=client_id):
            if c.row.id not in seen:  # a library version shared with two providers
                seen.add(c.row.id)
                out.append((org.id, c))
    return out


def client_holds(db: Session, client_id: uuid.UUID) -> list[LegalHold]:
    return list(
        db.scalars(
            select(LegalHold)
            .where(
                LegalHold.client_organization_id == client_id, LegalHold.status.in_(BLOCKING_HOLD)
            )
            .order_by(LegalHold.placed_at)
        )
    )


def client_lists(db: Session, client_id: uuid.UUID) -> list[tuple[DisposalList, int]]:
    """Lists that disposed of files of this client, with how many."""
    return list(
        db.execute(
            select(DisposalList, func.count(DisposalItem.id))
            .join(DisposalItem, DisposalItem.list_id == DisposalList.id)
            .where(
                DisposalItem.client_organization_id == client_id,
                DisposalItem.status == ItemStatus.DISPOSED,
            )
            .group_by(DisposalList.id)
            .order_by(DisposalList.decided_at.desc())
        )
        .tuples()
        .all()
    )


def client_counters(db: Session, client_ids: Sequence[uuid.UUID]) -> dict[str, int]:
    if not client_ids:
        return {}
    return {
        "files_due_90d": sum(len(client_upcoming(db, c)) for c in client_ids),
        "legal_holds": sum(len(client_holds(db, c)) for c in client_ids),
    }


def hold_targets(db: Session, provider_id: uuid.UUID) -> tuple[list[Organization], list[Audit]]:
    """What a hold can be placed on: every client and audit of the provider."""
    clients = list(
        db.scalars(
            select(Organization)
            .join(ProviderClientLink, ProviderClientLink.client_organization_id == Organization.id)
            .where(ProviderClientLink.provider_organization_id == provider_id)
            .order_by(Organization.name)
        )
    )
    audits = list(
        db.scalars(
            select(Audit)
            .where(Audit.provider_organization_id == provider_id)
            .order_by(Audit.created_at.desc())
        )
    )
    return clients, audits


def hold_subjects(db: Session, rows: Sequence[LegalHold]) -> dict[uuid.UUID, tuple[str, str]]:
    """Hold → (audit reference or client name, client name)."""
    clients = dict(
        db.execute(
            select(Organization.id, Organization.name).where(
                Organization.id.in_({h.client_organization_id for h in rows})
            )
        )
        .tuples()
        .all()
    )
    audits = dict(
        db.execute(
            select(Audit.id, Audit.reference).where(
                Audit.id.in_({h.audit_id for h in rows if h.audit_id})
            )
        )
        .tuples()
        .all()
    )
    return {
        h.id: (
            audits.get(h.audit_id, "")
            if h.scope == HoldScope.AUDIT and h.audit_id
            else clients.get(h.client_organization_id, ""),
            clients.get(h.client_organization_id, ""),
        )
        for h in rows
    }
