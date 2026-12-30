"""Legal holds: placed by one administrator at once, released only by a second one.

A hold blocks every deletion of stored content (disposal lists, the automatic job for
authorization documents, read notifications). It is never deleted.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.errors import not_found
from app.core.retention import (
    BLOCKING_HOLD,
    NOTE_MIN,
    REASON_MIN,
    HoldScope,
    HoldStatus,
    hold_label,
)
from app.db.base import utcnow
from app.models import Audit, LegalHold, Organization, ProviderClientLink
from app.services import notifications
from app.services.operations.common import check_version, clean_text, err
from app.services.retention.common import (
    UNPROCESSABLE,
    approvers,
    event,
    lock_client,
    lock_provider,
    managers,
    optional,
    provider_link,
    readers,
    text,
)
from app.services.retention.policies import next_number


@dataclass
class HoldIndex:
    """The holds that block something now, ready for many lookups."""

    audits: set[uuid.UUID] = field(default_factory=set)
    pairs: set[tuple[uuid.UUID, uuid.UUID]] = field(default_factory=set)  # provider, client
    clients: set[uuid.UUID] = field(default_factory=set)

    def covers(self, audit: Audit) -> bool:
        return (
            audit.id in self.audits
            or (audit.provider_organization_id, audit.client_organization_id) in self.pairs
        )


def index(db: Session, client_ids: Iterable[uuid.UUID] | None = None) -> HoldIndex:
    stmt = select(LegalHold).where(LegalHold.status.in_(BLOCKING_HOLD))
    if client_ids is not None:
        stmt = stmt.where(LegalHold.client_organization_id.in_(list(client_ids)))
    out = HoldIndex()
    for h in db.scalars(stmt):
        if h.audit_id is not None:
            out.audits.add(h.audit_id)
        else:
            out.pairs.add((h.organization_id, h.client_organization_id))
            out.clients.add(h.client_organization_id)
    return out


def blocking(db: Session, audit: Audit) -> list[LegalHold]:
    """Active holds on this audit, the audit's own first."""
    rows = db.scalars(
        select(LegalHold)
        .where(
            LegalHold.organization_id == audit.provider_organization_id,
            LegalHold.client_organization_id == audit.client_organization_id,
            LegalHold.status.in_(BLOCKING_HOLD),
        )
        .order_by(LegalHold.number)
    )
    return sorted(
        (h for h in rows if h.audit_id in (None, audit.id)), key=lambda h: h.audit_id is None
    )


def listing(db: Session, org_id: uuid.UUID) -> list[LegalHold]:
    return list(
        db.scalars(
            select(LegalHold)
            .where(LegalHold.organization_id == org_id)
            .order_by(LegalHold.number.desc())
        )
    )


def load(db: Session, org_id: uuid.UUID, hold_id: uuid.UUID) -> LegalHold:
    row = db.scalar(
        select(LegalHold)
        .where(LegalHold.id == hold_id, LegalHold.organization_id == org_id)
        .with_for_update()
    )
    if row is None:
        raise not_found()
    return row


def subject(db: Session, h: LegalHold) -> str:
    if h.audit_id is not None:
        audit = db.get(Audit, h.audit_id)
        return audit.reference if audit else ""
    org = db.get(Organization, h.client_organization_id)
    return org.name if org else ""


def _tell(db: Session, h: LegalHold, kind: NotificationKind, actor: uuid.UUID, when: str) -> None:
    """The client learns that the hold exists, never why (Q5)."""
    params = {"hold": hold_label(h.number), "subject": subject(db, h)}
    for owner, people, link in (
        (h.organization_id, managers(db, h.organization_id), provider_link(h.organization_id)),
        (
            h.client_organization_id,
            readers(db, h.client_organization_id),
            f"/app/retention?org={h.client_organization_id}",
        ),
    ):
        notifications.notify(
            db,
            people,
            kind,
            dedupe_key=f"{kind.value}:{h.id}:{when}",
            audit_id=h.audit_id,
            organization_id=owner,
            params=params,
            link=link,
            actor_id=actor,
        )


def place(
    db: Session,
    org_id: uuid.UUID,
    actor: uuid.UUID,
    scope: HoldScope,
    target_id: uuid.UUID,
    reason: str,
    case_reference: str | None,
) -> LegalHold:
    audit_id = None
    if scope == HoldScope.AUDIT:
        audit = db.scalar(
            select(Audit).where(Audit.id == target_id, Audit.provider_organization_id == org_id)
        )
        if audit is None:
            raise err("retention.invalid_target", UNPROCESSABLE)
        audit_id, client_id = audit.id, audit.client_organization_id
    else:
        linked = db.scalar(
            select(ProviderClientLink.id).where(
                ProviderClientLink.provider_organization_id == org_id,
                ProviderClientLink.client_organization_id == target_id,
            )
        )
        # A revoked link still counts: the content is still there.
        if linked is None:
            raise err("retention.invalid_target", UNPROCESSABLE)
        client_id = target_id
    why = text(reason, REASON_MIN, "reason")
    case = clean_text(case_reference)
    if case is not None and len(case) > 120:
        raise err("retention.text_too_long", UNPROCESSABLE, where="case_reference", maximum=120)
    # Waits for a deletion in progress; every later one sees the hold.
    lock_client(db, client_id)
    lock_provider(db, org_id)
    row = LegalHold(
        organization_id=org_id,
        client_organization_id=client_id,
        audit_id=audit_id,
        number=next_number(db, LegalHold.number, LegalHold.organization_id, org_id),
        scope=scope,
        status=HoldStatus.ACTIVE,
        reason=why,
        case_reference=case,
        placed_by_user_id=actor,
        version=1,
    )
    db.add(row)
    db.flush()
    event(
        db,
        org_id,
        row.id,
        "hold_placed",
        actor,
        after=row.status.value,
        note=why,
        details={"hold": hold_label(row.number), "scope": scope.value},
    )
    _tell(db, row, NotificationKind.LEGAL_HOLD_PLACED, actor, "placed")
    return row


def request_release(
    db: Session, h: LegalHold, actor: uuid.UUID, expected: int, note: str
) -> LegalHold:
    check_version(h.version, expected)
    if h.status != HoldStatus.ACTIVE:
        raise err("retention.invalid_status", current=h.status.value)
    h.release_note = text(note, NOTE_MIN, "note")
    h.release_requested_by_user_id = actor
    h.release_requested_at = utcnow()
    h.status = HoldStatus.RELEASE_REQUESTED
    h.version += 1
    event(
        db,
        h.organization_id,
        h.id,
        "release_requested",
        actor,
        before=HoldStatus.ACTIVE.value,
        after=h.status.value,
        note=h.release_note,
    )
    notifications.notify(
        db,
        approvers(db, h.organization_id),
        NotificationKind.RETENTION_APPROVAL_REQUIRED,
        dedupe_key=f"hold_release:{h.id}:{h.version}",
        audit_id=h.audit_id,
        organization_id=h.organization_id,
        params={"subject": hold_label(h.number)},
        link=provider_link(h.organization_id),
        actor_id=actor,
    )
    db.flush()
    return h


def decide_release(
    db: Session, h: LegalHold, actor: uuid.UUID, expected: int, *, release: bool, note: str | None
) -> LegalHold:
    """``release``: only an administrator who did not ask for it. Keeping the hold (or
    withdrawing the request) is open to both, because it deletes nothing."""
    check_version(h.version, expected)
    if h.status != HoldStatus.RELEASE_REQUESTED:
        raise err("retention.invalid_status", current=h.status.value)
    if release and h.release_requested_by_user_id == actor:
        raise err("retention.four_eyes")
    remark = optional(note, "note")
    before = h.status
    if release:
        h.status = HoldStatus.RELEASED
        h.released_by_user_id = actor
        h.released_at = utcnow()
    else:
        h.status = HoldStatus.ACTIVE
        h.release_requested_by_user_id = None
        h.release_requested_at = None
        h.release_note = None
    h.version += 1
    event(
        db,
        h.organization_id,
        h.id,
        "hold_released" if release else "hold_kept",
        actor,
        before=before.value,
        after=h.status.value,
        note=remark,
    )
    if release:
        _tell(db, h, NotificationKind.LEGAL_HOLD_RELEASED, actor, "released")
    db.flush()
    return h
