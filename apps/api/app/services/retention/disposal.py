"""Disposal lists: built by software, reviewed by one administrator, approved by another,
executed file by file.

Every file is checked again at the moment it is deleted, under a lock shared with the
placement of legal holds, and in its own transaction: a hold placed while a list runs
keeps every file not deleted yet, and one failure never stops the others. A file is
recorded as disposed of only after the storage confirmed that no version of its content
is left; its name, size, hash and dates stay.
"""

from __future__ import annotations

import logging
import uuid
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timedelta

from sqlalchemy import exists, func, or_, select
from sqlalchemy.orm import Session, aliased

from app.core.audit_domain import TERMINAL_STATUSES, NotificationKind
from app.core.config import get_settings
from app.core.errors import not_found
from app.core.retention import (
    MAX_ITEMS,
    NOTE_MIN,
    REMIND_AFTER_DAYS,
    REVIEW_LIST,
    ItemStatus,
    ListStatus,
    PolicyStatus,
    RetentionClass,
    add_months,
    list_label,
)
from app.db.base import utcnow
from app.models import (
    Audit,
    DisposalItem,
    DisposalList,
    Membership,
    Notification,
    RetentionPolicy,
)
from app.services import notifications
from app.services.audit import record_event
from app.services.operations.common import check_version, err
from app.services.retention import eligibility, holds
from app.services.retention.common import (
    UNPROCESSABLE,
    approvers,
    event,
    lock_client,
    lock_provider,
    managers,
    optional,
    readers,
    text,
)
from app.services.retention.policies import in_force, months, next_number
from app.services.storage import EraseError, StorageError, get_document_store

logger = logging.getLogger("cyberaudit.retention")

WAITING = (ItemStatus.PENDING, ItemStatus.FAILED)


# ---------------------------------------------------------------------------
# Building and reviewing
# ---------------------------------------------------------------------------


def listing(db: Session, org_id: uuid.UUID) -> list[DisposalList]:
    return list(
        db.scalars(
            select(DisposalList)
            .where(DisposalList.organization_id == org_id)
            .order_by(DisposalList.number.desc())
        )
    )


def load(db: Session, org_id: uuid.UUID, list_id: uuid.UUID, *, lock: bool = False) -> DisposalList:
    stmt = select(DisposalList).where(
        DisposalList.id == list_id, DisposalList.organization_id == org_id
    )
    row = db.scalar(stmt.with_for_update() if lock else stmt)
    if row is None:
        raise not_found()
    return row


def items(db: Session, list_id: uuid.UUID) -> list[DisposalItem]:
    return list(
        db.scalars(
            select(DisposalItem)
            .where(DisposalItem.list_id == list_id)
            .order_by(DisposalItem.eligible_at, DisposalItem.id)
        )
    )


def item_counts(db: Session, list_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, Counter[str]]:
    out: dict[uuid.UUID, Counter[str]] = {i: Counter() for i in list_ids}
    for list_id, state, n in db.execute(
        select(DisposalItem.list_id, DisposalItem.status, func.count())
        .where(DisposalItem.list_id.in_(list_ids))
        .group_by(DisposalItem.list_id, DisposalItem.status)
    ).all():
        out[list_id][state.value] = n
    return out


def build(
    db: Session, org_id: uuid.UUID, actor: uuid.UUID | None, now: datetime | None = None
) -> DisposalList | None:
    """A new list with everything eligible now; ``None`` when nothing is. Deletes
    nothing."""
    now = now or utcnow()
    lock_provider(db, org_id)
    policy = in_force(db, org_id)
    if policy is None:
        raise err("retention.no_policy")
    if db.scalar(
        select(DisposalList.id).where(
            DisposalList.organization_id == org_id, DisposalList.status.in_(REVIEW_LIST)
        )
    ):
        raise err("retention.list_open")
    # Files an approved list is still trying to delete.
    busy = set(
        db.execute(
            select(DisposalItem.kind, DisposalItem.target_id)
            .join(DisposalList, DisposalList.id == DisposalItem.list_id)
            .where(DisposalList.status == ListStatus.APPROVED, DisposalItem.status.in_(WAITING))
        )
    )
    found = [
        c
        for c in eligibility.candidates(db, org_id, now)
        if not c.held and (c.kind, c.row.id) not in busy
    ]
    if not found:
        return None
    row = DisposalList(
        organization_id=org_id,
        number=next_number(db, DisposalList.number, DisposalList.organization_id, org_id),
        status=ListStatus.DRAFT,
        policy_id=policy.id,
        created_by_user_id=actor,
        version=1,
    )
    db.add(row)
    db.flush()
    for c in found[:MAX_ITEMS]:
        db.add(
            DisposalItem(
                list_id=row.id,
                organization_id=org_id,
                client_organization_id=c.client_id,
                audit_id=c.audit_id,
                kind=c.kind,
                target_id=c.row.id,
                label=c.label,
                client_visible=c.client_visible,
                sha256=c.row.sha256,
                size_bytes=c.row.size_bytes,
                stored_at=c.stored_at,
                period_from=c.period_from,
                eligible_at=c.eligible_at,
                status=ItemStatus.PENDING,
            )
        )
    db.flush()
    event(
        db,
        org_id,
        row.id,
        "list_created",
        actor,
        after=row.status.value,
        details={
            "list": list_label(row.number),
            "files": min(len(found), MAX_ITEMS),
            "left_for_next": max(0, len(found) - MAX_ITEMS),
            "policy": policy.number,
        },
    )
    _tell_managers(db, row, NotificationKind.RETENTION_LIST_READY, "ready", actor)
    return row


def _tell_managers(
    db: Session, row: DisposalList, kind: NotificationKind, when: str, actor: uuid.UUID | None
) -> int:
    people = approvers if kind == NotificationKind.RETENTION_APPROVAL_REQUIRED else managers
    return notifications.notify(
        db,
        people(db, row.organization_id),
        kind,
        dedupe_key=f"disposal:{row.id}:{when}",
        params={"list": list_label(row.number), "subject": list_label(row.number)},
        organization_id=row.organization_id,
        link=f"/app/retention/lists/{row.id}?org={row.organization_id}",
        actor_id=actor,
    )


def set_excluded(
    db: Session,
    row: DisposalList,
    actor: uuid.UUID,
    expected: int,
    item_ids: Sequence[uuid.UUID],
    *,
    excluded: bool,
    note: str | None,
) -> DisposalList:
    check_version(row.version, expected)
    if row.status != ListStatus.DRAFT:
        raise err("retention.invalid_status", current=row.status.value)
    why = text(note, NOTE_MIN, "note") if excluded else optional(note, "note")
    rows = list(
        db.scalars(
            select(DisposalItem).where(
                DisposalItem.list_id == row.id, DisposalItem.id.in_(set(item_ids))
            )
        )
    )
    if len(rows) != len(set(item_ids)):
        raise not_found()
    for i in rows:
        i.status = ItemStatus.EXCLUDED if excluded else ItemStatus.PENDING
        i.note = why if excluded else None
    row.version += 1
    event(
        db,
        row.organization_id,
        row.id,
        "items_excluded" if excluded else "items_included",
        actor,
        note=why,
        details={"files": [i.label for i in rows[:50]], "count": len(rows)},
    )
    db.flush()
    return row


def submit(db: Session, row: DisposalList, actor: uuid.UUID, expected: int) -> DisposalList:
    check_version(row.version, expected)
    if row.status != ListStatus.DRAFT:
        raise err("retention.invalid_status", current=row.status.value)
    pending = item_counts(db, [row.id])[row.id][ItemStatus.PENDING.value]
    if not pending:
        raise err("retention.list_empty", UNPROCESSABLE)
    row.status = ListStatus.SUBMITTED
    row.submitted_by_user_id = actor
    row.submitted_at = utcnow()
    row.version += 1
    event(
        db,
        row.organization_id,
        row.id,
        "list_submitted",
        actor,
        before=ListStatus.DRAFT.value,
        after=row.status.value,
        details={"files": pending},
    )
    _tell_managers(db, row, NotificationKind.RETENTION_APPROVAL_REQUIRED, "approval", actor)
    db.flush()
    return row


def cancel(
    db: Session, row: DisposalList, actor: uuid.UUID, expected: int, note: str
) -> DisposalList:
    check_version(row.version, expected)
    if row.status != ListStatus.DRAFT:
        raise err("retention.invalid_status", current=row.status.value)
    why = text(note, NOTE_MIN, "note")
    row.status = ListStatus.CANCELLED
    row.version += 1
    event(
        db,
        row.organization_id,
        row.id,
        "list_cancelled",
        actor,
        before=ListStatus.DRAFT.value,
        after=row.status.value,
        note=why,
    )
    db.flush()
    return row


def decide(
    db: Session,
    row: DisposalList,
    actor: uuid.UUID,
    expected: int,
    *,
    approve: bool,
    note: str | None,
) -> DisposalList:
    check_version(row.version, expected)
    if row.status != ListStatus.SUBMITTED:
        raise err("retention.invalid_status", current=row.status.value)
    if row.submitted_by_user_id == actor:
        raise err("retention.four_eyes")
    row.decision_note = optional(note, "note") if approve else text(note, NOTE_MIN, "note")
    row.status = ListStatus.APPROVED if approve else ListStatus.REJECTED
    row.decided_by_user_id = actor
    row.decided_at = utcnow()
    row.version += 1
    event(
        db,
        row.organization_id,
        row.id,
        "list_approved" if approve else "list_rejected",
        actor,
        before=ListStatus.SUBMITTED.value,
        after=row.status.value,
        note=row.decision_note,
    )
    db.flush()
    return row


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------


def schedule(db: Session, list_id: uuid.UUID) -> None:
    """After the approval is committed. If the queue is down, the daily job runs it."""
    if get_settings().disposal_mode == "inline":
        execute(db, list_id)
        return
    try:
        from app.worker import retention_execute

        retention_execute.delay(str(list_id))
    except Exception:
        logger.exception("Could not queue disposal list %s; the daily job will run it", list_id)


def _refusal(db: Session, item: DisposalItem, now: datetime) -> tuple[str | None, object]:
    """Why the file may not be deleted now, or its row (locked)."""
    target = eligibility.lock_target(db, item.kind, item.target_id)
    if target is None:
        return "missing", None
    if target.purged_at is not None:
        return "already_disposed", None
    found = eligibility.candidates(db, item.organization_id, now, only=(item.kind, item.target_id))
    if not found:
        return "not_eligible", None
    if found[0].held:
        return "legal_hold", None
    return None, target


def _execute_item(db: Session, list_id: uuid.UUID, item_id: uuid.UUID, now: datetime) -> None:
    client_id = db.scalar(
        select(DisposalItem.client_organization_id).where(DisposalItem.id == item_id)
    )
    if client_id is None:
        return
    lock_client(db, client_id)
    item = db.scalar(
        select(DisposalItem)
        .join(DisposalList, DisposalList.id == DisposalItem.list_id)
        .where(
            DisposalItem.id == item_id,
            DisposalItem.status.in_(WAITING),
            DisposalList.id == list_id,
            DisposalList.status == ListStatus.APPROVED,
        )
        .with_for_update(of=DisposalItem)
        .execution_options(populate_existing=True)
    )
    if item is None:
        return  # another worker was faster
    reason, target = _refusal(db, item, now)
    item.attempts += 1
    item.error = reason
    if reason is not None or target is None:
        item.status = ItemStatus.SKIPPED
    else:
        file: eligibility.StoredFile = target  # type: ignore[assignment]
        try:
            get_document_store().dispose(
                client_id, file.storage_key, retain_until=file.retain_until, now=now
            )
        except (StorageError, OSError) as exc:
            item.status = ItemStatus.FAILED
            # A short code only: never a path or an object key.
            item.error = (str(exc) if isinstance(exc, EraseError) else type(exc).__name__)[:64]
            logger.warning("Could not dispose of item %s: %s", item.id, type(exc).__name__)
        else:
            file.purged_at = now
            item.status = ItemStatus.DISPOSED
            item.disposed_at = now
    record_event(
        db,
        action="retention.item",
        outcome="failure" if item.status == ItemStatus.FAILED else "success",
        organization_id=item.organization_id,
        target_type=item.kind.value,
        target_id=item.target_id,
        details={
            "list_id": str(list_id),
            "audit_id": str(item.audit_id),
            "status": item.status.value,
            "sha256": item.sha256,
            "error": item.error,
        },
    )


def execute(db: Session, list_id: uuid.UUID, now: datetime | None = None) -> dict[str, int]:
    """Runs an approved list (again): each file in its own transaction. Idempotent."""
    now = now or utcnow()
    waiting = list(
        db.scalars(
            select(DisposalItem.id)
            .where(DisposalItem.list_id == list_id, DisposalItem.status.in_(WAITING))
            .order_by(DisposalItem.eligible_at, DisposalItem.id)
        )
    )
    db.commit()
    for item_id in waiting:
        try:
            _execute_item(db, list_id, item_id, now)
            db.commit()
        except Exception:
            # Nothing was recorded for this file; the daily job tries it again.
            db.rollback()
            logger.exception("Disposal of item %s failed", item_id)
    return _finish(db, list_id, now)


def _finish(db: Session, list_id: uuid.UUID, now: datetime) -> dict[str, int]:
    row = db.scalar(
        select(DisposalList)
        .where(DisposalList.id == list_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        return {}
    counts = item_counts(db, [row.id])[row.id]
    if row.status == ListStatus.APPROVED:
        if not any(counts[s.value] for s in WAITING):
            row.status = ListStatus.COMPLETED
            row.completed_at = now
            row.version += 1
            event(
                db,
                row.organization_id,
                row.id,
                "list_completed",
                None,
                before=ListStatus.APPROVED.value,
                after=row.status.value,
                details=dict(counts),
            )
            _tell_managers(db, row, NotificationKind.RETENTION_DISPOSED, "done", None)
        elif counts[ItemStatus.FAILED.value]:
            event(
                db,
                row.organization_id,
                row.id,
                "list_incomplete",
                None,
                details=dict(counts),
            )
        for client_id in db.scalars(
            select(DisposalItem.client_organization_id)
            .where(DisposalItem.list_id == row.id, DisposalItem.status == ItemStatus.DISPOSED)
            .distinct()
        ).all():
            notifications.notify(
                db,
                readers(db, client_id),
                NotificationKind.RETENTION_DISPOSED,
                dedupe_key=f"disposal:{row.id}:client",
                params={"list": list_label(row.number)},
                organization_id=client_id,
                link=f"/app/retention?org={client_id}",
            )
    db.commit()
    return dict(counts)


# ---------------------------------------------------------------------------
# Scheduled work
# ---------------------------------------------------------------------------


def build_all(db: Session, now: datetime | None = None) -> int:
    """Monthly: one list per provider with an approved policy and something eligible."""
    now = now or utcnow()
    built = 0
    for org_id in db.scalars(
        select(RetentionPolicy.organization_id).where(
            RetentionPolicy.status == PolicyStatus.APPROVED
        )
    ).all():
        waiting = db.scalar(
            select(DisposalList.id).where(
                DisposalList.organization_id == org_id, DisposalList.status.in_(REVIEW_LIST)
            )
        )
        if waiting is None and build(db, org_id, None, now) is not None:
            built += 1
        db.commit()
    return built


def execute_all(db: Session, now: datetime | None = None) -> int:
    """Daily: lists whose first run was lost, and files the storage refused."""
    ids = list(
        db.scalars(select(DisposalList.id).where(DisposalList.status == ListStatus.APPROVED))
    )
    for list_id in ids:
        execute(db, list_id, now)
    return len(ids)


def purge_notifications(db: Session, now: datetime | None = None) -> int:
    """Read notifications past the policy's period, without a list (the policy, approved
    by two people, says so).

    The rows also prevent duplicate reminders, so those of an audit go only once the
    audit is closed for as long as the period, and never while it is on hold. Without an
    audit: only those of people who belong to this provider alone."""
    now = now or utcnow()
    removed = 0
    for policy in db.scalars(
        select(RetentionPolicy).where(RetentionPolicy.status == PolicyStatus.APPROVED)
    ).all():
        org_id = policy.organization_id
        cutoff = add_months(now, -months(policy, RetentionClass.NOTIFICATION))
        audits = list(
            db.scalars(
                select(Audit).where(
                    Audit.provider_organization_id == org_id,
                    Audit.status.in_(list(TERMINAL_STATUSES)),
                    Audit.status_changed_at < cutoff,
                )
            )
        )
        for client_id in sorted({a.client_organization_id for a in audits}, key=str):
            lock_client(db, client_id)
        held = holds.index(db, {a.client_organization_id for a in audits})
        free = [a.id for a in audits if not held.covers(a)]
        other = aliased(Membership)
        own_people = select(Membership.user_id).where(
            Membership.organization_id == org_id,
            ~exists().where(other.user_id == Membership.user_id, other.organization_id != org_id),
        )
        gone = db.execute(
            Notification.__table__.delete().where(  # type: ignore[attr-defined]
                Notification.read_at.is_not(None),
                Notification.read_at < cutoff,
                or_(
                    Notification.audit_id.in_(free),
                    Notification.audit_id.is_(None) & Notification.user_id.in_(own_people),
                ),
            )
        ).rowcount
        if gone:
            record_event(
                db,
                action="retention.notifications",
                outcome="success",
                organization_id=org_id,
                target_type="retention_policy",
                target_id=policy.id,
                details={"removed": gone, "read_before": cutoff.isoformat()},
            )
            removed += gone
        db.commit()
    return removed


def reminders(db: Session, now: datetime) -> int:
    """One reminder per list that has waited for a review or an approval for two weeks."""
    sent = 0
    limit = now - timedelta(days=REMIND_AFTER_DAYS)
    for row in db.scalars(
        select(DisposalList)
        .where(
            DisposalList.status.in_(REVIEW_LIST),
            DisposalList.reminded_at.is_(None),
            func.coalesce(DisposalList.submitted_at, DisposalList.created_at) <= limit,
        )
        .with_for_update(skip_locked=True)
    ).all():
        kind = (
            NotificationKind.RETENTION_LIST_READY
            if row.status == ListStatus.DRAFT
            else NotificationKind.RETENTION_APPROVAL_REQUIRED
        )
        _tell_managers(db, row, kind, "reminder", None)
        row.reminded_at = now
        sent += 1
    db.flush()
    return sent
