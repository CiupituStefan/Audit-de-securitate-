"""The provider's retention policy: draft → approved by a second administrator → replaced."""

from __future__ import annotations

import uuid
from collections.abc import Mapping

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.errors import not_found
from app.core.retention import PERIOD_MAX, PERIODS, PolicyStatus, RetentionClass
from app.db.base import utcnow
from app.models import RetentionPolicy
from app.services import notifications
from app.services.operations.common import check_version, err
from app.services.retention.common import (
    UNPROCESSABLE,
    approvers,
    event,
    lock_provider,
    optional,
    provider_link,
)


def in_force(db: Session, org_id: uuid.UUID) -> RetentionPolicy | None:
    return db.scalar(
        select(RetentionPolicy).where(
            RetentionPolicy.organization_id == org_id,
            RetentionPolicy.status == PolicyStatus.APPROVED,
        )
    )


def months(policy: RetentionPolicy, kind: RetentionClass) -> int:
    return int(policy.periods[kind.value])


def versions(db: Session, org_id: uuid.UUID) -> list[RetentionPolicy]:
    return list(
        db.scalars(
            select(RetentionPolicy)
            .where(RetentionPolicy.organization_id == org_id)
            .order_by(RetentionPolicy.number.desc())
        )
    )


def _periods(values: Mapping[RetentionClass, int]) -> dict[str, int]:
    out = {}
    for kind, (lowest, _) in PERIODS.items():
        value = values.get(kind)
        if value is None:
            raise err("retention.period_missing", UNPROCESSABLE, kind=kind.value)
        if not lowest <= value <= PERIOD_MAX:
            raise err(
                "retention.period_out_of_range",
                UNPROCESSABLE,
                kind=kind.value,
                minimum=lowest,
                maximum=PERIOD_MAX,
            )
        out[kind.value] = value
    return out


def load(db: Session, org_id: uuid.UUID, policy_id: uuid.UUID) -> RetentionPolicy:
    row = db.scalar(
        select(RetentionPolicy)
        .where(RetentionPolicy.id == policy_id, RetentionPolicy.organization_id == org_id)
        .with_for_update()
    )
    if row is None:
        raise not_found()
    return row


def _ask_approval(db: Session, row: RetentionPolicy, actor: uuid.UUID) -> None:
    notifications.notify(
        db,
        approvers(db, row.organization_id),
        NotificationKind.RETENTION_APPROVAL_REQUIRED,
        dedupe_key=f"retention_policy:{row.id}:{row.version}",
        params={"subject": f"v{row.number}"},
        organization_id=row.organization_id,
        link=provider_link(row.organization_id),
        actor_id=actor,
    )


def create(
    db: Session,
    org_id: uuid.UUID,
    actor: uuid.UUID,
    periods: Mapping[RetentionClass, int],
    note: str | None,
) -> RetentionPolicy:
    lock_provider(db, org_id)
    existing = versions(db, org_id)
    if any(p.status == PolicyStatus.DRAFT for p in existing):
        raise err("retention.draft_exists")
    row = RetentionPolicy(
        organization_id=org_id,
        number=(existing[0].number if existing else 0) + 1,
        status=PolicyStatus.DRAFT,
        periods=_periods(periods),
        note=optional(note, "note"),
        author_user_id=actor,
        version=1,
    )
    db.add(row)
    db.flush()
    event(
        db,
        org_id,
        row.id,
        "policy_created",
        actor,
        after=row.status.value,
        note=row.note,
        details={"number": row.number, "periods": row.periods},
    )
    _ask_approval(db, row, actor)
    return row


def update(
    db: Session,
    row: RetentionPolicy,
    actor: uuid.UUID,
    expected: int,
    periods: Mapping[RetentionClass, int],
    note: str | None,
) -> RetentionPolicy:
    check_version(row.version, expected)
    if row.status != PolicyStatus.DRAFT:
        raise err("retention.policy_frozen")
    row.periods = _periods(periods)
    row.note = optional(note, "note")
    row.author_user_id = actor  # whoever edits a draft cannot approve it
    row.version += 1
    event(
        db,
        row.organization_id,
        row.id,
        "policy_updated",
        actor,
        note=row.note,
        details={"number": row.number, "periods": row.periods},
    )
    _ask_approval(db, row, actor)
    db.flush()
    return row


def approve(db: Session, row: RetentionPolicy, actor: uuid.UUID, expected: int) -> RetentionPolicy:
    lock_provider(db, row.organization_id)
    check_version(row.version, expected)
    if row.status != PolicyStatus.DRAFT:
        raise err("retention.policy_frozen")
    if row.author_user_id == actor:
        raise err("retention.four_eyes")
    now = utcnow()
    current = in_force(db, row.organization_id)
    if current is not None:
        current.status = PolicyStatus.REPLACED
        current.replaced_at = now
        current.version += 1
        event(
            db,
            row.organization_id,
            current.id,
            "policy_replaced",
            actor,
            before=PolicyStatus.APPROVED.value,
            after=PolicyStatus.REPLACED.value,
            details={"number": current.number, "by": row.number},
        )
        db.flush()  # one approved policy per provider (unique index)
    row.status = PolicyStatus.APPROVED
    row.approved_by_user_id = actor
    row.approved_at = now
    row.version += 1
    event(
        db,
        row.organization_id,
        row.id,
        "policy_approved",
        actor,
        before=PolicyStatus.DRAFT.value,
        after=PolicyStatus.APPROVED.value,
        details={"number": row.number, "periods": row.periods},
    )
    db.flush()
    return row


def count_approvers(db: Session, org_id: uuid.UUID) -> int:
    """A provider with one administrator cannot approve, dispose or release anything."""
    return len(approvers(db, org_id))


def next_number(db: Session, column: object, org_column: object, org_id: uuid.UUID) -> int:
    """Next number per provider (the caller holds the provider lock)."""
    return (db.scalar(select(func.max(column)).where(org_column == org_id)) or 0) + 1  # type: ignore[arg-type]
