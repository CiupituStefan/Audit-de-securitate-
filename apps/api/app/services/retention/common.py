"""Locks, history and recipients shared by the retention services."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.rbac import Permission
from app.core.retention import TEXT_MAX
from app.models import RetentionEvent, User
from app.services import notifications
from app.services.operations.common import clean_text, err

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT


def _lock(db: Session, key: str) -> None:
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(key, 0))))


def lock_provider(db: Session, org_id: uuid.UUID) -> None:
    """Serialises numbering, policy approval and list building of one provider."""
    _lock(db, f"retention-provider:{org_id}")


def lock_client(db: Session, org_id: uuid.UUID) -> None:
    """Taken by the placement of a legal hold and by every deletion of the client's
    content, each until its transaction ends: once a hold is confirmed, no deletion that
    has not finished yet can still happen."""
    _lock(db, f"retention-client:{org_id}")


def text(value: str | None, minimum: int, where: str) -> str:
    v = clean_text(value)
    if v is None or len(v) < minimum:
        raise err("retention.text_too_short", UNPROCESSABLE, where=where, minimum=minimum)
    if len(v) > TEXT_MAX:
        raise err("retention.text_too_long", UNPROCESSABLE, where=where, maximum=TEXT_MAX)
    return v


def optional(value: str | None, where: str) -> str | None:
    return None if clean_text(value) is None else text(value, 1, where)


def event(
    db: Session,
    org_id: uuid.UUID,
    subject_id: uuid.UUID,
    action: str,
    actor: uuid.UUID | None,
    *,
    before: str | None = None,
    after: str | None = None,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        RetentionEvent(
            organization_id=org_id,
            subject_id=subject_id,
            action=action,
            actor_user_id=actor,
            actor_side="provider" if actor else "system",
            from_status=before,
            to_status=after,
            note=note,
            details=details or {},
        )
    )


def history(db: Session, subject_id: uuid.UUID) -> list[RetentionEvent]:
    return list(
        db.scalars(
            select(RetentionEvent)
            .where(RetentionEvent.subject_id == subject_id)
            .order_by(RetentionEvent.created_at, RetentionEvent.id)
        )
    )


def managers(db: Session, provider_id: uuid.UUID) -> list[User]:
    return notifications.org_users_with(db, provider_id, Permission.RETENTION_MANAGE)


def approvers(db: Session, provider_id: uuid.UUID) -> list[User]:
    return notifications.org_users_with(db, provider_id, Permission.RETENTION_APPROVE)


def readers(db: Session, client_id: uuid.UUID) -> list[User]:
    return notifications.org_users_with(db, client_id, Permission.RETENTION_READ)


def provider_link(org_id: uuid.UUID) -> str:
    return f"/app/retention?org={org_id}"
