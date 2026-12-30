"""Whom an event is about, decided at the moment it is recorded.

Later it could not be told: a person's access ends, a link is revoked. Read again when the
event is shown, together with its kind (``reading``)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security_log import KINDS, About
from app.models import Audit, Membership, User


def as_uuid(value: object) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


def _with_access(db: Session, user_id: uuid.UUID | None) -> set[uuid.UUID]:
    if user_id is None:
        return set()
    return set(
        db.scalars(
            select(Membership.organization_id).where(
                Membership.user_id == user_id, Membership.is_active.is_(True)
            )
        )
    )


def organizations(
    db: Session,
    action: str,
    *,
    actor_user_id: uuid.UUID | None,
    target_id: str | None,
    details: dict[str, Any],
) -> set[uuid.UUID]:
    kind = KINDS.get(action)
    about = kind.about if kind else About.NOBODY
    with db.no_autoflush:
        if about == About.ACTOR:
            return _with_access(db, actor_user_id)
        if about == About.PERSON:
            return _with_access(db, as_uuid(target_id))
        if about == About.ORGANIZATION:
            found = as_uuid(target_id)
            return {found} if found else set()
        if about == About.CLIENT and details.get("audit_id"):
            audit = db.get(Audit, as_uuid(details["audit_id"]))
            return {audit.client_organization_id} if audit else set()
    return set()


def by_platform_admin(db: Session, user_id: uuid.UUID | None) -> bool | None:
    if user_id is None:
        return None
    with db.no_autoflush:
        user = db.get(User, user_id)
    return user.is_platform_admin if user else None
