"""Linked identities: removal by the person or by an administrator."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import not_found
from app.db.base import utcnow
from app.models import SsoIdentity, User
from app.services.sessions import revoke_sso_sessions
from app.services.sso.common import event


def remove(
    db: Session,
    identity_id: uuid.UUID,
    actor: User,
    *,
    organization_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
) -> tuple[SsoIdentity, int]:
    """By an administrator (``organization_id``) or by the person (``user_id``). Closes
    the person's SSO sessions there; a sign-in finishing meanwhile holds the row."""
    stmt = select(SsoIdentity).where(
        SsoIdentity.id == identity_id, SsoIdentity.removed_at.is_(None)
    )
    if organization_id is not None:
        stmt = stmt.where(SsoIdentity.organization_id == organization_id)
    if user_id is not None:
        stmt = stmt.where(SsoIdentity.user_id == user_id)
    row = db.scalar(stmt.with_for_update())
    if row is None:
        raise not_found()
    row.removed_at = utcnow()
    row.removed_by_user_id = actor.id
    db.flush()
    closed = revoke_sso_sessions(db, row.organization_id, row.user_id)
    event(
        db,
        row.organization_id,
        row.id,
        "unlinked",
        actor.id,
        details={"user_id": str(row.user_id), "sessions_closed": closed},
    )
    return row, closed
