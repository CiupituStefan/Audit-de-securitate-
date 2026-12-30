"""What the security log says about a person's own account, shown to that person (Sprint 21).

What they did with it, or somebody who used their address, and what was done to it. No
organisation is named: some of these events are told to none."""

from __future__ import annotations

import uuid

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.core.i18n import get_locale, t
from app.core.security_log import DONE_TO_ACCOUNT, OWN_ACCOUNT
from app.models import AuditEvent
from app.schemas.account import OwnEventOut

E = AuditEvent


def events(db: Session, user_id: uuid.UUID, limit: int, before_id: int | None) -> list[OwnEventOut]:
    stmt = select(E).where(
        or_(
            and_(E.actor_user_id == user_id, E.action.in_(sorted(OWN_ACCOUNT))),
            and_(
                E.target_type == "user",
                E.target_id == str(user_id),
                E.action.in_(sorted(DONE_TO_ACCOUNT)),
            ),
        )
    )
    if before_id is not None:
        stmt = stmt.where(E.id < before_id)
    out = []
    for e in db.scalars(stmt.order_by(E.id.desc()).limit(limit)):
        own = e.actor_user_id == user_id
        out.append(
            OwnEventOut(
                id=e.id,
                occurred_at=e.occurred_at,
                action=e.action,
                what=t(f"log.{e.action}", get_locale()),
                outcome=e.outcome,
                by_administrator=not own,
                # Not where an administrator works.
                ip_address=e.ip_address if own else None,
                browser=e.user_agent if own else None,
            )
        )
    return out
