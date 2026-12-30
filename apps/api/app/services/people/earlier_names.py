"""What a person was called, and at which address, before (Sprint 21).

Read from the security log, where a change is recorded with what it was. A removal, and the
page that says where a person appears, look for these too: a record written last year has
the name of last year."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditEvent, User

_KINDS = {"user.name_change": "name", "user.email_change": "email"}


@dataclass(frozen=True)
class Earlier:
    kind: str  # name or email
    value: str
    since: datetime | None  # not known for the first one
    until: datetime


def of(db: Session, user: User) -> list[Earlier]:
    out: list[Earlier] = []
    since: dict[str, datetime] = {}
    for action, details, at in db.execute(
        select(AuditEvent.action, AuditEvent.details, AuditEvent.occurred_at)
        .where(
            AuditEvent.actor_user_id == user.id,
            AuditEvent.action.in_(sorted(_KINDS)),
            AuditEvent.outcome == "success",
        )
        .order_by(AuditEvent.id)
    ):
        kind = _KINDS[action]
        out.append(Earlier(kind, str(details["from"]), since.get(kind), at))
        since[kind] = at
    return out


def values(db: Session, user: User) -> list[str]:
    """Names and addresses, those of today first, each once."""
    return list(dict.fromkeys([user.full_name, user.email, *(e.value for e in of(db, user))]))
