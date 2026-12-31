"""Where a person appears, by category, and what a removal does there.

The figures come from the references to the account and from the fields made for people.
What cannot be counted without reading everything people wrote — texts, files, backups —
is named as such instead of being left out. ``app/core/personal_data.py`` holds the map.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from sqlalchemy import ColumnElement, Table, func, literal, or_, select, union_all
from sqlalchemy.orm import Session

from app.core.personal_data import AREA_OF, AREAS, Held, columns_of
from app.db.base import Base
from app.models import (
    AuditEvent,
    EmailChange,
    MfaRecoveryCode,
    Notification,
    NotificationPreference,
    ReportVersion,
    SsoIdentity,
    User,
    UserKey,
    UserSession,
    UserToken,
)
from app.services.people import earlier_names


class Outcome(StrEnum):
    DELETED = "deleted"
    REPLACED = "replaced"  # "Former user" and a code
    KEPT = "kept"


@dataclass(frozen=True)
class Place:
    category: str
    outcome: Outcome
    count: int | None  # None: not counted
    area: str | None = None


def table(name: str) -> Table:
    return Base.metadata.tables[name]


def _references(db: Session, user_id: uuid.UUID) -> dict[str, int]:
    """Rows that name the account, by area. A row that names it twice counts twice."""
    parts = []
    for name, area in AREA_OF.items():
        for column in table(name).columns:
            if any(fk.column.table.name == "users" for fk in column.foreign_keys):
                parts.append(
                    select(literal(area).label("area"), func.count().label("n"))
                    .select_from(table(name))
                    .where(column == user_id)
                )
    counted = union_all(*parts).subquery()
    rows = db.execute(select(counted.c.area, func.sum(counted.c.n)).group_by(counted.c.area)).all()
    return {area: int(n) for area, n in rows}


def person_fields() -> dict[str, list[str]]:
    """Fields made for somebody's name or address, by table; job titles are not searched."""
    out: dict[str, list[str]] = {}
    for name, column in columns_of(Held.PERSON):
        if not column.endswith("_title"):
            out.setdefault(name, []).append(column)
    return out


def _is(column: ColumnElement[str], names: list[str]) -> ColumnElement[bool]:
    return func.lower(column).in_([n.lower() for n in names])


def _in_fields(db: Session, names: list[str]) -> int:
    total = 0
    for name, columns in person_fields().items():
        t = table(name)
        named = or_(*[_is(t.c[c], names) for c in columns])
        total += db.scalar(select(func.count()).select_from(t).where(named)) or 0
    return total


def in_text(value: str) -> str:
    """As it is written inside a stored JSON document."""
    return json.dumps(value, ensure_ascii=False)[1:-1]


def of(db: Session, user: User) -> list[Place]:
    def rows(column: Any) -> int:
        return db.scalar(select(func.count()).where(column == user.id)) or 0

    names = earlier_names.values(db, user)  # also those of before
    sign_in = sum(1 for v in (user.password_hash, user.mfa_secret_encrypted) if v)
    out = [
        Place("account", Outcome.REPLACED, 1),
        Place(
            "sign_in",
            Outcome.DELETED,
            sign_in + rows(MfaRecoveryCode.user_id) + rows(UserKey.user_id),
        ),
        Place("sessions", Outcome.DELETED, rows(UserSession.user_id)),
        Place("links", Outcome.DELETED, rows(UserToken.user_id) + rows(EmailChange.user_id)),
        Place("company_accounts", Outcome.DELETED, rows(SsoIdentity.user_id)),
        Place(
            "notifications",
            Outcome.DELETED,
            rows(Notification.user_id) + rows(NotificationPreference.user_id),
        ),
    ]
    found = _references(db, user.id)
    out += [
        Place("records", Outcome.REPLACED, found[area], area) for area in AREAS if found.get(area)
    ]
    log = db.scalar(
        select(func.count())
        .select_from(AuditEvent)
        .where(
            or_(
                AuditEvent.actor_user_id == user.id,
                AuditEvent.actor_email.in_(names),
                AuditEvent.target_id == str(user.id),
            )
        )
    )
    reports = db.scalar(
        select(func.count())
        .select_from(ReportVersion)
        .where(
            or_(
                *(func.strpos(ReportVersion.snapshot, in_text(n)) > 0 for n in names),
            )
        )
    )
    return [
        *out,
        Place("log", Outcome.KEPT, log or 0),
        Place("reports", Outcome.KEPT, reports or 0),
        Place("fields", Outcome.KEPT, _in_fields(db, names)),
        Place("texts", Outcome.KEPT, None),
        Place("files", Outcome.KEPT, None),
        Place("backups", Outcome.KEPT, None),
    ]
