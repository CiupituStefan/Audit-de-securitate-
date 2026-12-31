"""Technical data with a term (Sprint 19, Q5), and invitations nobody accepted.

A session that ended, a used link, an address and a browser are of no use after a while;
the append-only log keeps that somebody signed in, and is not touched here.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from fastapi import status
from sqlalchemy import and_, delete, exists, func, literal, or_, select, union_all
from sqlalchemy.orm import Session

from app.core.audit_domain import TokenPurpose
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.core.personal_data import DELETED_ROWS
from app.db.base import Base, utcnow
from app.models import Membership, User, UserSession, UserToken
from app.services import email_change, user_keys

_INVITATION = UserToken.purpose == TokenPurpose.INVITATION.value


def purge(db: Session, now: datetime | None = None) -> dict[str, int]:
    """Hourly. Attempts to sign in through a company account have their own, shorter term
    (``sso.maintenance.purge_attempts``)."""
    before = (now or utcnow()) - timedelta(days=get_settings().technical_data_days)
    sessions = db.execute(
        delete(UserSession).where(
            or_(UserSession.revoked_at < before, UserSession.expires_at < before)
        )
    )
    # The unused link of an invitation is the only sign that nobody accepted it.
    tokens = db.execute(
        delete(UserToken).where(
            or_(UserToken.used_at < before, and_(UserToken.expires_at < before, ~_INVITATION))
        )
    )
    challenges = user_keys.purge(db)
    addresses = email_change.purge(db, before)
    db.commit()
    return {
        "key_challenges": challenges,
        "address_changes": addresses,
        "sessions": int(getattr(sessions, "rowcount", 0) or 0),
        "links": int(getattr(tokens, "rowcount", 0) or 0),
    }


def never_accepted(db: Session, user: User) -> bool:
    return user.last_login_at is None and bool(
        db.scalar(
            select(
                exists().where(
                    UserToken.user_id == user.id, _INVITATION, UserToken.used_at.is_(None)
                )
            )
        )
    )


def references(db: Session, user_id: uuid.UUID, *, skip: frozenset[str] = frozenset()) -> int:
    """How many rows name this account, apart from those that go with it."""
    parts = []
    for table in Base.metadata.tables.values():
        if table.name in skip:
            continue
        for column in table.columns:
            if any(fk.column.table.name == "users" for fk in column.foreign_keys) and (
                DELETED_ROWS.get(table.name) != column.name
            ):
                parts.append(select(literal(1).label("n")).where(column == user_id).limit(1))
    found = union_all(*[select(p.subquery().c.n) for p in parts]).subquery()
    return int(db.scalar(select(func.count()).select_from(found)) or 0)


def cancel_invitation(db: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Takes the invitation back; whether the account went with it is for the log only.

    An account that also belongs to another organisation stays, and nobody is told so."""
    user = db.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    memberships = list(
        db.scalars(select(Membership).where(Membership.user_id == user_id).with_for_update()).all()
    )
    mine = [m for m in memberships if m.organization_id == org_id]
    if user is None or not mine:
        raise not_found()
    if not never_accepted(db, user):
        raise AppError("invitation.already_accepted", status.HTTP_409_CONFLICT)
    alone = len(memberships) == 1
    if alone and references(db, user_id, skip=frozenset({"memberships"})):
        raise AppError("invitation.person_named", status.HTTP_409_CONFLICT)
    db.execute(
        delete(Membership).where(
            Membership.user_id == user_id, Membership.organization_id == org_id
        )
    )
    if alone:
        db.execute(delete(User).where(User.id == user_id))
    else:
        db.execute(
            delete(UserToken).where(
                UserToken.user_id == user_id, UserToken.organization_id == org_id
            )
        )
    db.expire_all()
    return alone
