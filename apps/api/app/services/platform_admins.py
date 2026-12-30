"""Who is a platform administrator, and how somebody becomes or stops being one (Sprint 21).

It is the strongest right there is: one administrator proposes, another approves, and the
person accepts with the password and the authenticator. Only then does it exist. The
database refuses a grant decided by whoever proposed it. Taking it back needs one, with a
reason, and never leaves the platform without an administrator.

An administrator has no access to an organisation as one of its people: the roles are not
mixed (Q4). The command line stays for the first one and for emergencies.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import timedelta

from fastapi import status
from sqlalchemy import exists, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.accounts import GrantOutcome, GrantState, GrantVia
from app.core.audit_domain import NotificationKind, TokenPurpose
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.core.i18n import normalize_locale
from app.core.security import hash_password, new_token
from app.db.base import utcnow
from app.models import Membership, PlatformAdminGrant, User
from app.services import account_tokens, notifications
from app.services.audit import record_event
from app.services.sessions import revoke_all_sessions
from app.services.users import get_user_by_email, lock_user, normalize_email

LINK = "/app/admin/administrators"
Grant = PlatformAdminGrant


def _conflict(code: str) -> AppError:
    return AppError(code, status.HTTP_409_CONFLICT)


# --- who has it ----------------------------------------------------------------------------


def lock_active(db: Session) -> list[User]:
    """Every active administrator, held: two who take each other's right away, or whose
    accounts are closed, at the same moment wait for one another."""
    return list(
        db.scalars(
            select(User)
            .where(User.is_platform_admin.is_(True), User.is_active.is_(True))
            .order_by(User.id)
            .with_for_update(key_share=True)
            .execution_options(populate_existing=True)
        )
    )


def refuse_last(db: Session, user_id: uuid.UUID) -> None:
    if not [u for u in lock_active(db) if u.id != user_id]:
        raise _conflict("admin.last_platform_admin")


def administrators(db: Session) -> list[tuple[User, Grant | None]]:
    """Active or not, with the grant that gave each the right."""
    rows = db.execute(
        select(User, Grant)
        .outerjoin(
            Grant,
            (Grant.user_id == User.id) & Grant.accepted_at.is_not(None) & Grant.outcome.is_(None),
        )
        .where(User.is_platform_admin.is_(True))
        .order_by(User.full_name, User.email)
    )
    return [(u, g) for u, g in rows]


def _waiting() -> Iterable[object]:
    return (
        Grant.outcome.is_(None),
        Grant.accepted_at.is_(None),
        or_(Grant.expires_at.is_(None), Grant.expires_at > utcnow()),
    )


def proposals(db: Session) -> list[Grant]:
    return list(db.scalars(select(Grant).where(*_waiting()).order_by(Grant.proposed_at)))  # type: ignore[arg-type]


def ended(db: Session, limit: int = 50) -> list[Grant]:
    return list(
        db.scalars(
            select(Grant)
            .where(Grant.outcome.is_not(None))
            .order_by(Grant.closed_at.desc())
            .limit(limit)
        )
    )


def state(row: Grant) -> GrantState:
    return GrantState.PROPOSED if row.decided_at is None else GrantState.APPROVED


# --- becoming one --------------------------------------------------------------------------


def _refuse_unfit(db: Session, user: User) -> None:
    if user.is_platform_admin:
        raise _conflict("platform_admin.already")
    if not user.is_active or user.removed_at is not None:
        raise _conflict("platform_admin.account_closed")
    if db.scalar(
        select(exists().where(Membership.user_id == user.id, Membership.is_active.is_(True)))
    ):
        raise _conflict("platform_admin.has_access")


def _until() -> timedelta:
    return timedelta(days=get_settings().platform_admin_offer_days)


def propose(
    db: Session, actor: User, *, email: str, full_name: str, locale: str, reason: str
) -> Grant:
    others = [u for u in lock_active(db) if u.id != actor.id]
    if not others:
        raise _conflict("platform_admin.only_one")
    expire(db)
    address = normalize_email(email)
    user = get_user_by_email(db, address)
    if user is not None:
        _refuse_unfit(db, user)
    same = or_(Grant.email == address, Grant.user_id == user.id) if user else Grant.email == address
    if db.scalar(select(exists().where(Grant.outcome.is_(None), same))):
        raise _conflict("platform_admin.already_proposed")
    row = Grant(
        user_id=user.id if user else None,
        email=None if user else address,
        full_name=None if user else full_name,
        locale=user.locale if user else locale,
        via=GrantVia.APPLICATION.value,
        reason=reason,
        proposed_by_user_id=actor.id,
        expires_at=utcnow() + _until(),
    )
    db.add(row)  # proposals wait for one another: every administrator is held
    db.flush()
    notifications.notify(
        db,
        others,
        NotificationKind.PLATFORM_ADMIN_PROPOSED,
        dedupe_key=f"platform_admin_proposed:{row.id}",
        params={"by": actor.full_name, "name": user.full_name if user else full_name},
        link=LINK,
        organization_id=None,
    )
    return row


def _load(db: Session, grant_id: uuid.UUID) -> Grant:
    row = db.scalar(
        select(Grant)
        .where(Grant.id == grant_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise not_found()
    late = row.expires_at is not None and row.expires_at <= utcnow()
    if row.outcome is not None or row.accepted_at is not None or late:
        raise _conflict("platform_admin.closed")
    return row


def approve(db: Session, actor: User, grant_id: uuid.UUID) -> tuple[Grant, User, str | None]:
    """The account is made now, if there was none; the right only when it is accepted."""
    active = {u.id for u in lock_active(db)}
    row = _load(db, grant_id)
    if row.decided_at is not None:
        raise _conflict("platform_admin.closed")
    if row.proposed_by_user_id == actor.id:
        raise _conflict("platform_admin.second_person")
    if row.proposed_by_user_id not in active:
        raise _conflict("platform_admin.proposer_left")
    user = db.get(User, row.user_id) if row.user_id else get_user_by_email(db, row.email or "")
    token = None
    if user is None:
        user = User(
            email=row.email or "",  # the database keeps one while there is no account
            full_name=row.full_name or "",
            locale=row.locale,
            password_hash=hash_password(new_token()),
        )
        try:
            with db.begin_nested():
                db.add(user)
        except IntegrityError as exc:  # invited somewhere at this very moment
            raise _conflict("platform_admin.has_access") from exc
        token = account_tokens.issue(db, user, TokenPurpose.INVITATION, created_by=actor.id)
    else:
        _refuse_unfit(db, user)
    row.user_id = user.id
    row.email = row.full_name = None
    row.decided_by_user_id, row.decided_at = actor.id, utcnow()
    row.expires_at = utcnow() + _until()
    db.flush()
    notifications.notify(
        db,
        [user],
        NotificationKind.PLATFORM_ADMIN_OFFERED,
        dedupe_key=f"platform_admin_offered:{row.id}",
        link="/app/settings#platform-admin",
        organization_id=None,
    )
    return row, user, token


def _close(row: Grant, outcome: GrantOutcome, actor_id: uuid.UUID | None) -> None:
    row.outcome, row.closed_at, row.closed_by_user_id = outcome.value, utcnow(), actor_id
    row.email = row.full_name = None


def refuse(db: Session, actor: User, grant_id: uuid.UUID, reason: str | None) -> Grant:
    """By another administrator while it waits for a decision; taken back in any other
    case, as long as the person has not accepted."""
    row = _load(db, grant_id)
    own = row.proposed_by_user_id == actor.id
    refused = row.decided_at is None and not own
    row.end_reason = reason
    _close(row, GrantOutcome.REFUSED if refused else GrantOutcome.WITHDRAWN, actor.id)
    return row


def offer(db: Session, user_id: uuid.UUID) -> Grant | None:
    return db.scalar(
        select(Grant).where(
            Grant.user_id == user_id,
            Grant.decided_at.is_not(None),
            *_waiting(),  # type: ignore[arg-type]
        )
    )


def _offered(db: Session, user_id: uuid.UUID) -> Grant:
    found = offer(db, user_id)
    if found is None:
        raise not_found()
    row = _load(db, found.id)
    if row.decided_at is None:
        raise not_found()
    return row


def accept(db: Session, user_id: uuid.UUID, *, keep_session: uuid.UUID) -> tuple[Grant, User]:
    row = _offered(db, user_id)
    # Held, so that nobody gives this account access to an organisation meanwhile.
    user = lock_user(db, user_id)
    _refuse_unfit(db, user)
    user.is_platform_admin = True
    row.accepted_at, row.expires_at = utcnow(), None
    db.flush()
    revoke_all_sessions(db, user.id, except_id=keep_session)
    _tell_change(db, user, "given")
    return row, user


def decline(db: Session, user_id: uuid.UUID) -> Grant:
    row = _offered(db, user_id)
    _close(row, GrantOutcome.DECLINED, user_id)
    return row


# --- no longer one -------------------------------------------------------------------------


def end(db: Session, actor: User, user_id: uuid.UUID, reason: str) -> tuple[Grant, User, int]:
    """The account stays; its sessions end."""
    refuse_last(db, user_id)
    user = db.get(User, user_id)
    if user is None or user.removed_at is not None:
        raise not_found()
    user = lock_user(db, user_id)
    if not user.is_platform_admin:
        raise _conflict("platform_admin.not_one")
    row = _ended_grant(db, user)
    row.end_reason = reason
    _close(row, GrantOutcome.ENDED, actor.id)
    user.is_platform_admin = False
    db.flush()
    sessions = revoke_all_sessions(db, user.id)
    _tell_change(db, user, "ended")
    return row, user, sessions


def _ended_grant(db: Session, user: User) -> Grant:
    row = db.scalar(select(Grant).where(Grant.user_id == user.id, Grant.outcome.is_(None)))
    if row is None:  # an account made without one (tests, development data)
        row = Grant(
            user_id=user.id,
            locale=user.locale,
            via=GrantVia.EARLIER.value,
            proposed_at=user.created_at,
            accepted_at=user.created_at,
        )
        db.add(row)
    return row


def person_removed(db: Session, user: User) -> None:
    """Sprint 19: whatever was open about this person is closed; no name is left."""
    now = utcnow()
    db.execute(
        update(Grant)
        .where(Grant.outcome.is_(None), or_(Grant.user_id == user.id, Grant.email == user.email))
        .values(outcome=GrantOutcome.ENDED.value, closed_at=now, email=None, full_name=None)
    )


def _tell_change(db: Session, user: User, change: str) -> None:
    active = db.scalars(
        select(User).where(
            User.is_platform_admin.is_(True), User.is_active.is_(True), User.id != user.id
        )
    )
    notifications.notify(
        db,
        list(active),
        NotificationKind.PLATFORM_ADMIN_CHANGED,
        dedupe_key=f"platform_admin_changed:{user.id}:{utcnow().isoformat()}",
        params={"change": change, "name": user.full_name},
        link=LINK,
        organization_id=None,
    )


def from_command_line(db: Session, user: User) -> None:
    now = utcnow()
    db.add(
        Grant(
            user_id=user.id,
            locale=user.locale,
            via=GrantVia.COMMAND_LINE.value,
            proposed_at=now,
            accepted_at=now,
        )
    )
    db.flush()
    _tell_change(db, user, "command_line")


def expire(db: Session) -> list[uuid.UUID]:
    """Those nobody decided or accepted in time."""
    rows = db.scalars(
        select(Grant)
        .where(Grant.outcome.is_(None), Grant.accepted_at.is_(None), Grant.expires_at <= utcnow())
        .with_for_update(skip_locked=True)
    ).all()
    for row in rows:
        _close(row, GrantOutcome.EXPIRED, None)
        record_event(
            db,
            action="platform_admin.expire",
            outcome="success",
            target_type="platform_admin_grant",
            target_id=row.id,
        )
    db.flush()
    return [r.id for r in rows]


# --- the messages, after the commit -------------------------------------------------------


def tell_offered(user: User, token: str | None) -> None:
    s, loc = get_settings(), normalize_locale(user.locale) or "ro"
    page = f"accept-invitation#token={token}" if token else "app/settings"
    notifications.notify_account(
        user,
        "platform_admin_offered",
        link=f"{s.app_base_url}/{loc}/{page}",
        new_account=token is not None,
        hours=s.invitation_token_hours,
        days=s.platform_admin_offer_days,
    )
