"""Changing the address of an account (Sprint 21).

Asked with the password and a code; nothing changes until the link sent to the **new**
address is opened. The **old** address is told at once and its link stops the change: it is
the only place where the owner of a stolen session can be warned.

Whoever asks is never told that an address belongs to somebody: the answer is the same, and
the owner of that address gets a message instead of a link. Only whoever opens the link, and
so reads that mailbox, learns that it is in use.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from fastapi import status
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import InstrumentedAttribute, Session

from app.core.accounts import EmailChangeOutcome
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.i18n import normalize_locale
from app.core.security import hash_token, new_token
from app.db.base import utcnow
from app.models import EmailChange, User
from app.services import account_tokens, notifications
from app.services.sessions import revoke_all_sessions
from app.services.users import get_user_by_email, lock_user, normalize_email


@dataclass(frozen=True)
class Asked:
    row: EmailChange
    confirm: str
    stop: str
    owner: notifications.Mailbox | None  # whose the new address already is


def pending(db: Session, user_id: uuid.UUID) -> EmailChange | None:
    return db.scalar(
        select(EmailChange).where(
            EmailChange.user_id == user_id,
            EmailChange.outcome.is_(None),
            EmailChange.expires_at > utcnow(),
        )
    )


def _close(row: EmailChange, outcome: EmailChangeOutcome) -> None:
    row.outcome, row.closed_at = outcome.value, utcnow()


def _close_open(db: Session, user_id: uuid.UUID, outcome: EmailChangeOutcome) -> bool:
    """With the account locked."""
    row = db.scalar(
        select(EmailChange).where(EmailChange.user_id == user_id, EmailChange.outcome.is_(None))
    )
    if row is None:
        return False
    late = row.expires_at <= utcnow()
    _close(row, EmailChangeOutcome.EXPIRED if late else outcome)
    db.flush()
    return not late


def ask(db: Session, user: User, address: str) -> Asked:
    """The account is locked by the confirmation of the identity."""
    new = normalize_email(address)
    if new == user.email:
        raise AppError("email_change.same", status.HTTP_422_UNPROCESSABLE_CONTENT)
    _close_open(db, user.id, EmailChangeOutcome.REPLACED)
    confirm, stop = new_token(), new_token()
    row = EmailChange(
        user_id=user.id,
        old_email=user.email,
        new_email=new,
        confirm_hash=hash_token(confirm),
        stop_hash=hash_token(stop),
        expires_at=utcnow() + timedelta(hours=get_settings().email_change_hours),
    )
    db.add(row)
    db.flush()
    other = get_user_by_email(db, new)
    return Asked(
        row,
        confirm,
        stop,
        notifications.Mailbox(other.email, other.full_name, other.locale) if other else None,
    )


def withdraw(db: Session, user_id: uuid.UUID) -> bool:
    lock_user(db, user_id)
    return _close_open(db, user_id, EmailChangeOutcome.WITHDRAWN)


def end_waiting(db: Session, user_id: uuid.UUID) -> bool:
    """With the account locked. The password or the authenticator changed, perhaps because
    somebody else had them: what they asked for ends too, link included."""
    return _close_open(db, user_id, EmailChangeOutcome.WITHDRAWN)


def _open(
    db: Session, column: InstrumentedAttribute[str], token: str
) -> tuple[EmailChange, User] | None:
    """The request a link belongs to, with the account locked, if it still waits."""
    wanted = column == hash_token(token)
    user_id = db.scalar(select(EmailChange.user_id).where(wanted))
    if user_id is None:
        return None
    account_tokens.hold_unused(db, user_id)
    user = lock_user(db, user_id)
    row = db.scalar(
        select(EmailChange)
        .where(wanted)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or row.outcome is not None or row.expires_at <= utcnow():
        return None
    if not user.is_active or user.email != row.old_email:
        return None
    return row, user


def confirm(db: Session, token: str) -> tuple[EmailChange, User] | None:
    """The new address is proven. Taken by somebody meanwhile: the outcome says so."""
    found = _open(db, EmailChange.confirm_hash, token)
    if found is None:
        return None
    row, user = found
    try:
        with db.begin_nested():
            user.email = row.new_email
            db.flush()
    except IntegrityError:
        db.refresh(user)
        _close(row, EmailChangeOutcome.TAKEN)
        return row, user
    _close(row, EmailChangeOutcome.DONE)
    account_tokens.void_unused(db, user.id)  # they were sent to the old address
    revoke_all_sessions(db, user.id)
    return row, user


def stop(db: Session, token: str) -> tuple[EmailChange, User, int] | None:
    """From the old address: somebody else may be signed in, so every session ends."""
    found = _open(db, EmailChange.stop_hash, token)
    if found is None:
        return None
    row, user = found
    _close(row, EmailChangeOutcome.STOPPED)
    return row, user, revoke_all_sessions(db, user.id)


def purge(db: Session, before: datetime) -> int:
    now = utcnow()
    db.execute(
        update(EmailChange)
        .where(EmailChange.outcome.is_(None), EmailChange.expires_at <= now)
        .values(outcome=EmailChangeOutcome.EXPIRED.value, closed_at=now)
    )
    gone = db.execute(delete(EmailChange).where(EmailChange.closed_at < before))
    return int(getattr(gone, "rowcount", 0) or 0)


# --- the messages, after the commit -------------------------------------------------------


def _link(locale: str, page: str, token: str) -> str:
    loc = normalize_locale(locale) or "ro"
    return f"{get_settings().app_base_url}/{loc}/{page}#token={token}"


def tell_asked(user: User, asked: Asked) -> None:
    hours = get_settings().email_change_hours
    notifications.notify_account(
        user,
        "email_change_requested",
        address=asked.row.new_email,
        link=_link(user.locale, "stop-email-change", asked.stop),
        hours=hours,
    )
    if asked.owner is not None:
        notifications.notify_account(asked.owner, "email_change_taken")
        return
    notifications.notify_account(
        notifications.Mailbox(asked.row.new_email, user.full_name, user.locale),
        "email_change_confirm",
        link=_link(user.locale, "confirm-email", asked.confirm),
        hours=hours,
    )


def tell_done(user: User, row: EmailChange) -> None:
    notifications.notify_account(
        notifications.Mailbox(row.old_email, user.full_name, user.locale),
        "email_changed",
        address=row.new_email,
    )
