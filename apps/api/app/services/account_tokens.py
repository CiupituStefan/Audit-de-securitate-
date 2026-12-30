"""Single-use account tokens: password reset and invitations (Sprint 03).

Only the SHA-256 of a token is stored; tokens expire (reset: 30 min, invitation: 72 h)
and are consumed on first use. Issuing a new token of the same purpose invalidates the
previous unused ones. Links put the token in the URL *fragment* so it never reaches
server or proxy access logs.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.audit_domain import TokenPurpose
from app.core.config import get_settings
from app.core.i18n import normalize_locale, t
from app.core.security import hash_token, new_token
from app.db.base import utcnow
from app.models import User, UserToken
from app.services.notifications import _enqueue_email


def issue(
    db: Session,
    user: User,
    purpose: TokenPurpose,
    *,
    organization_id: uuid.UUID | None = None,
    created_by: uuid.UUID | None = None,
) -> str:
    s = get_settings()
    now = utcnow()
    db.execute(
        update(UserToken)
        .where(
            UserToken.user_id == user.id,
            UserToken.purpose == purpose.value,
            UserToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
    lifetime = (
        timedelta(minutes=s.password_reset_token_minutes)
        if purpose == TokenPurpose.PASSWORD_RESET
        else timedelta(hours=s.invitation_token_hours)
    )
    token = new_token()
    db.add(
        UserToken(
            user_id=user.id,
            purpose=purpose.value,
            token_hash=hash_token(token),
            organization_id=organization_id,
            created_by_user_id=created_by,
            expires_at=now + lifetime,
        )
    )
    db.flush()
    return token


def hold_unused(db: Session, user_id: uuid.UUID) -> None:
    """Whoever is using one of these links now is waited for. Before the account's own row
    is locked: a link that is used locks in the same order."""
    db.execute(
        select(UserToken.id)
        .where(UserToken.user_id == user_id, UserToken.used_at.is_(None))
        .order_by(UserToken.id)
        .with_for_update()
    )


def void_unused(db: Session, user_id: uuid.UUID) -> int:
    """No link sent before works any more (R123): the password was just changed, perhaps
    because somebody else reads that mailbox."""
    result = db.execute(
        update(UserToken)
        .where(UserToken.user_id == user_id, UserToken.used_at.is_(None))
        .values(used_at=utcnow())
    )
    return int(getattr(result, "rowcount", 0) or 0)


def consume(db: Session, token: str, purpose: TokenPurpose) -> UserToken | None:
    """Return the token row and mark it used, or None if unknown/used/expired."""
    owner = db.scalar(select(UserToken.user_id).where(UserToken.token_hash == hash_token(token)))
    if owner is not None:
        hold_unused(db, owner)
    row = db.scalar(
        select(UserToken)
        .where(UserToken.token_hash == hash_token(token), UserToken.purpose == purpose.value)
        .with_for_update()
    )
    if row is None or row.used_at is not None or row.expires_at <= utcnow():
        return None
    row.used_at = utcnow()
    return row


def pending_invitation_user_ids(db: Session, user_ids: list[uuid.UUID]) -> set[uuid.UUID]:
    if not user_ids:
        return set()
    return set(
        db.scalars(
            select(UserToken.user_id).where(
                UserToken.user_id.in_(user_ids),
                UserToken.purpose == TokenPurpose.INVITATION.value,
                UserToken.used_at.is_(None),
                UserToken.expires_at > utcnow(),
            )
        )
    )


def _link(user: User, page: str, token: str) -> str:
    loc = normalize_locale(user.locale) or "ro"
    return f"{get_settings().app_base_url}/{loc}/{page}#token={token}"


def send_password_reset(user: User, token: str) -> None:
    loc = normalize_locale(user.locale) or "ro"
    minutes = get_settings().password_reset_token_minutes
    body = "\n\n".join(
        [
            t("email.greeting", loc, name=user.full_name),
            t("email.password_reset.body", loc, minutes=minutes),
            _link(user, "reset-password", token),
            t("email.password_reset.ignore", loc),
        ]
    )
    _enqueue_email(
        user.email, t("email.password_reset.subject", loc), body + "\n", template="password_reset"
    )


def send_invitation(user: User, organization_name: str, token: str | None) -> None:
    loc = normalize_locale(user.locale) or "ro"
    parts = [
        t("email.greeting", loc, name=user.full_name),
        t("email.invitation.body", loc, organization=organization_name),
    ]
    if token is not None:
        hours = get_settings().invitation_token_hours
        parts += [t("email.invitation.set_password", loc, hours=hours)]
        parts += [_link(user, "accept-invitation", token)]
    else:
        parts += [f"{get_settings().app_base_url}/{loc}/login"]
    _enqueue_email(
        user.email,
        t("email.invitation.subject", loc),
        "\n\n".join(parts) + "\n",
        template="invitation",
    )
