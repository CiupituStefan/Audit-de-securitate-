"""Server-side session lifecycle."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from fastapi import status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.accounts import MfaMethod
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.errors import AppError
from app.core.rbac import Permission, has_permission
from app.core.security import hash_token, new_token
from app.core.sso import AuthMethod, ConnectionStatus
from app.db.base import utcnow
from app.models import Membership, SsoConnection, SsoIdentity, User, UserSession


@dataclass
class IssuedSession:
    session: UserSession
    token: str
    csrf_token: str


def visible_memberships(user: User, record: UserSession | None) -> list[Membership]:
    """The memberships a session opens (Sprint 13).

    * signed in through an organisation's identity provider: that organisation only,
      because whoever administers the provider can sign in as any colleague;
    * signed in with a password: all, except the organisations that require SSO, which
      stay open to their own administrators (the way in when the provider fails);
    * no session (background check of a requester's rights): all.
    """
    if record is None:
        return list(user.memberships)
    if record.auth_method == AuthMethod.SSO:
        return [m for m in user.memberships if m.organization_id == record.sso_organization_id]
    return [
        m
        for m in user.memberships
        if not m.organization.sso_required or has_permission(m.role, Permission.SSO_MANAGE)
    ]


def issue_session(
    db: Session,
    user: User,
    ctx: RequestContext,
    *,
    mfa_verified: bool,
    mfa_method: MfaMethod | None = None,
    sso_organization_id: uuid.UUID | None = None,
) -> IssuedSession:
    settings = get_settings()
    # A removal under way is waited for (Sprint 19); after it the account is nobody's.
    with db.no_autoflush:
        gone = db.scalar(
            select(User.removed_at)
            .where(User.id == user.id)
            .with_for_update(read=True, key_share=True)
        )
    if gone is not None:
        raise AppError("auth.invalid_credentials", status.HTTP_401_UNAUTHORIZED)
    token, csrf = new_token(), new_token()
    now = utcnow()
    record = UserSession(
        user_id=user.id,
        token_hash=hash_token(token),
        csrf_token_hash=hash_token(csrf),
        mfa_verified=mfa_verified,
        mfa_method=mfa_method,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_absolute_timeout_hours),
        ip_address=ctx.ip_address,
        user_agent=ctx.user_agent,
        auth_method=AuthMethod.SSO if sso_organization_id else AuthMethod.PASSWORD,
        sso_organization_id=sso_organization_id,
    )
    db.add(record)
    db.flush()
    return IssuedSession(record, token, csrf)


def rotate_session(
    db: Session, current: UserSession, ctx: RequestContext, *, mfa_method: MfaMethod
) -> IssuedSession:
    """The second proof was given: the current session ends and a new one, which passed
    MFA, takes its place (prevents session fixation). The new
    one keeps the sign-in method and, for SSO, the limit to one organisation."""
    if current.sso_organization_id is not None:
        hold_sso_access(db, current.sso_organization_id, current.user_id)
    current.revoked_at = utcnow()
    user = db.get(User, current.user_id)
    assert user is not None
    issued = issue_session(
        db,
        user,
        ctx,
        mfa_verified=True,
        mfa_method=mfa_method,
        sso_organization_id=current.sso_organization_id,
    )
    # Preserve the absolute expiry of the original login.
    issued.session.expires_at = current.expires_at
    return issued


def hold_sso_access(db: Session, organization_id: uuid.UUID, user_id: uuid.UUID) -> None:
    """The connection is in use and the person still linked, both kept so until the
    transaction ends: disabling the connection or removing the link waits, and then
    closes the session created here as well. Lock order: connection, then identity."""
    connection = db.scalar(
        select(SsoConnection.id)
        .where(
            SsoConnection.organization_id == organization_id,
            SsoConnection.status == ConnectionStatus.ACTIVE,
        )
        .with_for_update(read=True)
    )
    identity = db.scalar(
        select(SsoIdentity.id)
        .where(
            SsoIdentity.organization_id == organization_id,
            SsoIdentity.user_id == user_id,
            SsoIdentity.removed_at.is_(None),
        )
        .with_for_update(read=True)
    )
    if connection is None or identity is None:
        raise AppError("auth.session_expired", status.HTTP_401_UNAUTHORIZED)


def revoke_sso_sessions(
    db: Session, organization_id: uuid.UUID, user_id: uuid.UUID | None = None
) -> int:
    stmt = (
        update(UserSession)
        .where(UserSession.sso_organization_id == organization_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    if user_id is not None:
        stmt = stmt.where(UserSession.user_id == user_id)
    return int(getattr(db.execute(stmt), "rowcount", 0) or 0)


def load_active_session(db: Session, token: str) -> UserSession | None:
    settings = get_settings()
    record = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if record is None or record.revoked_at is not None:
        return None
    now = utcnow()
    idle_limit = timedelta(minutes=settings.session_idle_timeout_minutes)
    if record.expires_at <= now or now - record.last_seen_at > idle_limit:
        record.revoked_at = now
        db.commit()
        return None
    # Throttle writes: only touch last_seen_at once per minute.
    if now - record.last_seen_at > timedelta(seconds=60):
        record.last_seen_at = now
        db.commit()
    return record


def revoke_all_sessions(db: Session, user_id: object, *, except_id: object | None = None) -> int:
    stmt = (
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    if except_id is not None:
        stmt = stmt.where(UserSession.id != except_id)
    result = db.execute(stmt)
    return int(getattr(result, "rowcount", 0) or 0)


def open_sessions(db: Session, user_id: uuid.UUID) -> list[UserSession]:
    """Sessions that would still be accepted, the most recently used first."""
    now = utcnow()
    idle_limit = timedelta(minutes=get_settings().session_idle_timeout_minutes)
    return list(
        db.scalars(
            select(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
                UserSession.last_seen_at >= now - idle_limit,
            )
            .order_by(UserSession.last_seen_at.desc(), UserSession.id)
        )
    )


def session_expires(record: UserSession) -> datetime:
    return record.expires_at
