"""Server-side session lifecycle."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.security import hash_token, new_token
from app.db.base import utcnow
from app.models import User, UserSession


@dataclass
class IssuedSession:
    session: UserSession
    token: str
    csrf_token: str


def issue_session(
    db: Session, user: User, ctx: RequestContext, *, mfa_verified: bool
) -> IssuedSession:
    settings = get_settings()
    token, csrf = new_token(), new_token()
    now = utcnow()
    record = UserSession(
        user_id=user.id,
        token_hash=hash_token(token),
        csrf_token_hash=hash_token(csrf),
        mfa_verified=mfa_verified,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_absolute_timeout_hours),
        ip_address=ctx.ip_address,
        user_agent=ctx.user_agent,
    )
    db.add(record)
    db.flush()
    return IssuedSession(record, token, csrf)


def rotate_session(
    db: Session, current: UserSession, ctx: RequestContext, *, mfa_verified: bool
) -> IssuedSession:
    """Revoke the current session and issue a new one (prevents session fixation)."""
    current.revoked_at = utcnow()
    user = db.get(User, current.user_id)
    assert user is not None
    issued = issue_session(db, user, ctx, mfa_verified=mfa_verified)
    # Preserve the absolute expiry of the original login.
    issued.session.expires_at = current.expires_at
    return issued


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


def session_expires(record: UserSession) -> datetime:
    return record.expires_at
