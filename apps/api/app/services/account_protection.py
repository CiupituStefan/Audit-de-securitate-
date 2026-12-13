"""Account lockout with progressive backoff (Sprint 06.4, R35).

A lockout is reached by too many wrong passwords (``max_failed_logins``) or too many
wrong MFA codes in an hour (``mfa_max_failures_per_hour``). Each lockout within 24 h
doubles the previous one, up to ``lockout_max_minutes``. While locked, the login answers
exactly like a wrong password (no account enumeration); the owner is told by a security
e-mail, which is the only place the lockout is disclosed."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.rate_limit import get_rate_limiter
from app.db.base import utcnow
from app.models import User
from app.services.audit import record_event
from app.services.sessions import revoke_all_sessions

LOCKOUT_COUNTER_WINDOW = 86400


def lockout_minutes_for(lockouts_in_24h: int) -> int:
    """15, 30, 60, ... minutes (default settings), capped."""
    s = get_settings()
    n = max(lockouts_in_24h, 1)
    return int(min(s.lockout_minutes * 2 ** (n - 1), s.lockout_max_minutes))


def lock_account(db: Session, user: User, ctx: RequestContext, *, reason: str) -> int:
    """Lock ``user`` (caller commits). Returns the lockout duration in minutes."""
    from app.services import notifications  # local: notifications imports models widely

    count = get_rate_limiter().incr(f"lockouts:{user.id}", LOCKOUT_COUNTER_WINDOW)
    minutes = lockout_minutes_for(count)
    now = utcnow()
    user.locked_until = now + timedelta(minutes=minutes)
    user.failed_login_count = 0
    revoked = revoke_all_sessions(db, user.id)
    record_event(
        db,
        action="auth.account_locked",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        details={
            "reason": reason,
            "minutes": minutes,
            "lockouts_24h": count,
            "sessions_revoked": revoked,
        },
    )
    notifications.notify_account_locked(user, minutes=minutes)
    return minutes


def register_mfa_failure(db: Session, user: User, ctx: RequestContext) -> bool:
    """Count a wrong MFA code; lock the account when the hourly cap is reached.
    Returns ``True`` if the account was locked."""
    s = get_settings()
    failures = get_rate_limiter().incr(f"mfa_fail:{user.id}", 3600)
    if failures < s.mfa_max_failures_per_hour:
        return False
    lock_account(db, user, ctx, reason="mfa_failures")
    return True
