"""Sign-in protection with progressive backoff (Sprint 06.4, R35; Sprint 06.5, R42).

Wrong passwords block the *source* (account + client network address, IPv6 per /64):
after ``max_failed_logins`` failures that source is refused for 15, 30, 60 ... minutes
(``lockout_max_minutes`` cap), while the owner can still sign in from anywhere else.
An attacker who knows someone's address therefore cannot lock them out (R42), and the
attacker's own source is still stopped (brute force).

Failures from many sources (distributed guessing, more than
``login_distributed_threshold`` an hour) switch the account into *attack mode* for
``login_attack_mode_minutes``: only its *known sources* (where the user completed a
sign-in with MFA, or a password reset by e-mail, in the last ``login_known_source_days``)
are accepted; the security team is alerted (log + audit event) and the owner e-mailed.

The account itself is locked (sessions revoked) only by too many wrong MFA codes in an
hour (``mfa_max_failures_per_hour``): whoever sends them already has the password.

Every refusal answers exactly like a wrong password (no account enumeration); the owner
is told by a security e-mail, the security team by the audit log and the alerts."""

from __future__ import annotations

import ipaddress
import logging
import uuid
from datetime import timedelta

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.accounts import WRONG_ANSWERS
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.rate_limit import get_rate_limiter
from app.db.base import utcnow
from app.models import User, UserSession
from app.services.audit import record_event
from app.services.sessions import revoke_all_sessions

LOCKOUT_COUNTER_WINDOW = 86400
FAILURE_WINDOW = 3600

logger = logging.getLogger("cyberaudit.security")


def source_of(ip: str | None) -> str:
    """The unit a block applies to: an IPv4 address, or an IPv6 /64 (one subscriber
    line usually owns a whole /64; per address, rotating inside it would be free)."""
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return "unknown"
    if addr.version == 6:
        mapped = addr.ipv4_mapped
        if mapped is not None:
            return str(mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def is_known_source(user_id: uuid.UUID, ip: str | None) -> bool:
    return get_rate_limiter().has_flag(f"known_src:{user_id}:{source_of(ip)}")


def remember_source(user_id: uuid.UUID, ip: str | None) -> None:
    """After a complete sign-in (MFA verified) or a password reset by e-mail."""
    src = source_of(ip)
    if src != "unknown":
        days = get_settings().login_known_source_days
        get_rate_limiter().set_flag(f"known_src:{user_id}:{src}", days * 86400)


def source_blocked(user_id: uuid.UUID, ip: str | None) -> bool:
    return get_rate_limiter().has_flag(f"src_lock:{user_id}:{source_of(ip)}")


def under_attack(user_id: uuid.UUID) -> bool:
    return get_rate_limiter().has_flag(f"attack:{user_id}")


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


def register_login_failure(
    db: Session, user: User, ctx: RequestContext, *, known_source: bool
) -> None:
    """Count a wrong password (or a refused attempt in attack mode) for the source and
    for the account (caller commits)."""
    s = get_settings()
    limiter = get_rate_limiter()
    src = source_of(ctx.ip_address)
    per_source = limiter.incr(f"login_fail:{user.id}:{src}", FAILURE_WINDOW)
    if per_source % s.max_failed_logins == 0:
        _block_source(db, user, ctx, src, known_source=known_source)
    per_account = limiter.incr(f"login_fail_acct:{user.id}", FAILURE_WINDOW)
    if per_account >= s.login_distributed_threshold:
        _attack_mode(db, user, ctx, per_account)


def _block_source(
    db: Session, user: User, ctx: RequestContext, src: str, *, known_source: bool
) -> None:
    from app.services import notifications  # local: notifications imports models widely

    limiter = get_rate_limiter()
    count = limiter.incr(f"src_lockouts:{user.id}:{src}", LOCKOUT_COUNTER_WINDOW)
    minutes = lockout_minutes_for(count)
    limiter.set_flag(f"src_lock:{user.id}:{src}", minutes * 60)
    record_event(
        db,
        action="auth.source_locked",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"minutes": minutes, "source_locks_24h": count, "known_source": known_source},
    )
    logger.warning(
        "login source blocked after repeated wrong passwords",
        extra={"user_id": str(user.id), "minutes": minutes, "source_locks_24h": count},
    )
    # One e-mail per account and day, not one per attacking address.
    if limiter.incr(f"src_lock_mail:{user.id}", LOCKOUT_COUNTER_WINDOW) == 1:
        notifications.notify_login_source_blocked(user, minutes=minutes)


def _attack_mode(db: Session, user: User, ctx: RequestContext, failures: int) -> None:
    from app.services import notifications

    s = get_settings()
    limiter = get_rate_limiter()
    started = not limiter.has_flag(f"attack:{user.id}")
    # Extended while the failures continue.
    limiter.set_flag(f"attack:{user.id}", s.login_attack_mode_minutes * 60)
    if not started:
        return
    record_event(
        db,
        action="auth.distributed_attack_detected",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"failures_1h": failures, "minutes": s.login_attack_mode_minutes},
    )
    logger.warning(
        "distributed login attack detected: account in attack mode",
        extra={"user_id": str(user.id), "failures_1h": failures},
    )
    notifications.notify_login_attack_detected(user, minutes=s.login_attack_mode_minutes)


def wrong_in_session(db: Session, user: User, session: UserSession, ctx: RequestContext) -> bool:
    """A wrong password or code was given inside a session that is open: whoever goes on
    guessing there loses it (R133). ``True``: it ended. The caller commits, and then tells
    the person (``notify_account(user, "session_ended")``)."""
    count = db.scalar(
        update(UserSession)
        .where(UserSession.id == session.id)
        .values(wrong_answers=UserSession.wrong_answers + 1)
        .returning(UserSession.wrong_answers)
    )
    if (count or 0) < WRONG_ANSWERS:
        return False
    session.revoked_at = utcnow()
    record_event(
        db,
        action="auth.session_ended",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"reason": "wrong_answers"},
    )
    return True


def register_mfa_failure(db: Session, user: User, ctx: RequestContext) -> bool:
    """Count a wrong MFA code; lock the account when the hourly cap is reached.
    Returns ``True`` if the account was locked."""
    s = get_settings()
    failures = get_rate_limiter().incr(f"mfa_fail:{user.id}", 3600)
    if failures < s.mfa_max_failures_per_hour:
        return False
    lock_account(db, user, ctx, reason="mfa_failures")
    return True
