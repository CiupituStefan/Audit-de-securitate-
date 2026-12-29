"""Differentiated rate limiting (Sprint 03).

Every class of operation has its own configurable budget, counted per user and per
client IP (the IP budget is larger to tolerate shared NAT). Limits are generous for
normal use and only stop automation/abuse. Exceeding one returns 429 with
``Retry-After`` and is written to the audit log.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum

from fastapi import Depends, Request, status

from app.api.deps import DB, UNSAFE_METHODS, Auth, AuthPartial, Ctx, CurrentAuth
from app.api.listing import reading_all
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.rate_limit import get_rate_limiter
from app.services.audit import record_event

IP_MULTIPLIER = 5


class Limit(StrEnum):
    WRITE = "write"  # create / modify business data
    UPLOAD = "upload"
    DOWNLOAD = "download"
    ADMIN = "admin"  # platform / organisation administration
    SENSITIVE = "sensitive"  # MFA enrolment, password change, DNS checks, rescans...
    RECOVERY = "recovery"  # password reset, invitation acceptance (unauthenticated)
    AGENT = "agent"  # agent API (per agent certificate + per gateway client IP)
    ENROLL = "enroll"  # agent enrolment (unauthenticated, per client IP)
    MFA_RESET = "mfa_reset"  # administrator resets another user's MFA (Sprint 06.4)
    WEBHOOK = "webhook"  # signed provider callbacks (email events), per client IP


def budget(limit: Limit) -> tuple[int, int]:
    """(requests, window seconds) for a category."""
    s = get_settings()
    return {
        Limit.WRITE: (s.rate_limit_write_per_minute, 60),
        Limit.UPLOAD: (s.rate_limit_upload_per_hour, 3600),
        Limit.DOWNLOAD: (s.rate_limit_download_per_minute, 60),
        Limit.ADMIN: (s.rate_limit_admin_per_minute, 60),
        Limit.SENSITIVE: (s.rate_limit_sensitive_per_minute, 60),
        Limit.RECOVERY: (s.rate_limit_recovery_per_hour, 3600),
        Limit.AGENT: (s.rate_limit_agent_per_minute, 60),
        Limit.ENROLL: (s.rate_limit_recovery_per_hour, 3600),
        Limit.MFA_RESET: (s.rate_limit_mfa_reset_per_hour, 3600),
        Limit.WEBHOOK: (s.rate_limit_webhook_per_minute, 60),
    }[limit]


def enforce(
    limit: Limit,
    db: DB,
    ctx: Ctx,
    *,
    subject: str | None,
    actor: Auth | None = None,
) -> None:
    if reading_all():
        return  # the data export reads the pages for a person who asked for it once
    count, window = budget(limit)
    limiter = get_rate_limiter()
    ok = True
    if subject is not None:
        ok = limiter.hit(f"{limit.value}:s:{subject}", count, window)
    if ctx.ip_address:
        ok = limiter.hit(f"{limit.value}:ip:{ctx.ip_address}", count * IP_MULTIPLIER, window) and ok
    if ok:
        return
    record_event(
        db,
        action="rate_limit.exceeded",
        outcome="denied",
        ctx=ctx,
        actor_user_id=actor.user.id if actor else None,
        actor_email=actor.user.email if actor else None,
        details={"category": limit.value},
        commit=True,
    )
    raise AppError(
        "rate_limit.exceeded",
        status.HTTP_429_TOO_MANY_REQUESTS,
        headers={"Retry-After": str(window)},
    )


def rate_limit(limit: Limit, *, unsafe_only: bool = False) -> Callable[..., None]:
    """Dependency for authenticated routes (user + IP budget)."""

    def _dep(request: Request, auth: CurrentAuth, db: DB, ctx: Ctx) -> None:
        if unsafe_only and request.method not in UNSAFE_METHODS:
            return
        enforce(limit, db, ctx, subject=str(auth.user.id), actor=auth)

    return _dep


def _sensitive_partial(auth: AuthPartial, db: DB, ctx: Ctx) -> None:
    """Sensitive budget for endpoints reachable before MFA is complete (enrolment)."""
    enforce(Limit.SENSITIVE, db, ctx, subject=str(auth.user.id), actor=auth)


WriteLimit = Depends(rate_limit(Limit.WRITE, unsafe_only=True))
AdminLimit = Depends(rate_limit(Limit.ADMIN))
UploadLimit = Depends(rate_limit(Limit.UPLOAD))
DownloadLimit = Depends(rate_limit(Limit.DOWNLOAD))
SensitiveLimit = Depends(rate_limit(Limit.SENSITIVE))
SensitivePartialLimit = Depends(_sensitive_partial)
MfaResetLimit = Depends(rate_limit(Limit.MFA_RESET))
