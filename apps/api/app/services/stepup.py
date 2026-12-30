"""Confirming again who is at the keyboard, inside a signed-in session (Sprint 18).

For an action that a borrowed or stolen session must not be enough for: the password, when
the account has one, and a new code from the authenticator. Recovery codes are for getting
back in and are not accepted here. Wrong answers count exactly as at sign-in.
"""

from __future__ import annotations

import uuid

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Auth
from app.core import crypto, mfa
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.errors import AppError
from app.core.rate_limit import get_rate_limiter
from app.core.security import verify_password
from app.models import User
from app.services import account_protection
from app.services.audit import record_event


def _refuse(
    db: Session,
    user: User,
    ctx: RequestContext,
    action: str,
    reason: str,
    organization_id: uuid.UUID | None,
) -> None:
    record_event(
        db,
        action="auth.identity_confirm",
        outcome="failure",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        organization_id=organization_id,
        details={"for": action, "reason": reason},
    )


def confirm_identity(
    db: Session,
    auth: Auth,
    ctx: RequestContext,
    *,
    password: str | None,
    code: str,
    action: str,
    organization_id: uuid.UUID | None = None,
) -> None:
    """Raises unless the person proves it again. On success the code is spent, with the
    caller's transaction.

    ``organization_id``: the organisation the action is for. It alone sees the event; what
    a person confirms for their own account no organisation sees (R115)."""
    if not get_rate_limiter().hit(
        f"mfa:{auth.user.id}", get_settings().mfa_rate_limit_per_minute, 60
    ):
        raise AppError(
            "rate_limit.exceeded", status.HTTP_429_TOO_MANY_REQUESTS, headers={"Retry-After": "60"}
        )
    # Locked, so that one code cannot confirm two requests made at once. Only against
    # other changes: a plain FOR UPDATE would also stop whoever writes a notification to
    # this person, and two administrators asking at once would wait for each other.
    user = db.scalar(
        select(User)
        .where(User.id == auth.user.id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    assert user is not None
    if not user.mfa_enabled or not user.mfa_secret_encrypted:
        raise AppError("auth.mfa_enrollment_required", status.HTTP_403_FORBIDDEN)
    if user.password_hash and not verify_password(password or "", user.password_hash):
        _refuse(db, user, ctx, action, "password", organization_id)
        account_protection.register_login_failure(
            db,
            user,
            ctx,
            known_source=account_protection.is_known_source(user.id, ctx.ip_address),
        )
        db.commit()
        raise AppError("auth.current_password_invalid", status.HTTP_400_BAD_REQUEST)
    step = mfa.verify_totp(crypto.decrypt(user.mfa_secret_encrypted), code, user.mfa_last_used_step)
    if step is None:
        _refuse(db, user, ctx, action, "code", organization_id)
        account_protection.register_mfa_failure(db, user, ctx)
        db.commit()
        raise AppError("auth.mfa_invalid_code", status.HTTP_400_BAD_REQUEST)
    user.mfa_last_used_step = step
    record_event(
        db,
        action="auth.identity_confirm",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        organization_id=organization_id,
        details={"for": action},
    )
