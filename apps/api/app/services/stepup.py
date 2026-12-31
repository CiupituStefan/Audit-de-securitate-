"""Confirming again who is at the keyboard, inside a signed-in session (Sprint 18).

For an action that a borrowed or stolen session must not be enough for: the password, when
the account has one, and a new code from the authenticator or an answer of one of the
person's keys (Sprint 22). Recovery codes are for getting
back in and are not accepted here; for what somebody does who lost the device, the sign-in
with one counts for a while instead (``after_recovery``). Wrong answers count exactly as at
sign-in, and five in a row end the session (Sprint 22, R133).
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import NoReturn

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Auth
from app.core import crypto, mfa
from app.core.accounts import RECOVERY_MINUTES, KeyPurpose, MfaMethod
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.errors import AppError
from app.core.rate_limit import get_rate_limiter
from app.core.security import verify_password
from app.db.base import utcnow
from app.models import User, UserSession
from app.schemas.people import IdentityIn, RecoveringIn
from app.services import account_protection, user_keys
from app.services.audit import record_event
from app.services.notifications import notify_account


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


def still_open(db: Session, auth: Auth) -> None:
    """With the person's row locked: of many guesses sent at once, those that waited while
    the session ended are not even looked at."""
    ended = db.scalar(select(UserSession.revoked_at).where(UserSession.id == auth.session.id))
    if ended is not None:
        raise AppError("auth.session_expired", status.HTTP_401_UNAUTHORIZED)


def wrong_password(db: Session, user: User, ctx: RequestContext) -> None:
    account_protection.register_login_failure(
        db,
        user,
        ctx,
        known_source=account_protection.is_known_source(user.id, ctx.ip_address),
    )


def refuse(db: Session, auth: Auth, user: User, ctx: RequestContext, code: str) -> NoReturn:
    """After a wrong answer was recorded: commits, and ends the session if it was one too
    many."""
    ended = account_protection.wrong_in_session(db, user, auth.session, ctx)
    db.commit()
    if ended:
        notify_account(user, "session_ended")
        raise AppError("auth.session_ended", status.HTTP_401_UNAUTHORIZED)
    raise AppError(code, status.HTTP_400_BAD_REQUEST)


def key_refused(
    db: Session, user: User, ctx: RequestContext, refused: user_keys.KeyRefusedError
) -> None:
    """Commits what was recorded. Nothing can be guessed here, so it does not count as a
    wrong answer; but a key that counts backwards was perhaps copied, and that is told."""
    if refused.reason == "counter":
        record_event(
            db,
            action="auth.key_copied",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
        )
    db.commit()
    if refused.reason == "counter":
        notify_account(user, "key_copied")


def fresh_recovery(session: UserSession) -> bool:
    return (
        session.mfa_method == MfaMethod.RECOVERY_CODE
        and utcnow() - session.created_at <= timedelta(minutes=RECOVERY_MINUTES)
    )


def confirm_identity(
    db: Session,
    auth: Auth,
    ctx: RequestContext,
    proof: IdentityIn,
    *,
    action: str,
    organization_id: uuid.UUID | None = None,
) -> User:
    """Raises unless the person proves it again. On success the code is spent, with the
    caller's transaction. Returns the person, whose row stays locked.

    ``organization_id``: the organisation the action is for. It alone sees the event; what
    a person confirms for their own account no organisation sees (R115).

    With ``RecoveringIn`` and neither code nor key, a sign-in with a recovery code a short
    while ago is enough: the device that would give the code is what was lost."""
    # The budget of codes. A password is guessed at most five times (below), and a key cannot
    # be guessed at all: it counts with the other sensitive actions of the person.
    if proof.code and not get_rate_limiter().hit(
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
    still_open(db, auth)
    if user.password_hash and not verify_password(proof.password or "", user.password_hash):
        _refuse(db, user, ctx, action, "password", organization_id)
        wrong_password(db, user, ctx)
        refuse(db, auth, user, ctx, "auth.current_password_invalid")
    if proof.key is not None:
        try:
            user_keys.answered(db, user.id, proof.key, KeyPurpose.CONFIRM, auth.session)
        except user_keys.KeyRefusedError as exc:
            _refuse(db, user, ctx, action, "key", organization_id)
            key_refused(db, user, ctx, exc)
            raise AppError("auth.key_invalid", status.HTTP_400_BAD_REQUEST) from exc
    elif proof.code is None:
        if not (isinstance(proof, RecoveringIn) and fresh_recovery(auth.session)):
            db.rollback()
            raise AppError("auth.code_needed", status.HTTP_400_BAD_REQUEST)
    elif user.codes_off_at is not None:
        db.rollback()
        raise AppError("auth.codes_off", status.HTTP_400_BAD_REQUEST)
    else:
        step = mfa.verify_totp(
            crypto.decrypt(user.mfa_secret_encrypted), proof.code, user.mfa_last_used_step
        )
        if step is None:
            _refuse(db, user, ctx, action, "code", organization_id)
            account_protection.register_mfa_failure(db, user, ctx)
            refuse(db, auth, user, ctx, "auth.mfa_invalid_code")
        user.mfa_last_used_step = step
    auth.session.wrong_answers = 0
    record_event(
        db,
        action="auth.identity_confirm",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        organization_id=organization_id,
        details={"for": action, "method": "key" if proof.key else "code" if proof.code else "none"},
    )
    return user
