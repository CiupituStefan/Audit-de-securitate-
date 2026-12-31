"""Passkeys and security keys (Sprint 22): one's own, and signing in with them."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Response, status

from app.api.deps import DB, AuthPartial, Ctx, CurrentAuth
from app.api.ratelimit import SensitiveLimit, SensitivePartialLimit, WriteLimit
from app.api.routes.auth import (
    second_proof_given,
    session_out,
    set_session_cookies,
)
from app.core.accounts import KEYS_MAX, KEYS_WITHOUT_CODES, KeyPurpose, MfaMethod
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.errors import AppError
from app.core.rate_limit import get_rate_limiter
from app.db.base import utcnow
from app.models import User
from app.schemas.auth import SessionOut
from app.schemas.people import IdentityIn, RecoveringIn
from app.schemas.user_keys import KeyAnswerIn, KeyNameIn, KeyOptionsOut, KeyOut, KeysOut, NewKeyIn
from app.services import account_protection, stepup, user_keys
from app.services.audit import record_event
from app.services.notifications import notify_account
from app.services.sessions import issue_session, revoke_all_sessions
from app.services.sso.flow import note_recovery_sign_in
from app.services.users import lock_user

me_router = APIRouter(prefix="/users/me/keys", tags=["own account"], dependencies=[WriteLimit])
auth_router = APIRouter(prefix="/auth", tags=["auth"])


def _record(
    db: DB,
    ctx: RequestContext,
    user: User | None,
    action: str,
    outcome: Literal["success", "failure", "denied"] = "success",
    **details: object,
) -> None:
    record_event(
        db,
        action=action,
        outcome=outcome,
        ctx=ctx,
        actor_user_id=user.id if user else None,
        actor_email=user.email if user else None,
        details=details or None,
    )


def _out(db: DB, user: User) -> KeysOut:
    keys = user_keys.of(db, user.id)
    return KeysOut(
        keys=[KeyOut.model_validate(k) for k in keys],
        codes_off=user.codes_off_at is not None,
        can_add=len(keys) < KEYS_MAX,
        can_turn_codes_off=user.codes_off_at is None and len(keys) >= KEYS_WITHOUT_CODES,
        can_remove=user_keys.may_remove(user, len(keys)),
    )


# --- one's own -----------------------------------------------------------------------------


@me_router.get("", response_model=KeysOut)
def my_keys(auth: CurrentAuth, db: DB) -> KeysOut:
    return _out(db, auth.user)


@me_router.post("/confirm", response_model=KeyOptionsOut, dependencies=[SensitiveLimit])
def confirm_with_key(auth: CurrentAuth, db: DB) -> KeyOptionsOut:
    """What a key has to sign to take the place of the code wherever one is asked for."""
    options = user_keys.ask(db, KeyPurpose.CONFIRM, auth.session)
    db.commit()
    return KeyOptionsOut(options=options)


@me_router.post("/new", response_model=KeyOptionsOut, dependencies=[SensitiveLimit])
def begin_new_key(body: RecoveringIn, auth: CurrentAuth, db: DB, ctx: Ctx) -> KeyOptionsOut:
    """The identity is confirmed here; the options are good for a few minutes, once, in this
    session."""
    user = stepup.confirm_identity(db, auth, ctx, body, action="person.key_add")
    options = user_keys.ask_new(db, user, auth.session)
    db.commit()
    return KeyOptionsOut(options=options)


@me_router.post(
    "", response_model=KeysOut, status_code=status.HTTP_201_CREATED, dependencies=[SensitiveLimit]
)
def add_key(body: NewKeyIn, auth: CurrentAuth, db: DB, ctx: Ctx) -> KeysOut:
    user = lock_user(db, auth.user.id)
    try:
        key = user_keys.add(db, user, auth.session, body)
    except user_keys.KeyRefusedError as exc:
        _record(db, ctx, user, "auth.key_added", "failure", reason=exc.reason)
        db.commit()
        raise AppError("auth.key_invalid", status.HTTP_400_BAD_REQUEST) from exc
    _record(db, ctx, user, "auth.key_added")
    out = _out(db, user)
    db.commit()
    notify_account(user, "key_added", key=key.name)
    return out


@me_router.patch("/{key_id}", response_model=KeysOut)
def rename_key(key_id: uuid.UUID, body: KeyNameIn, auth: CurrentAuth, db: DB) -> KeysOut:
    user_keys.one(db, auth.user.id, key_id).name = body.name
    db.flush()
    out = _out(db, auth.user)
    db.commit()
    return out


@me_router.post("/{key_id}/remove", response_model=KeysOut, dependencies=[SensitiveLimit])
def remove_key(
    key_id: uuid.UUID, body: RecoveringIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> KeysOut:
    """Perhaps it was stolen: every other session ends."""
    name = user_keys.one(db, auth.user.id, key_id).name
    user = stepup.confirm_identity(db, auth, ctx, body, action="person.key_remove")
    user_keys.remove(db, user, key_id)
    revoked = revoke_all_sessions(db, user.id, except_id=auth.session.id)
    _record(db, ctx, user, "auth.key_removed", other_sessions_revoked=revoked)
    out = _out(db, user)
    db.commit()
    notify_account(user, "key_removed", key=name)
    return out


@me_router.post("/codes-off", response_model=KeysOut, dependencies=[SensitiveLimit])
def turn_codes_off(body: IdentityIn, auth: CurrentAuth, db: DB, ctx: Ctx) -> KeysOut:
    """From now on a false page has nothing to ask for. Asked with a key, so that whoever
    turns codes off has one at hand that works."""
    if body.key is None:
        raise AppError("keys.with_a_key", status.HTTP_400_BAD_REQUEST)
    user = stepup.confirm_identity(db, auth, ctx, body, action="person.codes_off")
    user_keys.turn_codes_off(db, user)
    _record(db, ctx, user, "auth.codes_off")
    out = _out(db, user)
    db.commit()
    notify_account(user, "codes_off")
    return out


@me_router.post("/codes-on", response_model=KeysOut, dependencies=[SensitiveLimit])
def turn_codes_on(body: RecoveringIn, auth: CurrentAuth, db: DB, ctx: Ctx) -> KeysOut:
    user = stepup.confirm_identity(db, auth, ctx, body, action="person.codes_on")
    if user.codes_off_at is None:
        raise AppError("keys.codes_not_off", status.HTTP_409_CONFLICT)
    user.codes_off_at = None
    _record(db, ctx, user, "auth.codes_on")
    out = _out(db, user)
    db.commit()
    notify_account(user, "codes_on")
    return out


# --- after the password or the company account ---------------------------------------------


@auth_router.post(
    "/mfa/key/options", response_model=KeyOptionsOut, dependencies=[SensitivePartialLimit]
)
def second_proof_options(auth: AuthPartial, db: DB) -> KeyOptionsOut:
    options = user_keys.ask(db, KeyPurpose.SECOND, auth.session)
    db.commit()
    return KeyOptionsOut(options=options)


@auth_router.post("/mfa/key", response_model=SessionOut, dependencies=[SensitivePartialLimit])
def second_proof(
    body: KeyAnswerIn, auth: AuthPartial, response: Response, db: DB, ctx: Ctx
) -> SessionOut:
    user = lock_user(db, auth.user.id)
    try:
        user_keys.answered(db, user.id, body, KeyPurpose.SECOND, auth.session)
    except user_keys.KeyRefusedError as exc:
        _record(db, ctx, user, "auth.mfa_verify", "failure", method="key", reason=exc.reason)
        stepup.key_refused(db, user, ctx, exc)
        raise AppError("auth.key_invalid", status.HTTP_401_UNAUTHORIZED) from exc
    issued = second_proof_given(db, auth, user, ctx, MfaMethod.KEY)
    db.commit()
    set_session_cookies(response, issued)
    return session_out(db, user, issued)


# --- without a password --------------------------------------------------------------------


def _anonymous_limit(db: DB, ctx: Ctx) -> None:
    """With the attempts to sign in with a password from the same address."""
    if get_rate_limiter().hit(
        f"login:ip:{ctx.ip_address}", get_settings().login_ip_rate_limit_per_minute, 60
    ):
        return
    _record(db, ctx, None, "auth.key_sign_in", "denied", reason="rate_limited")
    db.commit()
    raise AppError(
        "rate_limit.exceeded", status.HTTP_429_TOO_MANY_REQUESTS, headers={"Retry-After": "60"}
    )


@auth_router.post("/key/options", response_model=KeyOptionsOut)
def sign_in_options(db: DB, ctx: Ctx) -> KeyOptionsOut:
    """Names no account and no key: the person's device knows which it has."""
    _anonymous_limit(db, ctx)
    options = user_keys.ask(db, KeyPurpose.ALONE)
    db.commit()
    return KeyOptionsOut(options=options)


@auth_router.post("/key", response_model=SessionOut)
def sign_in_with_key(body: KeyAnswerIn, response: Response, db: DB, ctx: Ctx) -> SessionOut:
    """A key that checked the person proves both what they have and who they are. Every
    refusal is the same for whoever asks; the log says which it was."""
    _anonymous_limit(db, ctx)
    user: User | None = None
    try:
        user = lock_user(db, user_keys.owner(db, body))
        user_keys.answered(db, user.id, body, KeyPurpose.ALONE)
        now = utcnow()
        if user.removed_at is not None or not user.is_active:
            raise user_keys.KeyRefusedError("disabled", user.id)
        if user.locked_until and user.locked_until > now:
            raise user_keys.KeyRefusedError("locked", user.id)
        if not user.mfa_enabled:
            raise user_keys.KeyRefusedError("no_authenticator", user.id)
    except user_keys.KeyRefusedError as exc:
        _record(db, ctx, user, "auth.key_sign_in", "failure", reason=exc.reason)
        if user is None:
            db.commit()
        else:
            stepup.key_refused(db, user, ctx, exc)
        raise AppError("auth.key_invalid", status.HTTP_401_UNAUTHORIZED) from exc
    user.last_login_at = now
    issued = issue_session(db, user, ctx, mfa_verified=True, mfa_method=MfaMethod.PASSKEY)
    account_protection.remember_source(user.id, ctx.ip_address)
    # Like a password it opens all the person's organisations but those that ask for the
    # company account.
    note_recovery_sign_in(db, user, ctx)
    _record(db, ctx, user, "auth.key_sign_in")
    db.commit()
    set_session_cookies(response, issued)
    return session_out(db, user, issued)
