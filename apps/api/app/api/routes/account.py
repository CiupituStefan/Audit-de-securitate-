"""A person's own account when something about it changes (Sprint 21): the address, the
recovery codes, what the log says about it, and the offer to be a platform administrator.

What changes the account asks for the password and a new code. What concerns more than one
organisation is not open to a session made through a company's sign-in service."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Response, status

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import Limit, SensitiveLimit, WriteLimit, enforce
from app.api.routes.people import Myself
from app.core.accounts import FEW_CODES, EmailChangeOutcome
from app.core.errors import AppError, not_found
from app.core.security import hash_token
from app.models import EmailChange
from app.schemas.account import (
    AccountSecurityOut,
    EmailChangedOut,
    EmailChangeIn,
    EmailChangeOut,
    LinkIn,
    OfferOut,
    OwnEventOut,
    RecoveryCodesOut,
)
from app.schemas.people import IdentityIn
from app.services import email_change, own_account, platform_admins, recovery_codes, stepup
from app.services.audit import record_event
from app.services.notifications import notify_account

me_router = APIRouter(prefix="/users/me", tags=["own account"], dependencies=[WriteLimit])
link_router = APIRouter(prefix="/auth/email-change", tags=["auth"])


def _change_out(row: EmailChange | None) -> EmailChangeOut | None:
    return (
        EmailChangeOut(
            new_email=row.new_email, requested_at=row.requested_at, expires_at=row.expires_at
        )
        if row
        else None
    )


@me_router.get("/security", response_model=AccountSecurityOut)
def account_security(auth: CurrentAuth, db: DB) -> AccountSecurityOut:
    count, made = recovery_codes.left(db, auth.user.id)
    offer = platform_admins.offer(db, auth.user.id)
    return AccountSecurityOut(
        has_password=auth.user.password_hash is not None,
        recovery_codes_left=count,
        recovery_codes_made_at=made,
        recovery_codes_few=auth.user.mfa_enabled and count <= FEW_CODES,
        recovery_sign_in=stepup.fresh_recovery(auth.session),
        email_change=_change_out(email_change.pending(db, auth.user.id)),
        platform_admin_offer=OfferOut(offered_at=offer.decided_at, expires_at=offer.expires_at)
        if offer and offer.decided_at and offer.expires_at
        else None,
    )


@me_router.get("/security/events", response_model=list[OwnEventOut])
def own_events(
    auth: CurrentAuth,
    db: DB,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    before_id: Annotated[int | None, Query(ge=1)] = None,
) -> list[OwnEventOut]:
    return own_account.events(db, auth.user.id, limit, before_id)


# --- the address ---------------------------------------------------------------------------


@me_router.post(
    "/email-change",
    response_model=EmailChangeOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[SensitiveLimit],
)
def ask_for_new_address(body: EmailChangeIn, auth: Myself, db: DB, ctx: Ctx) -> EmailChangeOut:
    """The answer is the same whether or not the address belongs to somebody."""
    # Each request writes to two mailboxes, one of them maybe a stranger's.
    enforce(Limit.RECOVERY, db, ctx, subject=f"email-change:{auth.user.id}", actor=auth)
    stepup.confirm_identity(
        db, auth, ctx, password=body.password, code=body.code, action="person.email_change"
    )
    asked = email_change.ask(db, auth.user, str(body.email))
    record_event(
        db,
        action="user.email_change_request",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        target_type="user",
        target_id=auth.user.id,
    )
    db.commit()
    email_change.tell_asked(auth.user, asked)
    out = _change_out(asked.row)
    assert out is not None
    return out


@me_router.delete("/email-change", status_code=status.HTTP_204_NO_CONTENT)
def withdraw_new_address(auth: Myself, db: DB, ctx: Ctx) -> Response:
    if not email_change.withdraw(db, auth.user.id):
        db.commit()
        raise not_found()
    record_event(
        db,
        action="user.email_change_withdraw",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        target_type="user",
        target_id=auth.user.id,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@link_router.post("/confirm", response_model=EmailChangedOut)
def confirm_new_address(body: LinkIn, db: DB, ctx: Ctx) -> EmailChangedOut:
    """From the link sent to the new address. Needs no session: whoever asked proved who
    they are, and the link proves the mailbox. Afterwards everybody signs in again."""
    enforce(Limit.RECOVERY, db, ctx, subject=f"token:{hash_token(body.token)[:24]}")
    found = email_change.confirm(db, body.token)
    if found is None or found[0].outcome != EmailChangeOutcome.DONE:
        record_event(
            db,
            action="user.email_change_request",
            outcome="failure",
            ctx=ctx,
            actor_user_id=found[1].id if found else None,
            actor_email=found[1].email if found else None,
            details={"reason": "taken" if found else "invalid_token"},
            commit=True,
        )
        if found is None:
            raise AppError("auth.token_invalid", status.HTTP_400_BAD_REQUEST)
        raise AppError("email_change.taken", status.HTTP_409_CONFLICT)
    row, user = found
    record_event(
        db,
        action="user.email_change",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        target_type="user",
        target_id=user.id,
        details={"from": row.old_email, "to": row.new_email},
    )
    db.commit()
    email_change.tell_done(user, row)
    return EmailChangedOut(email=user.email)


@link_router.post("/stop", status_code=status.HTTP_204_NO_CONTENT)
def stop_new_address(body: LinkIn, db: DB, ctx: Ctx) -> Response:
    """From the link sent to the old address."""
    enforce(Limit.RECOVERY, db, ctx, subject=f"token:{hash_token(body.token)[:24]}")
    found = email_change.stop(db, body.token)
    record_event(
        db,
        action="user.email_change_stop",
        outcome="success" if found else "failure",
        ctx=ctx,
        actor_user_id=found[1].id if found else None,
        actor_email=found[1].email if found else None,
        details={"sessions_revoked": found[2]} if found else {"reason": "invalid_token"},
    )
    db.commit()
    if found is None:
        raise AppError("auth.token_invalid", status.HTTP_400_BAD_REQUEST)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- recovery codes ------------------------------------------------------------------------


@me_router.post("/recovery-codes", response_model=RecoveryCodesOut, dependencies=[SensitiveLimit])
def new_recovery_codes(
    body: IdentityIn, auth: CurrentAuth, response: Response, db: DB, ctx: Ctx
) -> RecoveryCodesOut:
    stepup.confirm_identity(
        db, auth, ctx, password=body.password, code=body.code, action="person.recovery_codes"
    )
    codes = recovery_codes.renew(db, auth.user.id)
    record_event(
        db,
        action="auth.recovery_codes_renew",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
    )
    db.commit()
    notify_account(auth.user, "recovery_codes_renewed")
    response.headers["Cache-Control"] = "no-store"
    return RecoveryCodesOut(recovery_codes=codes)


# --- the offer to be a platform administrator ----------------------------------------------


@me_router.post(
    "/platform-admin/accept",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[SensitiveLimit],
)
def accept_platform_admin(body: IdentityIn, auth: Myself, db: DB, ctx: Ctx) -> Response:
    if platform_admins.offer(db, auth.user.id) is None:
        raise not_found()
    stepup.confirm_identity(
        db, auth, ctx, password=body.password, code=body.code, action="platform_admin.accept"
    )
    row, _user = platform_admins.accept(db, auth.user.id, keep_session=auth.session.id)
    _record_offer(db, auth, ctx, "platform_admin.accept", row.id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@me_router.post("/platform-admin/decline", status_code=status.HTTP_204_NO_CONTENT)
def decline_platform_admin(auth: Myself, db: DB, ctx: Ctx) -> Response:
    row = platform_admins.decline(db, auth.user.id)
    _record_offer(db, auth, ctx, "platform_admin.decline", row.id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def _record_offer(db: DB, auth: Myself, ctx: Ctx, action: str, grant_id: uuid.UUID) -> None:
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        target_type="platform_admin_grant",
        target_id=grant_id,
    )
