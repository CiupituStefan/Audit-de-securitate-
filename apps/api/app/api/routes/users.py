from __future__ import annotations

import uuid

from fastapi import APIRouter, Response, status
from sqlalchemy import select

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import WriteLimit
from app.api.routes.auth import user_out
from app.core.accounts import MfaMethod
from app.core.errors import AppError, not_found
from app.db.base import utcnow
from app.models import Organization, SsoIdentity
from app.schemas.auth import UserOut, UserUpdateRequest
from app.schemas.sso import MyIdentityOut, MySessionOut, RevokedOut
from app.services.audit import record_event
from app.services.sessions import open_sessions, revoke_all_sessions
from app.services.sso import identities
from app.services.users import lock_user

router = APIRouter(prefix="/users", tags=["users"], dependencies=[WriteLimit])


@router.get("/me", response_model=UserOut)
def get_me(auth: CurrentAuth) -> UserOut:
    return user_out(auth.user, auth.memberships)


@router.patch("/me", response_model=UserOut)
def update_me(body: UserUpdateRequest, auth: CurrentAuth, db: DB, ctx: Ctx) -> UserOut:
    user = lock_user(db, auth.user.id)
    changes = {k: v for k, v in body.model_dump(exclude_none=True).items() if getattr(user, k) != v}
    before = user.full_name
    for field, value in changes.items():
        setattr(user, field, value)
    if "full_name" in changes:
        record_event(
            db,
            action="user.name_change",
            outcome="success",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
            target_type="user",
            target_id=user.id,
            details={"from": before, "to": user.full_name},
        )
    if changes.keys() - {"full_name"}:
        record_event(
            db,
            action="user.profile_update",
            outcome="success",
            ctx=ctx,
            actor_user_id=auth.user.id,
            actor_email=auth.user.email,
            target_type="user",
            target_id=auth.user.id,
            details={"fields": sorted(changes.keys() - {"full_name"})},
        )
    db.commit()
    return user_out(user, auth.memberships)


# ---------------------------------------------------------------------------
# Open sessions and linked company accounts (Sprint 13)
# ---------------------------------------------------------------------------


@router.get("/me/sessions", response_model=list[MySessionOut])
def my_sessions(auth: CurrentAuth, db: DB) -> list[MySessionOut]:
    names = {m.organization_id: m.organization.name for m in auth.memberships}
    return [
        MySessionOut(
            id=s.id,
            current=s.id == auth.session.id,
            auth_method=s.auth_method,
            mfa_method=MfaMethod(s.mfa_method) if s.mfa_method else None,
            organization_name=names.get(s.sso_organization_id) if s.sso_organization_id else None,
            created_at=s.created_at,
            last_seen_at=s.last_seen_at,
            expires_at=s.expires_at,
            ip_address=s.ip_address,
            user_agent=s.user_agent,
        )
        for s in open_sessions(db, auth.user.id)
    ]


def _log_closed(db: DB, auth: CurrentAuth, ctx: Ctx, count: int) -> None:
    record_event(
        db,
        action="auth.sessions_closed",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        details={"closed": count},
    )


@router.delete("/me/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
def close_session(session_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx) -> Response:
    row = next((s for s in open_sessions(db, auth.user.id) if s.id == session_id), None)
    if row is None:
        raise not_found()
    if row.id == auth.session.id:
        raise AppError("session.current", status.HTTP_409_CONFLICT)
    row.revoked_at = utcnow()
    _log_closed(db, auth, ctx, 1)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/me/sessions/close-others", response_model=RevokedOut)
def close_other_sessions(auth: CurrentAuth, db: DB, ctx: Ctx) -> RevokedOut:
    closed = revoke_all_sessions(db, auth.user.id, except_id=auth.session.id)
    _log_closed(db, auth, ctx, closed)
    db.commit()
    return RevokedOut(revoked=closed)


@router.get("/me/identities", response_model=list[MyIdentityOut])
def my_identities(auth: CurrentAuth, db: DB) -> list[MyIdentityOut]:
    """Company accounts linked to this account. An SSO session sees only its own
    organisation's; a password session sees all, also where SSO is required."""
    stmt = (
        select(SsoIdentity, Organization.name)
        .join(Organization, Organization.id == SsoIdentity.organization_id)
        .where(SsoIdentity.user_id == auth.user.id, SsoIdentity.removed_at.is_(None))
        .order_by(Organization.name)
    )
    if auth.session.sso_organization_id is not None:
        stmt = stmt.where(SsoIdentity.organization_id == auth.session.sso_organization_id)
    return [
        MyIdentityOut(
            id=i.id,
            organization_name=name,
            company_email=i.email,
            linked_at=i.linked_at,
            last_login_at=i.last_login_at,
        )
        for i, name in db.execute(stmt).all()
    ]


@router.delete("/me/identities/{identity_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_my_identity(identity_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx) -> Response:
    row, closed = identities.remove(
        db,
        identity_id,
        auth.user,
        user_id=auth.user.id,
        organization_id=auth.session.sso_organization_id,
    )
    record_event(
        db,
        action="sso.identity_remove",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        organization_id=row.organization_id,
        target_type="user",
        target_id=auth.user.id,
        details={"sessions_closed": closed},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
