"""Platform administrators, by platform administrators (Sprint 21). The rules are in
``app/services/platform_admins.py``."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Response, status

from app.api.deps import DB, Ctx, PlatformAdmin
from app.api.ratelimit import AdminLimit, SensitiveLimit
from app.core.accounts import GrantOutcome, GrantVia
from app.core.config import get_settings
from app.models import PlatformAdminGrant, User
from app.schemas.account import (
    PlatformAdminEndIn,
    PlatformAdminIn,
    PlatformAdminOut,
    PlatformAdminPastOut,
    PlatformAdminProposalOut,
    PlatformAdminRefuseIn,
    PlatformAdminsOut,
)
from app.schemas.people import IdentityIn
from app.services import notifications, platform_admins, stepup
from app.services.audit import record_event
from app.services.audits import user_refs

router = APIRouter(
    prefix="/admin/platform-admins", tags=["platform administration"], dependencies=[AdminLimit]
)


def _record(
    db: DB,
    auth: PlatformAdmin,
    ctx: Ctx,
    action: str,
    row: PlatformAdminGrant,
    *,
    user: User | None = None,
    **details: object,
) -> None:
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        target_type="user" if user else "platform_admin_grant",
        target_id=user.id if user else row.id,
        details={k: v for k, v in details.items() if v is not None},
    )


def _confirm(db: DB, auth: PlatformAdmin, ctx: Ctx, body: IdentityIn, action: str) -> None:
    # All administrators are held before the person's own row: two of them who decide at the
    # same moment then wait for one another instead of each holding what the other needs.
    platform_admins.lock_active(db)
    stepup.confirm_identity(db, auth, ctx, password=body.password, code=body.code, action=action)


@router.get("", response_model=PlatformAdminsOut)
def list_platform_admins(auth: PlatformAdmin, db: DB) -> PlatformAdminsOut:
    have = platform_admins.administrators(db)
    proposals, past = platform_admins.proposals(db), platform_admins.ended(db)
    refs = user_refs(
        db,
        {
            i
            for g in [*proposals, *past, *[g for _, g in have if g]]
            for i in (
                g.user_id,
                g.proposed_by_user_id,
                g.decided_by_user_id,
                g.closed_by_user_id,
            )
        }
        | {u.id for u, _ in have},
    )

    def ref(i: uuid.UUID | None):  # type: ignore[no-untyped-def]
        return refs.get(i) if i else None

    def proposal(g: PlatformAdminGrant) -> PlatformAdminProposalOut:
        person = ref(g.user_id)
        mine = g.proposed_by_user_id == auth.user.id
        return PlatformAdminProposalOut(
            id=g.id,
            state=platform_admins.state(g),
            full_name=person.full_name if person else (g.full_name or ""),
            email=person.email if person else (g.email or ""),
            new_account=g.user_id is None,
            reason=g.reason,
            proposed_by=ref(g.proposed_by_user_id),
            proposed_at=g.proposed_at,
            approved_by=ref(g.decided_by_user_id),
            expires_at=g.expires_at,
            can_approve=g.decided_at is None and not mine,
            mine=mine,
        )

    return PlatformAdminsOut(
        administrators=[
            PlatformAdminOut(
                user=refs[u.id],
                email=u.email,
                is_active=u.is_active,
                is_me=u.id == auth.user.id,
                since=g.accepted_at if g and g.accepted_at else u.created_at,
                via=GrantVia(g.via) if g else GrantVia.EARLIER,
                proposed_by=ref(g.proposed_by_user_id) if g else None,
                approved_by=ref(g.decided_by_user_id) if g else None,
            )
            for u, g in have
        ],
        proposals=[proposal(g) for g in proposals],
        past=[
            PlatformAdminPastOut(
                id=g.id,
                full_name=person.full_name if (person := ref(g.user_id)) else None,
                outcome=GrantOutcome(g.outcome),
                since=g.accepted_at,
                closed_at=g.closed_at,
                closed_by=ref(g.closed_by_user_id),
                reason=g.end_reason,
            )
            for g in past
            if g.closed_at is not None and g.outcome is not None
        ],
        can_propose=any(u.is_active and u.id != auth.user.id for u, _ in have),
        offer_days=get_settings().platform_admin_offer_days,
    )


@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[SensitiveLimit])
def propose(body: PlatformAdminIn, auth: PlatformAdmin, db: DB, ctx: Ctx) -> Response:
    _confirm(db, auth, ctx, body, "platform_admin.propose")
    row = platform_admins.propose(
        db,
        auth.user,
        email=str(body.email),
        full_name=body.full_name,
        locale=body.locale,
        reason=body.reason,
    )
    _record(db, auth, ctx, "platform_admin.propose", row, reason=body.reason)
    db.commit()
    return Response(status_code=status.HTTP_201_CREATED)


@router.post(
    "/{grant_id}/approve", status_code=status.HTTP_204_NO_CONTENT, dependencies=[SensitiveLimit]
)
def approve(
    grant_id: uuid.UUID, body: IdentityIn, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> Response:
    _confirm(db, auth, ctx, body, "platform_admin.approve")
    row, user, token = platform_admins.approve(db, auth.user, grant_id)
    _record(db, auth, ctx, "platform_admin.approve", row, new_account=token is not None)
    db.commit()
    platform_admins.tell_offered(user, token)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{grant_id}/refuse", status_code=status.HTTP_204_NO_CONTENT)
def refuse(
    grant_id: uuid.UUID, body: PlatformAdminRefuseIn, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> Response:
    """Refused by another administrator, or taken back before the person accepted."""
    row = platform_admins.refuse(db, auth.user, grant_id, body.reason)
    refused = row.outcome == GrantOutcome.REFUSED
    _record(
        db,
        auth,
        ctx,
        "platform_admin.refuse" if refused else "platform_admin.withdraw",
        row,
        reason=body.reason,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/users/{user_id}/end", status_code=status.HTTP_204_NO_CONTENT, dependencies=[SensitiveLimit]
)
def end(
    user_id: uuid.UUID, body: PlatformAdminEndIn, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> Response:
    """The right is taken back, or given up by whoever has it."""
    _confirm(db, auth, ctx, body, "platform_admin.end")
    row, user, sessions = platform_admins.end(db, auth.user, user_id, body.reason)
    _record(
        db,
        auth,
        ctx,
        "platform_admin.end",
        row,
        user=user,
        reason=body.reason,
        own_wish=user.id == auth.user.id,
        sessions_revoked=sessions,
    )
    db.commit()
    notifications.notify_account(user, "platform_admin_ended")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
