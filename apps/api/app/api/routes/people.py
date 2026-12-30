"""What is held about a person, and removing one from the platform (Sprint 19).

Three doors: the person (``/users/me/personal-data``), an administrator of an organisation
of theirs (``/organizations/{org_id}/people``, ``person_data:manage``) and the platform
administrators (``/admin/people``). An organisation's administrator sees only what concerns
that organisation, and never that the person belongs somewhere else. Asking, preparing,
approving and downloading need the password and a new authenticator code.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Annotated, Any

from fastapi import APIRouter, Depends, status
from fastapi.responses import StreamingResponse
from sqlalchemy import case, select
from sqlalchemy.orm import Session

from app.api.deps import (
    DB,
    Auth,
    Ctx,
    CurrentAuth,
    PlatformAdmin,
    TenantContext,
    require_permission,
)
from app.api.ratelimit import AdminLimit, DownloadLimit, SensitiveLimit, WriteLimit
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.errors import AppError, not_found
from app.core.personal_data import OPEN_REMOVAL, RemovalEventKind, RemovalStatus
from app.core.rbac import Permission
from app.core.sso import AuthMethod
from app.db.base import utcnow
from app.models import Membership, Organization, PersonRemoval, PersonRemovalEvent, User
from app.schemas.people import (
    AdminRemovalOut,
    FoundOut,
    IdentityIn,
    MyDataOut,
    OrgRemovalOut,
    PeopleSearchIn,
    PeopleSearchOut,
    PersonPlacesOut,
    PlaceOut,
    RemovalEventOut,
    RemovalIn,
    RemovalOut,
    RemovalRefuseIn,
    RemovalsOut,
    StandingOut,
)
from app.services import audits as audit_svc
from app.services import notifications, stepup
from app.services.audit import record_event
from app.services.people import own_copy, places, removal, search

me_router = APIRouter(
    prefix="/users/me/personal-data", tags=["personal data"], dependencies=[WriteLimit]
)
org_router = APIRouter(
    prefix="/organizations/{org_id}/people", tags=["personal data"], dependencies=[WriteLimit]
)
admin_router = APIRouter(
    prefix="/admin/people", tags=["administration", "personal data"], dependencies=[AdminLimit]
)

PersonData = Annotated[TenantContext, Depends(require_permission(Permission.PERSON_DATA_MANAGE))]
SHOWN = 100


def _record(
    db: Session,
    auth: Auth,
    ctx: RequestContext,
    action: str,
    row: PersonRemoval | None = None,
    organization_id: uuid.UUID | None = None,
    **details: Any,
) -> None:
    """The log names the request, not the person: it stays when the name goes."""
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        organization_id=organization_id,
        target_type="person_removal" if row else None,
        target_id=row.id if row else None,
        details=details,
    )


def _cancellable(row: PersonRemoval) -> bool:
    return row.status in {s.value for s in OPEN_REMOVAL}


def _basic(row: PersonRemoval) -> dict[str, Any]:
    return {
        "id": row.id,
        "status": RemovalStatus(row.status),
        "requested_at": row.requested_at,
        "execute_after": row.execute_after,
        "ended_at": row.ended_at,
        "can_cancel": _cancellable(row),
    }


def _latest(db: Session, user_id: uuid.UUID) -> RemovalOut | None:
    row = db.scalar(
        select(PersonRemoval)
        .where(PersonRemoval.user_id == user_id)
        .order_by(PersonRemoval.requested_at.desc(), PersonRemoval.id)
        .limit(1)
    )
    return RemovalOut(**_basic(row)) if row else None


def _standing(found: list[removal.Standing]) -> list[StandingOut]:
    return [
        StandingOut(
            blocker=s.blocker,
            organization=audit_svc.org_ref(s.organization) if s.organization else None,
            count=s.count,
        )
        for s in found
    ]


def _tell(user: User, row: PersonRemoval, template: str) -> None:
    """To the person, whoever acted; after the commit."""
    notifications.notify_removal(
        user, template, day=row.execute_after or utcnow(), refused=row.status == "REFUSED"
    )


# --- the person ----------------------------------------------------------------------------


def _myself(auth: CurrentAuth) -> Auth:
    """Whoever runs a company's sign-in service can sign in as a colleague: such a session
    opens one organisation, and everything about the person is more than that."""
    if auth.session.auth_method == AuthMethod.SSO:
        raise AppError("person.password_session", status.HTTP_403_FORBIDDEN)
    return auth


Myself = Annotated[Auth, Depends(_myself)]


@me_router.get("", response_model=MyDataOut, dependencies=[SensitiveLimit])
def my_data(auth: Myself, db: DB) -> MyDataOut:
    return MyDataOut(
        places=[PlaceOut.model_validate(p, from_attributes=True) for p in places.of(db, auth.user)],
        removal=_latest(db, auth.user.id),
        standing=_standing(removal.standing(db, auth.user)),
        wait_days=get_settings().person_removal_wait_days,
    )


@me_router.post("/copy", dependencies=[SensitiveLimit, DownloadLimit])
def my_copy(body: IdentityIn, auth: Myself, db: DB, ctx: Ctx) -> StreamingResponse:
    stepup.confirm_identity(
        db, auth, ctx, password=body.password, code=body.code, action="person.copy"
    )
    _record(db, auth, ctx, "person.copy")
    db.commit()
    data = own_copy.build(db, auth.user)

    def chunks() -> Iterator[bytes]:
        with data:
            while chunk := data.read(65536):
                yield chunk

    return StreamingResponse(
        chunks(),
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="my-data.zip"',
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@me_router.post(
    "/removal",
    response_model=RemovalOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[SensitiveLimit],
)
def ask_for_mine(body: RemovalIn, auth: Myself, db: DB, ctx: Ctx) -> RemovalOut:
    stepup.confirm_identity(
        db, auth, ctx, password=body.password, code=body.code, action="person.removal"
    )
    row = removal.request(db, auth.user, auth.user, body.reason)
    _record(db, auth, ctx, "person.removal_request", row, by="person")
    db.commit()
    _tell(auth.user, row, "person_removal_requested")
    return RemovalOut(**_basic(row))


@me_router.post("/removal/cancel", response_model=RemovalOut)
def cancel_mine(auth: Myself, db: DB, ctx: Ctx) -> RemovalOut:
    return _cancel_open(db, auth, ctx, auth.user.id)


def _cancel_open(
    db: Session,
    auth: Auth,
    ctx: RequestContext,
    user_id: uuid.UUID,
    organization_id: uuid.UUID | None = None,
) -> RemovalOut:
    found = removal.open_for(db, user_id)
    if found is None or (organization_id is not None and found.organization_id != organization_id):
        raise not_found()
    row, user = removal.load(db, found.id)
    removal.cancel(db, row, auth.user)
    _record(db, auth, ctx, "person.removal_cancel", row, organization_id)
    db.commit()
    _tell(user, row, "person_removal_stopped")
    return RemovalOut(**_basic(row))


# --- an administrator of an organisation ---------------------------------------------------


def _member(db: Session, tenant: TenantContext, user_id: uuid.UUID) -> User:
    user = db.scalar(
        select(User)
        .join(Membership, Membership.user_id == User.id)
        .where(
            Membership.organization_id == tenant.organization.id,
            User.id == user_id,
            User.removed_at.is_(None),
        )
    )
    if user is None:
        raise not_found()
    return user


# A search is a POST: the name stays out of addresses, and so out of every access log.
@org_router.post("/search", response_model=PeopleSearchOut, dependencies=[SensitiveLimit])
def search_in_organization(
    body: PeopleSearchIn, tenant: PersonData, db: DB, ctx: Ctx
) -> PeopleSearchOut:
    return _search(db, tenant.auth, ctx, body.q, tenant.organization)


def _search(
    db: Session, auth: Auth, ctx: RequestContext, q: str, org: Organization | None
) -> PeopleSearchOut:
    words = " ".join(q.split())
    if len(words) < search.MIN_LENGTH:
        raise AppError("validation.invalid_value", status.HTTP_422_UNPROCESSABLE_CONTENT)
    items, more = search.find(db, words, org=org)
    # That somebody searched is recorded; for whom is not, or the log would keep the name.
    _record(db, auth, ctx, "person.search", None, org.id if org else None, found=len(items))
    db.commit()
    return PeopleSearchOut(
        items=[FoundOut.model_validate(i, from_attributes=True) for i in items], more=more
    )


@org_router.get("/{user_id}/removal", response_model=OrgRemovalOut)
def member_removal(user_id: uuid.UUID, tenant: PersonData, db: DB) -> OrgRemovalOut:
    user = _member(db, tenant, user_id)
    row = db.scalar(
        select(PersonRemoval)
        .where(
            PersonRemoval.user_id == user.id,
            PersonRemoval.organization_id == tenant.organization.id,
        )
        .order_by(PersonRemoval.requested_at.desc(), PersonRemoval.id)
        .limit(1)
    )
    return OrgRemovalOut(
        removal=RemovalOut(**_basic(row)) if row else None,
        standing=_standing(removal.standing(db, user, only_org=tenant.organization.id)),
    )


@org_router.post(
    "/{user_id}/removal",
    response_model=RemovalOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[SensitiveLimit],
)
def ask_for_member(
    user_id: uuid.UUID, body: RemovalIn, tenant: PersonData, db: DB, ctx: Ctx
) -> RemovalOut:
    user = _member(db, tenant, user_id)
    if user.id == tenant.auth.user.id:
        raise AppError("membership.self_change", status.HTTP_403_FORBIDDEN)
    org_id = tenant.organization.id
    stepup.confirm_identity(
        db,
        tenant.auth,
        ctx,
        password=body.password,
        code=body.code,
        action="person.removal",
        organization_id=org_id,
    )
    row = removal.request(db, user, tenant.auth.user, body.reason, organization_id=org_id)
    _record(db, tenant.auth, ctx, "person.removal_request", row, org_id, by="organization")
    db.commit()
    _tell(user, row, "person_removal_requested")
    return RemovalOut(**_basic(row))


@org_router.post("/{user_id}/removal/cancel", response_model=RemovalOut)
def cancel_for_member(user_id: uuid.UUID, tenant: PersonData, db: DB, ctx: Ctx) -> RemovalOut:
    _member(db, tenant, user_id)
    return _cancel_open(db, tenant.auth, ctx, user_id, tenant.organization.id)


# --- platform administrators ---------------------------------------------------------------


def _full(db: Session, rows: list[PersonRemoval]) -> list[AdminRemovalOut]:
    events: dict[uuid.UUID, list[PersonRemovalEvent]] = {}
    for e in db.scalars(
        select(PersonRemovalEvent)
        .where(PersonRemovalEvent.removal_id.in_([r.id for r in rows]))
        .order_by(PersonRemovalEvent.occurred_at, PersonRemovalEvent.id)
    ):
        events.setdefault(e.removal_id, []).append(e)
    ids = [
        u
        for r in rows
        for u in (r.user_id, r.requested_by_user_id, r.prepared_by_user_id, r.approved_by_user_id)
    ] + [e.actor_user_id for some in events.values() for e in some]
    refs = audit_svc.user_refs(db, ids)
    orgs = {
        o.id: audit_svc.org_ref(o)
        for o in db.scalars(
            select(Organization).where(
                Organization.id.in_([r.organization_id for r in rows if r.organization_id])
            )
        )
    }

    def ref(user_id: uuid.UUID | None) -> Any:
        return refs.get(user_id) if user_id else None

    out = []
    for r in rows:
        user = db.get(User, r.user_id)
        assert user is not None
        out.append(
            AdminRemovalOut(
                **_basic(r),
                user=refs[r.user_id],
                code=r.code,
                reason=r.reason,
                requested_by=ref(r.requested_by_user_id),
                organization=orgs.get(r.organization_id) if r.organization_id else None,
                prepared_by=ref(r.prepared_by_user_id),
                approved_by=ref(r.approved_by_user_id),
                decision_note=r.decision_note,
                standing=_standing(removal.standing(db, user)) if _cancellable(r) else [],
                result=r.result,
                events=[
                    RemovalEventOut(
                        kind=RemovalEventKind(e.kind),
                        occurred_at=e.occurred_at,
                        actor=ref(e.actor_user_id),
                    )
                    for e in events.get(r.id, [])
                ],
            )
        )
    return out


@admin_router.get("/removals", response_model=RemovalsOut)
def removals(auth: PlatformAdmin, db: DB) -> RemovalsOut:
    del auth
    waiting = case((PersonRemoval.status.in_(OPEN_REMOVAL), 0), else_=1)
    rows = list(
        db.scalars(
            select(PersonRemoval)
            .order_by(waiting, PersonRemoval.requested_at.desc(), PersonRemoval.id)
            .limit(SHOWN)
        )
    )
    return RemovalsOut(
        items=_full(db, rows),
        administrators=len(removal.active_platform_admins(db, uuid.UUID(int=0))),
        wait_days=get_settings().person_removal_wait_days,
    )


@admin_router.post("/search", response_model=PeopleSearchOut, dependencies=[SensitiveLimit])
def search_everywhere(
    body: PeopleSearchIn, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> PeopleSearchOut:
    return _search(db, auth, ctx, body.q, None)


@admin_router.get("/users/{user_id}/places", response_model=PersonPlacesOut)
def person_places(user_id: uuid.UUID, auth: PlatformAdmin, db: DB) -> PersonPlacesOut:
    del auth
    user = db.get(User, user_id)
    if user is None or user.removed_at is not None:
        raise not_found()
    return PersonPlacesOut(
        user=audit_svc.user_refs(db, [user.id])[user.id],
        places=[PlaceOut.model_validate(p, from_attributes=True) for p in places.of(db, user)],
    )


@admin_router.post(
    "/users/{user_id}/removal",
    response_model=AdminRemovalOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[SensitiveLimit],
)
def ask_as_platform(
    user_id: uuid.UUID, body: RemovalIn, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> AdminRemovalOut:
    """A request that came another way, by letter for instance."""
    user = db.get(User, user_id)
    if user is None or user.removed_at is not None:
        raise not_found()
    if user.id == auth.user.id:
        raise AppError("admin.self_change", status.HTTP_403_FORBIDDEN)
    stepup.confirm_identity(
        db, auth, ctx, password=body.password, code=body.code, action="person.removal"
    )
    row = removal.request(db, user, auth.user, body.reason)
    _record(db, auth, ctx, "person.removal_request", row, by="platform")
    db.commit()
    _tell(user, row, "person_removal_requested")
    return _full(db, [row])[0]


@admin_router.post(
    "/removals/{removal_id}/prepare",
    response_model=AdminRemovalOut,
    dependencies=[SensitiveLimit],
)
def prepare(
    removal_id: uuid.UUID, body: IdentityIn, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> AdminRemovalOut:
    stepup.confirm_identity(
        db, auth, ctx, password=body.password, code=body.code, action="person.removal_prepare"
    )
    row, user = removal.load(db, removal_id)
    removal.prepare(db, row, user, auth.user)
    _record(db, auth, ctx, "person.removal_prepare", row)
    db.commit()
    return _full(db, [row])[0]


@admin_router.post(
    "/removals/{removal_id}/approve",
    response_model=AdminRemovalOut,
    dependencies=[SensitiveLimit],
)
def approve(
    removal_id: uuid.UUID, body: IdentityIn, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> AdminRemovalOut:
    stepup.confirm_identity(
        db, auth, ctx, password=body.password, code=body.code, action="person.removal_approve"
    )
    row, user = removal.load(db, removal_id)
    removal.approve(db, row, user, auth.user)
    _record(db, auth, ctx, "person.removal_approve", row)
    db.commit()
    _tell(user, row, "person_removal_scheduled")
    return _full(db, [row])[0]


@admin_router.post("/removals/{removal_id}/refuse", response_model=AdminRemovalOut)
def refuse(
    removal_id: uuid.UUID, body: RemovalRefuseIn, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> AdminRemovalOut:
    row, user = removal.load(db, removal_id)
    removal.refuse(db, row, user, auth.user, body.note)
    _record(db, auth, ctx, "person.removal_refuse", row)
    db.commit()
    _tell(user, row, "person_removal_stopped")
    return _full(db, [row])[0]


@admin_router.post("/removals/{removal_id}/cancel", response_model=AdminRemovalOut)
def cancel(removal_id: uuid.UUID, auth: PlatformAdmin, db: DB, ctx: Ctx) -> AdminRemovalOut:
    row, user = removal.load(db, removal_id)
    removal.cancel(db, row, auth.user)
    _record(db, auth, ctx, "person.removal_cancel", row)
    db.commit()
    _tell(user, row, "person_removal_stopped")
    return _full(db, [row])[0]
