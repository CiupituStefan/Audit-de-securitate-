"""Data retention, legal hold and controlled disposal (Sprint 12, R64).

Organisation-level endpoints. Provider: its administrators only (a platform
administrator without a membership has no say over a tenant's data). Client: its
administrator reads what applies to the organisation. Non-members get 404.
"""

from __future__ import annotations

import uuid
from collections import Counter
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, Tenant, TenantContext
from app.api.listing import cap
from app.api.ratelimit import WriteLimit
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.core.i18n import normalize_locale
from app.core.rbac import OrganizationKind, Permission, has_permission
from app.core.retention import (
    PERIOD_MAX,
    PERIODS,
    HoldStatus,
    ItemStatus,
    ListStatus,
    PolicyStatus,
    RetentionClass,
    hold_label,
    list_label,
)
from app.db.base import utcnow
from app.models import (
    Audit,
    DisposalItem,
    DisposalList,
    LegalHold,
    Organization,
    RetentionPolicy,
)
from app.schemas.audits import UserRef
from app.schemas.operations import HistoryOut
from app.schemas.retention import (
    AuditChoice,
    ClientHoldOut,
    ClientListOut,
    ClientPolicyOut,
    ClientRetentionOut,
    DueCount,
    HoldCreate,
    HoldOut,
    ItemOut,
    ItemsIn,
    ListDetail,
    ListSummary,
    PeriodRule,
    PolicyIn,
    PolicyOut,
    PolicyUpdate,
    RetentionOverview,
    UpcomingOut,
    VersionedAction,
)
from app.services import audits as svc
from app.services.audit import record_event
from app.services.retention import disposal, eligibility, holds, policies, record, views
from app.services.retention.common import history

router = APIRouter(
    prefix="/organizations/{org_id}/retention", tags=["retention"], dependencies=[WriteLimit]
)

UPCOMING_LIMIT = 200
RECORD_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


def _guard(kind: OrganizationKind, permission: Permission) -> Any:
    """Members only: 404 where the organisation is not of this kind, 403 (recorded)
    without the right. A platform administrator needs a membership as well."""

    def dep(tenant: Tenant, db: DB, ctx: Ctx) -> TenantContext:
        if tenant.organization.kind != kind:
            raise not_found()
        if tenant.role is None or not has_permission(tenant.role, permission):
            record_event(
                db,
                action="authz.denied",
                outcome="denied",
                ctx=ctx,
                actor_user_id=tenant.auth.user.id,
                actor_email=tenant.auth.user.email,
                organization_id=tenant.organization.id,
                details={"permission": permission.value},
                commit=True,
            )
            raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)
        return tenant

    return dep


Manage = Annotated[
    TenantContext, Depends(_guard(OrganizationKind.PROVIDER, Permission.RETENTION_MANAGE))
]
Approve = Annotated[
    TenantContext, Depends(_guard(OrganizationKind.PROVIDER, Permission.RETENTION_APPROVE))
]
ClientRead = Annotated[
    TenantContext, Depends(_guard(OrganizationKind.CLIENT, Permission.RETENTION_READ))
]


def _log(
    db: Session,
    tenant: TenantContext,
    ctx: Ctx,
    action: str,
    target_type: str,
    target_id: uuid.UUID,
    **details: Any,
) -> None:
    record_event(
        db,
        action=f"retention.{action}",
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        organization_id=tenant.organization.id,
        target_type=target_type,
        target_id=target_id,
        details=details,
    )


# --- output ---------------------------------------------------------------------------


Refs = dict[uuid.UUID, UserRef]


def _ref(refs: Refs, user_id: uuid.UUID | None) -> UserRef | None:
    return refs.get(user_id) if user_id else None


def _policies_out(db: Session, rows: list[RetentionPolicy], me: uuid.UUID) -> list[PolicyOut]:
    refs = svc.user_refs(db, [i for p in rows for i in (p.author_user_id, p.approved_by_user_id)])
    return [
        PolicyOut(
            id=p.id,
            number=p.number,
            status=p.status,
            periods={RetentionClass(k): v for k, v in p.periods.items()},
            note=p.note,
            author=_ref(refs, p.author_user_id),
            created_at=p.created_at,
            approved_by=_ref(refs, p.approved_by_user_id),
            approved_at=p.approved_at,
            replaced_at=p.replaced_at,
            version=p.version,
            can_approve=p.status == PolicyStatus.DRAFT and p.author_user_id != me,
        )
        for p in rows
    ]


def _holds_out(db: Session, rows: list[LegalHold], me: uuid.UUID) -> list[HoldOut]:
    refs = svc.user_refs(
        db,
        [
            i
            for h in rows
            for i in (h.placed_by_user_id, h.release_requested_by_user_id, h.released_by_user_id)
        ],
    )
    names = views.hold_subjects(db, rows)
    return [
        HoldOut(
            id=h.id,
            label=hold_label(h.number),
            scope=h.scope,
            status=h.status,
            subject=names[h.id][0],
            client=names[h.id][1],
            audit_id=h.audit_id,
            reason=h.reason,
            case_reference=h.case_reference,
            placed_by=_ref(refs, h.placed_by_user_id),
            placed_at=h.placed_at,
            release_requested_by=_ref(refs, h.release_requested_by_user_id),
            release_requested_at=h.release_requested_at,
            release_note=h.release_note,
            released_by=_ref(refs, h.released_by_user_id),
            released_at=h.released_at,
            version=h.version,
            can_release=h.status == HoldStatus.RELEASE_REQUESTED
            and h.release_requested_by_user_id != me,
        )
        for h in rows
    ]


def _lists_out(db: Session, rows: list[DisposalList]) -> list[ListSummary]:
    refs = svc.user_refs(
        db,
        [
            i
            for r in rows
            for i in (r.created_by_user_id, r.submitted_by_user_id, r.decided_by_user_id)
        ],
    )
    counts = disposal.item_counts(db, [r.id for r in rows])
    return [
        ListSummary(
            id=r.id,
            label=list_label(r.number),
            status=r.status,
            created_at=r.created_at,
            created_by=_ref(refs, r.created_by_user_id),
            submitted_by=_ref(refs, r.submitted_by_user_id),
            submitted_at=r.submitted_at,
            decided_by=_ref(refs, r.decided_by_user_id),
            decided_at=r.decided_at,
            decision_note=r.decision_note,
            completed_at=r.completed_at,
            counts={s: counts[r.id][s.value] for s in ItemStatus},
            version=r.version,
        )
        for r in rows
    ]


def _names(
    db: Session, items: list[DisposalItem]
) -> tuple[dict[uuid.UUID, str], dict[uuid.UUID, str]]:
    clients = db.execute(
        select(Organization.id, Organization.name).where(
            Organization.id.in_({i.client_organization_id for i in items})
        )
    )
    audits = db.execute(
        select(Audit.id, Audit.reference).where(Audit.id.in_({i.audit_id for i in items}))
    )
    return dict(clients.all()), dict(audits.all())


def _detail(db: Session, row: DisposalList, me: uuid.UUID) -> ListDetail:
    items = disposal.items(db, row.id)
    clients, audits = _names(db, items)
    waiting = {i.target_id for i in items if i.status in disposal.WAITING}
    held = (
        {
            c.row.id
            for c in eligibility.candidates(db, row.organization_id, utcnow())
            if c.held and c.row.id in waiting
        }
        if waiting and row.status not in (ListStatus.REJECTED, ListStatus.CANCELLED)
        else set()
    )
    policy = db.get_one(RetentionPolicy, row.policy_id)
    events = history(db, row.id)
    refs = svc.user_refs(db, [e.actor_user_id for e in events])
    return ListDetail(
        **_lists_out(db, [row])[0].model_dump(),
        policy_number=policy.number,
        can_decide=row.status == ListStatus.SUBMITTED and row.submitted_by_user_id != me,
        items=[
            ItemOut(
                id=i.id,
                kind=i.kind,
                label=i.label,
                client=clients.get(i.client_organization_id, ""),
                audit_id=i.audit_id,
                audit_reference=audits.get(i.audit_id, ""),
                size_bytes=i.size_bytes,
                sha256=i.sha256,
                stored_at=i.stored_at,
                period_from=i.period_from,
                eligible_at=i.eligible_at,
                status=i.status,
                note=i.note,
                error=i.error,
                attempts=i.attempts,
                disposed_at=i.disposed_at,
                held=i.target_id in held,
            )
            for i in items
        ],
        history=[
            HistoryOut(
                id=e.id,
                action=e.action,
                actor=_ref(refs, e.actor_user_id),
                actor_side=e.actor_side,
                from_status=e.from_status,
                to_status=e.to_status,
                note=e.note,
                details=e.details or {},
                created_at=e.created_at,
            )
            for e in events
        ],
    )


# --- provider -------------------------------------------------------------------------


@router.get("", response_model=RetentionOverview)
def overview(tenant: Manage, db: DB) -> RetentionOverview:
    org, me = tenant.organization, tenant.auth.user.id
    eligible: Counter[RetentionClass] = Counter()
    held: Counter[RetentionClass] = Counter()
    for c in eligibility.candidates(db, org.id, utcnow()):
        (held if c.held else eligible)[c.kind] += 1
    clients, audits = views.hold_targets(db, org.id)
    client_names = {c.id: c.name for c in clients}
    return RetentionOverview(
        organization=svc.org_ref(org),
        rules=[
            PeriodRule(kind=k, minimum=low, maximum=PERIOD_MAX, example=example)
            for k, (low, example) in PERIODS.items()
        ],
        minimum_days=get_settings().document_retention_days,
        approvers=policies.count_approvers(db, org.id),
        policies=_policies_out(db, policies.versions(db, org.id), me),
        due=[DueCount(kind=k, eligible=eligible[k], held=held[k]) for k in eligibility.MODELS],
        holds=_holds_out(db, holds.listing(db, org.id), me),
        lists=_lists_out(db, disposal.listing(db, org.id)),
        clients=[svc.org_ref(c) for c in clients],
        audits=[
            AuditChoice(
                id=a.id,
                reference=a.reference,
                title=a.title,
                client=client_names.get(a.client_organization_id, ""),
            )
            for a in audits
        ],
    )


@router.post("/policies", response_model=PolicyOut, status_code=status.HTTP_201_CREATED)
def create_policy(body: PolicyIn, tenant: Manage, db: DB, ctx: Ctx) -> PolicyOut:
    me = tenant.auth.user.id
    row = policies.create(db, tenant.organization.id, me, body.periods, body.note)
    _log(db, tenant, ctx, "policy_create", "retention_policy", row.id, periods=row.periods)
    db.commit()
    return _policies_out(db, [row], me)[0]


@router.put("/policies/{policy_id}", response_model=PolicyOut)
def update_policy(
    policy_id: uuid.UUID, body: PolicyUpdate, tenant: Manage, db: DB, ctx: Ctx
) -> PolicyOut:
    me = tenant.auth.user.id
    row = policies.load(db, tenant.organization.id, policy_id)
    policies.update(db, row, me, body.version, body.periods, body.note)
    _log(db, tenant, ctx, "policy_update", "retention_policy", row.id, periods=row.periods)
    db.commit()
    return _policies_out(db, [row], me)[0]


@router.post("/policies/{policy_id}/approve", response_model=PolicyOut)
def approve_policy(
    policy_id: uuid.UUID, body: VersionedAction, tenant: Approve, db: DB, ctx: Ctx
) -> PolicyOut:
    me = tenant.auth.user.id
    row = policies.load(db, tenant.organization.id, policy_id)
    policies.approve(db, row, me, body.version)
    _log(db, tenant, ctx, "policy_approve", "retention_policy", row.id, number=row.number)
    db.commit()
    return _policies_out(db, [row], me)[0]


@router.post("/holds", response_model=HoldOut, status_code=status.HTTP_201_CREATED)
def place_hold(body: HoldCreate, tenant: Manage, db: DB, ctx: Ctx) -> HoldOut:
    me = tenant.auth.user.id
    row = holds.place(
        db,
        tenant.organization.id,
        me,
        body.scope,
        body.target_id,
        body.reason,
        body.case_reference,
    )
    _log(
        db,
        tenant,
        ctx,
        "hold_place",
        "legal_hold",
        row.id,
        hold=hold_label(row.number),
        scope=row.scope.value,
        audit_id=str(row.audit_id) if row.audit_id else None,
    )
    db.commit()
    return _holds_out(db, [row], me)[0]


@router.post("/holds/{hold_id}/request-release", response_model=HoldOut)
def request_release(
    hold_id: uuid.UUID, body: VersionedAction, tenant: Manage, db: DB, ctx: Ctx
) -> HoldOut:
    me = tenant.auth.user.id
    row = holds.load(db, tenant.organization.id, hold_id)
    holds.request_release(db, row, me, body.version, body.note or "")
    _log(db, tenant, ctx, "hold_release_request", "legal_hold", row.id)
    db.commit()
    return _holds_out(db, [row], me)[0]


@router.post("/holds/{hold_id}/release", response_model=HoldOut)
def release_hold(
    hold_id: uuid.UUID, body: VersionedAction, tenant: Approve, db: DB, ctx: Ctx
) -> HoldOut:
    return _decide_release(hold_id, body, tenant, db, ctx, release=True)


@router.post("/holds/{hold_id}/keep", response_model=HoldOut)
def keep_hold(
    hold_id: uuid.UUID, body: VersionedAction, tenant: Manage, db: DB, ctx: Ctx
) -> HoldOut:
    return _decide_release(hold_id, body, tenant, db, ctx, release=False)


def _decide_release(
    hold_id: uuid.UUID,
    body: VersionedAction,
    tenant: TenantContext,
    db: Session,
    ctx: Ctx,
    *,
    release: bool,
) -> HoldOut:
    me = tenant.auth.user.id
    row = holds.load(db, tenant.organization.id, hold_id)
    holds.decide_release(db, row, me, body.version, release=release, note=body.note)
    _log(db, tenant, ctx, "hold_release" if release else "hold_keep", "legal_hold", row.id)
    db.commit()
    return _holds_out(db, [row], me)[0]


@router.post("/lists", response_model=ListDetail, status_code=status.HTTP_201_CREATED)
def build_list(tenant: Manage, db: DB, ctx: Ctx) -> ListDetail:
    """The same list the monthly job builds, now. Deletes nothing."""
    me = tenant.auth.user.id
    row = disposal.build(db, tenant.organization.id, me)
    if row is None:
        raise AppError("retention.nothing_due", status.HTTP_409_CONFLICT)
    _log(db, tenant, ctx, "list_create", "disposal_list", row.id, list=list_label(row.number))
    db.commit()
    return _detail(db, row, me)


@router.get("/lists/{list_id}", response_model=ListDetail)
def get_list(list_id: uuid.UUID, tenant: Manage, db: DB) -> ListDetail:
    return _detail(db, disposal.load(db, tenant.organization.id, list_id), tenant.auth.user.id)


@router.post("/lists/{list_id}/items", response_model=ListDetail)
def exclude_items(
    list_id: uuid.UUID, body: ItemsIn, tenant: Manage, db: DB, ctx: Ctx
) -> ListDetail:
    me = tenant.auth.user.id
    row = disposal.load(db, tenant.organization.id, list_id, lock=True)
    disposal.set_excluded(
        db, row, me, body.version, body.item_ids, excluded=body.excluded, note=body.note
    )
    _log(
        db,
        tenant,
        ctx,
        "list_items",
        "disposal_list",
        row.id,
        excluded=body.excluded,
        count=len(set(body.item_ids)),
    )
    db.commit()
    return _detail(db, row, me)


@router.post("/lists/{list_id}/submit", response_model=ListDetail)
def submit_list(
    list_id: uuid.UUID, body: VersionedAction, tenant: Manage, db: DB, ctx: Ctx
) -> ListDetail:
    me = tenant.auth.user.id
    row = disposal.load(db, tenant.organization.id, list_id, lock=True)
    disposal.submit(db, row, me, body.version)
    _log(db, tenant, ctx, "list_submit", "disposal_list", row.id)
    db.commit()
    return _detail(db, row, me)


@router.post("/lists/{list_id}/cancel", response_model=ListDetail)
def cancel_list(
    list_id: uuid.UUID, body: VersionedAction, tenant: Manage, db: DB, ctx: Ctx
) -> ListDetail:
    me = tenant.auth.user.id
    row = disposal.load(db, tenant.organization.id, list_id, lock=True)
    disposal.cancel(db, row, me, body.version, body.note or "")
    _log(db, tenant, ctx, "list_cancel", "disposal_list", row.id)
    db.commit()
    return _detail(db, row, me)


@router.post("/lists/{list_id}/approve", response_model=ListDetail)
def approve_list(
    list_id: uuid.UUID, body: VersionedAction, tenant: Approve, db: DB, ctx: Ctx
) -> ListDetail:
    """The second administrator. The deletion runs afterwards, file by file."""
    me = tenant.auth.user.id
    row = disposal.load(db, tenant.organization.id, list_id, lock=True)
    disposal.decide(db, row, me, body.version, approve=True, note=body.note)
    _log(db, tenant, ctx, "list_approve", "disposal_list", row.id)
    db.commit()
    disposal.schedule(db, row.id)
    db.refresh(row)
    return _detail(db, row, me)


@router.post("/lists/{list_id}/reject", response_model=ListDetail)
def reject_list(
    list_id: uuid.UUID, body: VersionedAction, tenant: Approve, db: DB, ctx: Ctx
) -> ListDetail:
    me = tenant.auth.user.id
    row = disposal.load(db, tenant.organization.id, list_id, lock=True)
    disposal.decide(db, row, me, body.version, approve=False, note=body.note)
    _log(db, tenant, ctx, "list_reject", "disposal_list", row.id)
    db.commit()
    return _detail(db, row, me)


def _record(
    db: Session, row: DisposalList, items: list[DisposalItem], locale: str | None, *, names: bool
) -> Response:
    clients, audits = _names(db, items)
    refs = svc.user_refs(db, [row.submitted_by_user_id, row.decided_by_user_id])
    submitted = _ref(refs, row.submitted_by_user_id)
    decided = _ref(refs, row.decided_by_user_id)
    html = record.render(
        row,
        items,
        locale=normalize_locale(locale) or "ro",
        provider=db.get_one(Organization, row.organization_id).name,
        policy_number=db.get_one(RetentionPolicy, row.policy_id).number,
        submitted_by=submitted.full_name if names and submitted else None,
        approved_by=decided.full_name if names and decided else None,
        clients=clients,
        audits=audits,
        generated_at=utcnow(),
        for_provider=names,
    )
    name = f"{list_label(row.number)}.html"
    return Response(
        content=html,
        media_type="text/html; charset=utf-8",
        headers={**RECORD_HEADERS, "Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.get("/lists/{list_id}/record")
def list_record(
    list_id: uuid.UUID,
    tenant: Manage,
    db: DB,
    locale: Annotated[str | None, Query(max_length=10)] = None,
) -> Response:
    row = disposal.load(db, tenant.organization.id, list_id)
    if row.status not in (ListStatus.APPROVED, ListStatus.COMPLETED):
        raise AppError("retention.no_record", status.HTTP_409_CONFLICT)
    return _record(db, row, disposal.items(db, row.id), locale, names=True)


# --- client ---------------------------------------------------------------------------


@router.get("/client", response_model=ClientRetentionOut)
def client_overview(tenant: ClientRead, db: DB) -> ClientRetentionOut:
    org = tenant.organization
    providers = views.client_providers(db, org.id)
    names = {p.id: p.name for p, _ in providers}
    active = views.client_holds(db, org.id)
    subjects = views.hold_subjects(db, active)
    upcoming = views.client_upcoming(db, org.id)
    shown = upcoming[: cap(UPCOMING_LIMIT)]
    references = dict(
        db.execute(
            select(Audit.id, Audit.reference).where(Audit.id.in_({c.audit_id for _, c in shown}))
        ).all()
    )
    return ClientRetentionOut(
        organization=svc.org_ref(org),
        policies=[
            ClientPolicyOut(
                provider=svc.org_ref(p),
                approved_at=policy.approved_at if policy else None,
                periods={RetentionClass(k): v for k, v in policy.periods.items()}
                if policy
                else None,
            )
            for p, policy in providers
        ],
        holds=[
            ClientHoldOut(
                label=hold_label(h.number),
                provider=names.get(h.organization_id, ""),
                scope=h.scope,
                subject=subjects[h.id][0],
                audit_id=h.audit_id,
                since=h.placed_at,
            )
            for h in active
        ],
        upcoming=[
            UpcomingOut(
                provider=names.get(provider_id, ""),
                kind=c.kind,
                label=c.label if c.client_visible else None,
                audit_id=c.audit_id,
                audit_reference=references.get(c.audit_id, ""),
                size_bytes=c.row.size_bytes,
                eligible_at=c.eligible_at,
                held=c.held,
            )
            for provider_id, c in shown
        ],
        upcoming_total=len(upcoming),
        disposals=[
            ClientListOut(
                id=r.id,
                label=list_label(r.number),
                provider=names.get(r.organization_id, ""),
                approved_at=r.decided_at,
                files=n,
            )
            for r, n in views.client_lists(db, org.id)
        ],
    )


@router.get("/client/lists/{list_id}/record")
def client_record(
    list_id: uuid.UUID,
    tenant: ClientRead,
    db: DB,
    locale: Annotated[str | None, Query(max_length=10)] = None,
) -> Response:
    """Only this client's disposed files; the administrators' names are left out."""
    row = db.get(DisposalList, list_id)
    items = (
        [
            i
            for i in disposal.items(db, row.id)
            if i.client_organization_id == tenant.organization.id
            and i.status == ItemStatus.DISPOSED
        ]
        if row is not None
        else []
    )
    if row is None or not items:
        raise not_found()
    return _record(db, row, items, locale, names=False)
