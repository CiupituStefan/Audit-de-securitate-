"""A client's risks across audits (Sprint 14, R60).

``/organizations/{org_id}/client-risks``: members of the client organisation only (404
for anyone else; a platform administrator needs a membership too, 403). Reading needs
``client_risk:read``, recording progress ``risk:respond`` and being the owner,
everything else ``client_risk:manage``.

``/audits/{audit_id}/client-risks``: the audit's provider side sees the entries the
client shared with that audit, and picks some with ``risk:manage``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from datetime import date
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth, Tenant, TenantContext
from app.api.ratelimit import WriteLimit
from app.api.routes.operations import _client_view, _history_out, _log, _writable
from app.api.routes.retention import RECORD_HEADERS, _guard
from app.core.audit_domain import AuditStatus
from app.core.client_risks import FollowStatus, expired
from app.core.errors import not_found
from app.core.i18n import normalize_locale
from app.core.rbac import OrganizationKind, Permission, has_permission
from app.db.base import utcnow
from app.models import Audit, AuditRisk, ClientRisk, ClientRiskShare, ClientRiskUpdate
from app.schemas.client_risks import (
    AssessmentOut,
    AuditRef,
    BeforeCompletionOut,
    ClientRiskDetail,
    ClientRiskEdit,
    ClientRiskList,
    ClientRiskOut,
    ClientRiskShareOut,
    ClientRiskUpdateIn,
    ClientRiskUpdateOut,
    CountOut,
    DateDecisionIn,
    EntryVersion,
    ImportableOut,
    ImportIn,
    MergeIn,
    OpenRiskRef,
    SeenEntry,
    SharedEntryOut,
    ShareIn,
)
from app.services import audits as audit_svc
from app.services.audit import record_event
from app.services.engagement_access import load_audit_access
from app.services.risks import following as svc
from app.services.risks import following_record
from app.services.risks import register as reg_svc

router = APIRouter(
    prefix="/organizations/{org_id}/client-risks", tags=["client-risks"], dependencies=[WriteLimit]
)
audit_router = APIRouter(
    prefix="/audits/{audit_id}", tags=["client-risks"], dependencies=[WriteLimit]
)

CLIENT = OrganizationKind.CLIENT
Read = Annotated[TenantContext, Depends(_guard(CLIENT, Permission.CLIENT_RISK_READ))]
Respond = Annotated[TenantContext, Depends(_guard(CLIENT, Permission.RISK_RESPOND))]
Manage = Annotated[TenantContext, Depends(_guard(CLIENT, Permission.CLIENT_RISK_MANAGE))]


def _can(tenant: TenantContext, permission: Permission) -> bool:
    return tenant.role is not None and has_permission(tenant.role, permission)


def _record(
    db: Session, tenant: TenantContext, ctx: Ctx, action: str, target: uuid.UUID, **details: Any
) -> None:
    record_event(
        db,
        action=f"client_risk.{action}",
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        organization_id=tenant.organization.id,
        target_type="client_risk",
        target_id=target,
        details=details,
    )


def _entry(db: Session, tenant: Tenant, entry_id: uuid.UUID, *, lock: bool = False) -> ClientRisk:
    e = svc.entry_of(db, tenant.organization.id, entry_id, lock=lock)
    if e is None:
        raise not_found()
    return e


def _audit_ref(audit: Audit, provider: str) -> AuditRef:
    return AuditRef(
        id=audit.id,
        reference=audit.reference,
        title=audit.title,
        status=audit.status,
        provider=provider,
    )


def _outs(db: Session, org_id: uuid.UUID, rows: Sequence[ClientRisk]) -> list[ClientRiskOut]:
    ids = [e.id for e in rows]
    newest = svc.latest(db, ids)
    able = svc.active_owners(db, org_id)
    refs = audit_svc.user_refs(db, [e.owner_user_id for e in rows])
    proposals = set(
        db.scalars(
            select(ClientRiskUpdate.client_risk_id).where(
                ClientRiskUpdate.client_risk_id.in_(ids), ClientRiskUpdate.status == "OPEN"
            )
        )
    )
    kept = {
        k.id: svc.label(k)
        for k in db.scalars(
            select(ClientRisk).where(
                ClientRisk.id.in_([e.merged_into_id for e in rows if e.merged_into_id])
            )
        )
    }
    today = date.today()
    out = []
    for e in rows:
        a = newest.get(e.id)
        out.append(
            ClientRiskOut(
                id=e.id,
                label=svc.label(e),
                title=e.title,
                status=e.status,
                level=a.level if a else None,
                assessed_at=a.assessed_at if a else None,
                treatment=e.treatment,
                owner=refs.get(e.owner_user_id) if e.owner_user_id else None,
                owner_active=e.owner_user_id in able,
                due_date=e.due_date,
                overdue=svc.overdue(e, today),
                accepted_until=e.accepted_until,
                acceptance_expired=(
                    e.status == FollowStatus.ACCEPTED and expired(e.accepted_until, today)
                ),
                declared_done_at=e.declared_done_at,
                proposal_open=e.id in proposals,
                merged_into=kept.get(e.merged_into_id) if e.merged_into_id else None,
                version=e.version,
            )
        )
    return out


def _detail(db: Session, tenant: TenantContext, e: ClientRisk) -> ClientRiskDetail:
    org_id = tenant.organization.id
    manage = _can(tenant, Permission.CLIENT_RISK_MANAGE)
    same = svc.merged_into(db, e)
    steps = svc.timeline(db, [e, *same])
    updates = svc.updates_of(db, [e.id, *(s.id for s in same)])
    shares = svc.shares_of_entry(db, e)
    able: Iterable[uuid.UUID] = svc.active_owners(db, org_id) if manage else ()
    refs = audit_svc.user_refs(
        db,
        [u.author_user_id for u in updates]
        + [u.reviewed_by_user_id for u in updates]
        + [s.shared_by_user_id for s, _, _ in shares]
        + list(able),
    )
    risks = {
        r.id: r
        for r in db.scalars(
            select(AuditRisk).where(AuditRisk.id.in_([s.assessment.audit_risk_id for s in steps]))
        )
    }
    return ClientRiskDetail(
        **_outs(db, org_id, [e])[0].model_dump(),
        description=e.description,
        threat=e.threat,
        vulnerability=e.vulnerability,
        consequence=e.consequence,
        existing_controls=e.existing_controls,
        treatment_plan=e.treatment_plan,
        manage=manage,
        respond=manage
        or (e.owner_user_id == tenant.auth.user.id and _can(tenant, Permission.RISK_RESPOND)),
        merged_into_id=e.merged_into_id,
        same_as=_outs(db, org_id, same),
        owners=sorted((refs[i] for i in able if i in refs), key=lambda u: u.full_name),
        assessments=[
            AssessmentOut(
                entry=svc.label(s.entry),
                audit=_audit_ref(s.audit, s.provider),
                risk_id=s.assessment.audit_risk_id,
                risk=reg_svc.label(risks[s.assessment.audit_risk_id]),
                level=s.assessment.level,
                inherent_level=s.assessment.inherent_level,
                residual_level=s.assessment.residual_level,
                outcome=s.assessment.outcome,
                closed_reason=s.assessment.closed_reason,
                assessed_at=s.assessment.assessed_at,
                methodology_title=s.methodology_title,
                methodology_version=s.methodology_number,
                change=s.change,
                methodology_changed=s.methodology_changed,
            )
            for s in steps
        ],
        updates=[
            ClientRiskUpdateOut(
                id=u.id,
                kind=u.kind,
                body=u.body,
                proposed_due_date=u.proposed_due_date,
                status=u.status,
                author=refs.get(u.author_user_id) if u.author_user_id else None,
                created_at=u.created_at,
                reviewed_by=refs.get(u.reviewed_by_user_id) if u.reviewed_by_user_id else None,
                reviewed_at=u.reviewed_at,
                review_note=u.review_note,
            )
            for u in updates
        ],
        shares=[
            ClientRiskShareOut(
                id=s.id,
                audit=_audit_ref(a, provider),
                status=s.status,
                shared_by=refs.get(s.shared_by_user_id) if s.shared_by_user_id else None,
                shared_at=s.shared_at,
                ended_at=s.ended_at,
            )
            for s, a, provider in shares
        ],
        history=_history_out(db, svc.history(db, e)),
    )


# --- the client's list ----------------------------------------------------------------------


@router.get("", response_model=ClientRiskList)
def list_client_risks(tenant: Read, db: DB) -> ClientRiskList:
    org = tenant.organization
    manage = _can(tenant, Permission.CLIENT_RISK_MANAGE)
    return ClientRiskList(
        organization=audit_svc.org_ref(org),
        manage=manage,
        entries=_outs(db, org.id, svc.entries(db, org.id)),
        importable=[
            ImportableOut(
                audit=_audit_ref(i.audit, i.provider),
                completed_at=i.audit.status_changed_at,
                risks=i.risks,
            )
            for i in svc.importable(db, org.id)
        ]
        if manage
        else [],
        running_audits=[_audit_ref(a, n) for a, n in svc.running_audits(db, org.id)]
        if manage
        else [],
    )


@router.get("/record")
def client_risk_record(
    tenant: Read, db: DB, locale: Annotated[str | None, Query(max_length=10)] = None
) -> Response:
    org = tenant.organization
    rows = svc.entries(db, org.id)
    by_keep: dict[uuid.UUID, list[ClientRisk]] = {}
    for e in rows:
        by_keep.setdefault(e.merged_into_id or e.id, []).append(e)
        by_keep.setdefault(e.id, [e])
    names = {
        k: v.full_name for k, v in audit_svc.user_refs(db, [e.owner_user_id for e in rows]).items()
    }
    html = following_record.render(
        org.name,
        rows,
        {e.id: svc.timeline(db, by_keep[e.id]) for e in rows},
        names,
        locale=normalize_locale(locale) or normalize_locale(tenant.auth.user.locale) or "ro",
        generated_at=utcnow(),
    )
    return Response(
        html,
        media_type="text/html; charset=utf-8",
        headers={
            **RECORD_HEADERS,
            "Content-Disposition": 'attachment; filename="client-risks.html"',
        },
    )


@router.post("/import", response_model=CountOut)
def import_client_risks(body: ImportIn, tenant: Manage, db: DB, ctx: Ctx) -> CountOut:
    """The risks of an audit completed before the list existed. Importing twice adds
    nothing."""
    audit = db.scalar(
        select(Audit).where(
            Audit.id == body.audit_id,
            Audit.client_organization_id == tenant.organization.id,
            Audit.status == AuditStatus.COMPLETED,
        )
    )
    if audit is None:
        raise not_found()
    count = svc.bring_in(db, audit, tenant.auth.user.id, side="client")
    _record(db, tenant, ctx, "import", audit.id, count=count)
    db.commit()
    return CountOut(count=count)


@router.post("/share", response_model=CountOut)
def share_client_risks(body: ShareIn, tenant: Manage, db: DB, ctx: Ctx) -> CountOut:
    audit = db.scalar(
        select(Audit).where(
            Audit.id == body.audit_id, Audit.client_organization_id == tenant.organization.id
        )
    )
    if audit is None:
        raise not_found()
    count = svc.share(db, tenant.organization.id, body.entry_ids, audit, tenant.auth.user.id)
    _record(db, tenant, ctx, "share", audit.id, entries=[str(i) for i in body.entry_ids])
    db.commit()
    return CountOut(count=count)


@router.get("/{entry_id}", response_model=ClientRiskDetail)
def get_client_risk(entry_id: uuid.UUID, tenant: Read, db: DB) -> ClientRiskDetail:
    return _detail(db, tenant, _entry(db, tenant, entry_id))


@router.patch("/{entry_id}", response_model=ClientRiskDetail)
def edit_client_risk(
    entry_id: uuid.UUID, body: ClientRiskEdit, tenant: Manage, db: DB, ctx: Ctx
) -> ClientRiskDetail:
    e = _entry(db, tenant, entry_id, lock=True)
    fields = {k: getattr(body, k) for k in body.model_fields_set - {"version"}}
    svc.edit(db, e, tenant.auth.user.id, fields, body.version)
    _record(db, tenant, ctx, "update", e.id, fields=sorted(fields))
    db.commit()
    return _detail(db, tenant, e)


@router.post(
    "/{entry_id}/updates", response_model=ClientRiskDetail, status_code=status.HTTP_201_CREATED
)
def add_client_risk_update(
    entry_id: uuid.UUID, body: ClientRiskUpdateIn, tenant: Respond, db: DB, ctx: Ctx
) -> ClientRiskDetail:
    e = _entry(db, tenant, entry_id, lock=True)
    svc.add_update(
        db,
        e,
        tenant.auth.user.id,
        manager=_can(tenant, Permission.CLIENT_RISK_MANAGE),
        kind=body.kind,
        body=body.body,
        proposed_due_date=body.proposed_due_date,
        expected=body.version,
    )
    _record(db, tenant, ctx, body.kind.value, e.id)
    db.commit()
    return _detail(db, tenant, e)


@router.post("/{entry_id}/updates/{update_id}/decision", response_model=ClientRiskDetail)
def decide_client_risk_date(
    entry_id: uuid.UUID,
    update_id: uuid.UUID,
    body: DateDecisionIn,
    tenant: Manage,
    db: DB,
    ctx: Ctx,
) -> ClientRiskDetail:
    e = _entry(db, tenant, entry_id, lock=True)
    u = db.scalar(
        select(ClientRiskUpdate)
        .where(ClientRiskUpdate.id == update_id, ClientRiskUpdate.client_risk_id == e.id)
        .with_for_update()
    )
    if u is None:
        raise not_found()
    svc.decide_date(
        db,
        e,
        u,
        tenant.auth.user.id,
        apply=body.decision == "apply",
        note=body.note,
        expected=body.version,
    )
    _record(db, tenant, ctx, "date_decision", e.id, decision=body.decision)
    db.commit()
    return _detail(db, tenant, e)


@router.post("/{entry_id}/merge", response_model=ClientRiskDetail)
def merge_client_risk(
    entry_id: uuid.UUID, body: MergeIn, tenant: Manage, db: DB, ctx: Ctx
) -> ClientRiskDetail:
    svc.lock_list(db, tenant.organization.id)
    e = _entry(db, tenant, entry_id, lock=True)
    keep = _entry(db, tenant, body.into_id, lock=True)
    svc.merge(db, e, keep, tenant.auth.user.id, body.version)
    _record(db, tenant, ctx, "merge", e.id, into=str(keep.id))
    db.commit()
    return _detail(db, tenant, e)


@router.post("/{entry_id}/unmerge", response_model=ClientRiskDetail)
def unmerge_client_risk(
    entry_id: uuid.UUID, body: EntryVersion, tenant: Manage, db: DB, ctx: Ctx
) -> ClientRiskDetail:
    svc.lock_list(db, tenant.organization.id)
    e = _entry(db, tenant, entry_id, lock=True)
    svc.unmerge(db, e, tenant.auth.user.id, body.version)
    _record(db, tenant, ctx, "unmerge", e.id)
    db.commit()
    return _detail(db, tenant, e)


@router.post("/{entry_id}/shares/{share_id}/withdraw", response_model=ClientRiskDetail)
def withdraw_client_risk(
    entry_id: uuid.UUID, share_id: uuid.UUID, tenant: Manage, db: DB, ctx: Ctx
) -> ClientRiskDetail:
    svc.lock_list(db, tenant.organization.id)
    e = _entry(db, tenant, entry_id)
    s = db.scalar(
        select(ClientRiskShare)
        .where(ClientRiskShare.id == share_id, ClientRiskShare.client_risk_id == e.id)
        .with_for_update()
    )
    if s is None:
        raise not_found()
    svc.withdraw(db, e, s, tenant.auth.user.id)
    _record(db, tenant, ctx, "withdraw", e.id, share=str(s.id))
    db.commit()
    return _detail(db, tenant, e)


# --- the audit's team ------------------------------------------------------------------------


def _shared_out(x: svc.Shared) -> SharedEntryOut:
    return SharedEntryOut(
        share_id=x.share.id,
        status=x.share.status,
        shared_at=x.share.shared_at,
        risk_id=x.risk.id if x.risk else None,
        risk=reg_svc.label(x.risk) if x.risk else None,
        entry=SeenEntry.model_validate(x.seen),
    )


@audit_router.get("/client-risks", response_model=list[SharedEntryOut])
def shared_client_risks(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[SharedEntryOut]:
    """What the client shared with this audit; after its end, what the team saw then."""
    access = load_audit_access(db, auth, audit_id)
    if _client_view(access):
        raise not_found()
    return [_shared_out(x) for x in svc.shared_with(db, access.audit)]


@audit_router.post(
    "/client-risks/{share_id}/pick",
    response_model=SharedEntryOut,
    status_code=status.HTTP_201_CREATED,
)
def pick_client_risk(
    audit_id: uuid.UUID, share_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> SharedEntryOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    r = svc.pick(db, access.audit, share_id, auth.user.id)
    if r is None:
        raise not_found()
    _log(db, access, ctx, "risk.carry_over", "audit_risk", r.id, {"share_id": str(share_id)})
    db.commit()
    return next(_shared_out(x) for x in svc.shared_with(db, access.audit) if x.share.id == share_id)


@audit_router.get("/risk-register/before-completion", response_model=BeforeCompletionOut)
def before_completion(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> BeforeCompletionOut:
    """What stays open when the audit is completed. A list to read, not a condition."""
    access = load_audit_access(db, auth, audit_id)
    if _client_view(access):
        raise not_found()
    b = svc.before_completion(db, access.audit)
    refs = audit_svc.user_refs(db, [r.owner_user_id for r in [*b.open_risks, *b.unrated]])

    def out(r: AuditRisk) -> OpenRiskRef:
        owner = refs.get(r.owner_user_id) if r.owner_user_id else None
        return OpenRiskRef(
            id=r.id,
            label=reg_svc.label(r),
            title=r.title,
            status=r.status,
            level=reg_svc.effective_level(r),
            owner=owner.full_name if owner else None,
            due_date=r.due_date,
        )

    return BeforeCompletionOut(
        register_shared=b.register_shared,
        open_risks=[out(r) for r in b.open_risks],
        unrated=[out(r) for r in b.unrated],
        unused=[_shared_out(x) for x in b.unused],
    )
