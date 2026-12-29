"""A client's problems to fix, across audits (Sprint 16).

``/organizations/{org_id}/client-fixes``: members of the client organisation only (404
for anyone else; a platform administrator needs a membership too, 403). Reading needs
``client_fix:read``; progress and files ``client_fix:work`` and being the owner;
everything else ``client_fix:manage``. Nothing here verifies or closes a problem.

``/audits/{audit_id}/client-fixes``: the audit's provider side. Its own problems after
completion, and entries the client shared with it. Verifying needs ``finding:review``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from datetime import date
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile, status
from sqlalchemy import false, select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth, Tenant, TenantContext
from app.api.listing import reading_all
from app.api.ratelimit import DownloadLimit, UploadLimit, WriteLimit
from app.api.routes.client_risks import _audit_ref
from app.api.routes.operations import (
    _client_view,
    _files_out,
    _history_out,
    _log,
    file_response,
)
from app.api.routes.retention import RECORD_HEADERS, _guard
from app.core.audit_domain import TERMINAL_STATUSES, AuditStatus
from app.core.errors import not_found
from app.core.i18n import normalize_locale
from app.core.operations import FileOwnerKind
from app.core.rbac import OrganizationKind, Permission, has_permission
from app.db.base import utcnow
from app.models import (
    Asset,
    Audit,
    ClientFix,
    ClientFixShare,
    ClientFixUpdate,
    ClientRisk,
    OperationFile,
    Vulnerability,
)
from app.schemas.client_fixes import (
    ClientFixDetail,
    ClientFixEdit,
    ClientFixList,
    ClientFixOut,
    ClientFixShareOut,
    ClientFixUpdateIn,
    ClientFixUpdateOut,
    FixesBeforeCompletion,
    ImportableFixes,
    OccurrenceOut,
    RiskRef,
    SeenFile,
    SeenFix,
    TeamFixOut,
    ToFixRef,
    VerificationIn,
    VerificationOut,
)
from app.schemas.client_risks import CountOut, DateDecisionIn, ImportIn, ShareIn
from app.schemas.operations import OperationFileOut
from app.services import audits as audit_svc
from app.services.audit import record_event
from app.services.engagement_access import AuditAccess, load_audit_access
from app.services.fixes import following as svc
from app.services.fixes import record
from app.services.operations import files as op_files
from app.services.risks.following import label as risk_label
from app.services.uploads import read_validated_upload

router = APIRouter(
    prefix="/organizations/{org_id}/client-fixes", tags=["client-fixes"], dependencies=[WriteLimit]
)
audit_router = APIRouter(
    prefix="/audits/{audit_id}/client-fixes", tags=["client-fixes"], dependencies=[WriteLimit]
)

CLIENT = OrganizationKind.CLIENT
Read = Annotated[TenantContext, Depends(_guard(CLIENT, Permission.CLIENT_FIX_READ))]
Work = Annotated[TenantContext, Depends(_guard(CLIENT, Permission.CLIENT_FIX_WORK))]
Manage = Annotated[TenantContext, Depends(_guard(CLIENT, Permission.CLIENT_FIX_MANAGE))]


def _can(tenant: TenantContext, permission: Permission) -> bool:
    return tenant.role is not None and has_permission(tenant.role, permission)


def _record(
    db: Session, tenant: TenantContext, ctx: Ctx, action: str, target: uuid.UUID, **details: Any
) -> None:
    record_event(
        db,
        action=f"client_fix.{action}",
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        organization_id=tenant.organization.id,
        target_type="client_fix",
        target_id=target,
        details=details,
    )


def _entry(db: Session, tenant: Tenant, entry_id: uuid.UUID, *, lock: bool = False) -> ClientFix:
    e = svc.entry_of(db, tenant.organization.id, entry_id, lock=lock)
    if e is None:
        raise not_found()
    return e


def _outs(db: Session, org_id: uuid.UUID, rows: Sequence[ClientFix]) -> list[ClientFixOut]:
    ids = [e.id for e in rows]
    last = svc.newest(db, ids)
    able = svc.active_owners(db, org_id)
    refs = audit_svc.user_refs(db, [e.owner_user_id for e in rows])
    vulns = {
        v.id: v
        for v in db.scalars(
            select(Vulnerability).where(Vulnerability.id.in_({e.vulnerability_id for e in rows}))
        )
    }
    assets = dict(
        db.execute(
            select(Asset.id, Asset.name).where(
                Asset.id.in_({e.asset_id for e in rows}), Asset.organization_id == org_id
            )
        ).all()
    )
    proposals = set(
        db.scalars(
            select(ClientFixUpdate.client_fix_id).where(
                ClientFixUpdate.client_fix_id.in_(ids), ClientFixUpdate.status == "OPEN"
            )
        )
    )
    today = date.today()
    out = []
    for e in rows:
        o = last[e.id][0]
        v = vulns.get(e.vulnerability_id) if e.vulnerability_id else None
        out.append(
            ClientFixOut(
                id=e.id,
                label=svc.label(e),
                kind=e.kind,
                title=e.title,
                rule_id=e.rule_id,
                cve=v.cve_id if v else None,
                kev=bool(v and v.kev_listed),
                framework=e.framework,
                control_id=e.control_id,
                conclusion=o.conclusion,
                target=e.target,
                asset=assets.get(e.asset_id) if e.asset_id else None,
                status=e.status,
                severity=o.severity,
                found_at=o.concluded_at,
                owner=refs.get(e.owner_user_id) if e.owner_user_id else None,
                owner_active=e.owner_user_id in able,
                due_date=e.due_date,
                overdue=svc.overdue(e, today),
                accepted_until=e.accepted_until,
                declared_fixed_at=e.declared_fixed_at,
                verified_at=e.verified_at,
                proposal_open=e.id in proposals,
                version=e.version,
            )
        )
    return out


def _risk_ref(r: ClientRisk) -> RiskRef:
    return RiskRef(id=r.id, label=risk_label(r), title=r.title)


def _detail(db: Session, tenant: TenantContext, e: ClientFix) -> ClientFixDetail:
    org_id = tenant.organization.id
    manage = _can(tenant, Permission.CLIENT_FIX_MANAGE)
    found = svc.occurrences(db, [e.id])[e.id]
    checked = svc.verifications(db, [e.id]).get(e.id, [])
    ups = svc.updates(db, [e.id]).get(e.id, [])
    shares = svc.shares_of_entry(db, e)
    audits = {
        k: _audit_ref(a, provider)
        for k, (a, provider) in svc.audits_by_id(
            db,
            [
                *(o.audit_id for o in found),
                *(v.audit_id for v in checked),
                *(s.audit_id for s in shares),
            ],
        ).items()
    }
    able: Iterable[uuid.UUID] = svc.active_owners(db, org_id) if manage else ()
    refs = audit_svc.user_refs(
        db,
        [u.author_user_id for u in ups]
        + [u.reviewed_by_user_id for u in ups]
        + [s.shared_by_user_id for s in shares]
        + list(able),
    )
    vuln = db.get(Vulnerability, e.vulnerability_id) if e.vulnerability_id else None
    # The risks to choose from are for the page's form, not for a data export.
    choose = manage and not reading_all()
    offered = ClientRisk.merged_into_id.is_(None) if choose else false()
    risks = (
        db.scalars(
            select(ClientRisk).where(
                ClientRisk.organization_id == org_id,
                offered | (ClientRisk.id == e.client_risk_id),
            )
        ).all()
        if choose or e.client_risk_id
        else []
    )
    # Who works for an audit firm is not shown to the client: a file of a team has no name.
    files = _files_out(db, svc.files_of(db, e))
    return ClientFixDetail(
        **_outs(db, org_id, [e])[0].model_dump(),
        recommendation=e.recommendation,
        plan=e.plan,
        cvss_now=vuln.cvss_base_score if vuln else None,
        kev_since=vuln.kev_date_added if vuln and vuln.kev_listed else None,
        manage=manage,
        work=manage
        or (e.owner_user_id == tenant.auth.user.id and _can(tenant, Permission.CLIENT_FIX_WORK)),
        owners=sorted((refs[i] for i in able if i in refs), key=lambda u: u.full_name),
        risk=next((_risk_ref(r) for r in risks if r.id == e.client_risk_id), None),
        risks=[_risk_ref(r) for r in sorted(risks, key=lambda r: r.number)] if choose else [],
        occurrences=[
            OccurrenceOut(
                audit=audits[o.audit_id],
                severity=o.severity,
                conclusion=o.conclusion,
                priority=o.priority.value if o.priority else None,
                cvss_score=o.cvss_score,
                kev_listed=o.kev_listed,
                owner_name=o.owner_name,
                left_as=o.left_as,
                concluded_at=o.concluded_at,
                match_id=o.match_id,
                finding_id=o.finding_id,
            )
            for o in found
        ],
        updates=[
            ClientFixUpdateOut(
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
            for u in ups
        ],
        verifications=[
            VerificationOut(
                id=v.id,
                audit=audits[v.audit_id],
                result=v.result,
                note=v.note,
                evidence=svc.evidence_count(v),
                created_at=v.created_at,
            )
            for v in checked
        ],
        files=[
            f if f.uploaded_side == "client" else f.model_copy(update={"uploaded_by": None})
            for f in files
        ],
        shares=[
            ClientFixShareOut(
                id=s.id,
                audit=audits[s.audit_id],
                status=s.status,
                shared_by=refs.get(s.shared_by_user_id) if s.shared_by_user_id else None,
                shared_at=s.shared_at,
                ended_at=s.ended_at,
            )
            for s in shares
        ],
        history=_history_out(db, svc.history(db, e)),
    )


# --- the client's list ----------------------------------------------------------------------


@router.get("", response_model=ClientFixList)
def list_client_fixes(tenant: Read, db: DB) -> ClientFixList:
    org = tenant.organization
    manage = _can(tenant, Permission.CLIENT_FIX_MANAGE)
    return ClientFixList(
        organization=audit_svc.org_ref(org),
        manage=manage,
        entries=_outs(db, org.id, svc.entries(db, org.id)),
        importable=[
            ImportableFixes(
                audit=_audit_ref(i.audit, i.provider),
                completed_at=i.audit.status_changed_at,
                problems=i.problems,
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
def client_fix_record(
    tenant: Read, db: DB, locale: Annotated[str | None, Query(max_length=10)] = None
) -> Response:
    org = tenant.organization
    html = record.render(
        db,
        org.name,
        svc.entries(db, org.id),
        locale=normalize_locale(locale) or normalize_locale(tenant.auth.user.locale) or "ro",
        generated_at=utcnow(),
    )
    return Response(
        html,
        media_type="text/html; charset=utf-8",
        headers={
            **RECORD_HEADERS,
            "Content-Disposition": 'attachment; filename="client-fixes.html"',
        },
    )


@router.post("/import", response_model=CountOut)
def import_client_fixes(body: ImportIn, tenant: Manage, db: DB, ctx: Ctx) -> CountOut:
    """The problems left by an audit completed before the list existed. Importing twice
    adds nothing."""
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
def share_client_fixes(body: ShareIn, tenant: Manage, db: DB, ctx: Ctx) -> CountOut:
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


@router.get("/{entry_id}", response_model=ClientFixDetail)
def get_client_fix(entry_id: uuid.UUID, tenant: Read, db: DB) -> ClientFixDetail:
    return _detail(db, tenant, _entry(db, tenant, entry_id))


@router.patch("/{entry_id}", response_model=ClientFixDetail)
def edit_client_fix(
    entry_id: uuid.UUID, body: ClientFixEdit, tenant: Manage, db: DB, ctx: Ctx
) -> ClientFixDetail:
    e = _entry(db, tenant, entry_id, lock=True)
    fields = {k: getattr(body, k) for k in body.model_fields_set - {"version"}}
    svc.edit(db, e, tenant.auth.user.id, fields, body.version)
    _record(db, tenant, ctx, "update", e.id, fields=sorted(fields))
    db.commit()
    return _detail(db, tenant, e)


@router.post(
    "/{entry_id}/updates", response_model=ClientFixDetail, status_code=status.HTTP_201_CREATED
)
def add_client_fix_update(
    entry_id: uuid.UUID, body: ClientFixUpdateIn, tenant: Work, db: DB, ctx: Ctx
) -> ClientFixDetail:
    e = _entry(db, tenant, entry_id, lock=True)
    svc.add_update(
        db,
        e,
        tenant.auth.user.id,
        manager=_can(tenant, Permission.CLIENT_FIX_MANAGE),
        kind=body.kind,
        body=body.body,
        proposed_due_date=body.proposed_due_date,
        expected=body.version,
    )
    _record(db, tenant, ctx, body.kind.value, e.id)
    db.commit()
    return _detail(db, tenant, e)


@router.post("/{entry_id}/updates/{update_id}/decision", response_model=ClientFixDetail)
def decide_client_fix_date(
    entry_id: uuid.UUID,
    update_id: uuid.UUID,
    body: DateDecisionIn,
    tenant: Manage,
    db: DB,
    ctx: Ctx,
) -> ClientFixDetail:
    e = _entry(db, tenant, entry_id, lock=True)
    u = db.scalar(
        select(ClientFixUpdate)
        .where(ClientFixUpdate.id == update_id, ClientFixUpdate.client_fix_id == e.id)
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


@router.post(
    "/{entry_id}/files",
    response_model=OperationFileOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
async def upload_client_fix_file(
    entry_id: uuid.UUID,
    tenant: Work,
    db: DB,
    ctx: Ctx,
    file: UploadFile = File(...),
    description: Annotated[str | None, Form(max_length=2000)] = None,
) -> OperationFileOut:
    """The client's proof of a fix: validated, quarantined and scanned like every upload."""
    e = _entry(db, tenant, entry_id, lock=True)
    user = tenant.auth.user
    svc.require_work(e, user.id, manager=_can(tenant, Permission.CLIENT_FIX_MANAGE))
    upload = await read_validated_upload(file)
    row = op_files.store_in_quarantine(
        db,
        svc.upload_audit(db, e),
        FileOwnerKind.CLIENT_FIX,
        e.id,
        upload,
        user.id,
        "client",
        description=description,
        declared_type=file.content_type,
        request_id=ctx.request_id,
    )
    svc.record_upload(db, e, row, "client")
    _record(db, tenant, ctx, "upload", e.id, file_id=str(row.id), sha256=row.sha256)
    db.commit()
    op_files.schedule_scan(db, row.id, ctx)
    db.commit()
    db.refresh(row)
    return _files_out(db, [row])[0]


@router.get("/{entry_id}/files/{file_id}/download", dependencies=[DownloadLimit])
def download_client_fix_file(
    entry_id: uuid.UUID, file_id: uuid.UUID, tenant: Read, db: DB, ctx: Ctx
) -> Response:
    e = _entry(db, tenant, entry_id)
    row = _file(db, e, file_id)
    access = load_audit_access(db, tenant.auth, row.audit_id)
    return file_response(db, access, ctx, row, "client_fix.download")


def _file(db: Session, e: ClientFix, file_id: uuid.UUID) -> OperationFile:
    row = next((f for f in svc.files_of(db, e) if f.id == file_id), None)
    if row is None:
        raise not_found()
    return row


@router.post("/{entry_id}/shares/{share_id}/withdraw", response_model=ClientFixDetail)
def withdraw_client_fix(
    entry_id: uuid.UUID, share_id: uuid.UUID, tenant: Manage, db: DB, ctx: Ctx
) -> ClientFixDetail:
    e = _entry(db, tenant, entry_id, lock=True)
    s = db.scalar(
        select(ClientFixShare)
        .where(ClientFixShare.id == share_id, ClientFixShare.client_fix_id == e.id)
        .with_for_update()
    )
    if s is None:
        raise not_found()
    svc.withdraw(db, e, s, tenant.auth.user.id)
    _record(db, tenant, ctx, "withdraw", e.id, share=str(s.id))
    db.commit()
    return _detail(db, tenant, e)


# --- the audit's team ------------------------------------------------------------------------


def _team_out(audit: Audit, v: svc.Visible) -> TeamFixOut:
    return TeamFixOut(
        entry_id=v.entry_id,
        shared=v.share is not None,
        share_status=v.share.status if v.share else None,
        shared_at=v.share.shared_at if v.share else None,
        open=v.share is None or audit.status not in TERMINAL_STATUSES,
        use_retest=v.use_retest,
        entry=SeenFix.model_validate(v.seen),
    )


def _team_access(db: Session, auth: CurrentAuth, audit_id: uuid.UUID) -> AuditAccess:
    access = load_audit_access(db, auth, audit_id)
    if _client_view(access):
        raise not_found()  # the client has its own list
    return access


@audit_router.get("", response_model=list[TeamFixOut])
def team_client_fixes(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[TeamFixOut]:
    """This audit's own problems after its completion, and what the client shared with it;
    after the audit's end, what the team saw then."""
    audit = _team_access(db, auth, audit_id).audit
    own = svc.own_entries(db, audit)
    known = {v.entry_id for v in own}
    return [
        _team_out(audit, v)
        for v in [*own, *(x for x in svc.shared_with(db, audit) if x.entry_id not in known)]
    ]


@audit_router.get("/before-completion", response_model=FixesBeforeCompletion)
def fixes_before_completion(
    audit_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> FixesBeforeCompletion:
    """What stays to be fixed when the audit is completed. A list to read, not a condition."""
    audit = _team_access(db, auth, audit_id).audit
    b = svc.before_completion(db, audit)
    return FixesBeforeCompletion(
        to_fix=[
            ToFixRef(
                kind=s.kind,
                title=s.title,
                rule_id=s.finding.rule_id if s.finding else None,
                target=s.target,
                severity=s.severity,
                status=s.status,
            )
            for s in b.to_fix
        ],
        unverified=[_team_out(audit, v) for v in b.unverified],
    )


def _one(db: Session, audit: Audit, entry_id: uuid.UUID) -> TeamFixOut:
    v = svc.visible(db, audit, entry_id)
    if v is None:
        raise not_found()
    return _team_out(audit, v)


@audit_router.post(
    "/{entry_id}/verifications", response_model=TeamFixOut, status_code=status.HTTP_201_CREATED
)
def verify_client_fix(
    audit_id: uuid.UUID,
    entry_id: uuid.UUID,
    body: VerificationIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> TeamFixOut:
    access = _team_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    row = svc.verify(
        db,
        access.audit,
        entry_id,
        auth.user.id,
        result=body.result,
        note=body.note,
        evidence_ids=body.evidence_ids,
        file_ids=body.file_ids,
        assessment_id=body.assessment_id,
    )
    _log(
        db,
        access,
        ctx,
        "client_fix.verify",
        "client_fix",
        entry_id,
        {"result": row.result.value, "verification_id": str(row.id)},
    )
    db.commit()
    return _one(db, access.audit, entry_id)


@audit_router.post(
    "/{entry_id}/files",
    response_model=SeenFile,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
async def upload_verification_file(
    audit_id: uuid.UUID,
    entry_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    file: UploadFile = File(...),
    description: Annotated[str | None, Form(max_length=2000)] = None,
) -> SeenFile:
    """The team's evidence for a verification; the client sees it on its entry."""
    access = _team_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    e = svc.require_verifiable(db, access.audit, entry_id)
    upload = await read_validated_upload(file)
    row = op_files.store_in_quarantine(
        db,
        access.audit,
        FileOwnerKind.CLIENT_FIX,
        e.id,
        upload,
        auth.user.id,
        "provider",
        description=description,
        declared_type=file.content_type,
        request_id=ctx.request_id,
    )
    svc.record_upload(db, e, row, "provider")
    _log(
        db,
        access,
        ctx,
        "client_fix.upload",
        "client_fix",
        e.id,
        {"file_id": str(row.id), "sha256": row.sha256},
    )
    db.commit()
    op_files.schedule_scan(db, row.id, ctx)
    db.commit()
    db.refresh(row)
    return SeenFile.model_validate(svc.file_seen(row))


@audit_router.get("/{entry_id}/files/{file_id}/download", dependencies=[DownloadLimit])
def download_team_file(
    audit_id: uuid.UUID,
    entry_id: uuid.UUID,
    file_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Response:
    access = _team_access(db, auth, audit_id)
    seen = _one(db, access.audit, entry_id)
    e = svc.entry_of(db, access.audit.client_organization_id, entry_id)
    if e is None or not seen.open or file_id not in {f.id for f in seen.entry.files}:
        raise not_found()
    return file_response(db, access, ctx, _file(db, e, file_id), "client_fix.download")
