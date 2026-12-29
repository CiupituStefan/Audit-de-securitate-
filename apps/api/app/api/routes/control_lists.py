"""Compliance that can be proven and followed (Sprint 17).

* ``/organizations/{org_id}/compliance/lists``: the organisation's own lists of controls.
  Members read them; ``control_list:manage`` imports from a file (with a preview that
  stores nothing); in a client, ``control_list:offer`` lets one audit use a list.
* ``/organizations/{org_id}/compliance/overview``: the client's published conclusions.
* ``/audits/{audit_id}/compliance``: the team's pages. The client has no access to them:
  it reads published reports and its own page. Recording a conclusion on one control is
  ``POST /audits/{audit_id}/compliance/assessments`` (``routes/reports.py``).
* ``/audits/{audit_id}/scope/frameworks``: which frameworks a scope can contain and which
  the audit has no list for; the team and the client read the same answer.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile, status
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth, Tenant, TenantContext
from app.api.ratelimit import DownloadLimit, UploadLimit, WriteLimit
from app.api.routes.client_fixes import _team_out
from app.api.routes.client_risks import _audit_ref
from app.api.routes.reports import _assessment_out, _log, _names, _provider
from app.api.routes.retention import _guard
from app.core.audit_domain import TERMINAL_STATUSES
from app.core.compliance import Completeness, ControlKind, VerificationStatus
from app.core.errors import AppError, not_found
from app.core.library import LinkKind
from app.core.rbac import OrganizationKind, Permission, has_permission
from app.core.reports import NEEDS_SOURCE, ComplianceStatus
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditControlList,
    ComplianceAssessment,
    ComplianceCatalog,
    ComplianceCatalogControl,
    ControlListOffer,
    Organization,
)
from app.schemas.compliance import (
    AssessmentView,
    BeforeFramework,
    CellOut,
    ChangesOut,
    ColumnOut,
    ComplianceOverview,
    ControlDetail,
    ControlListOut,
    ControlRef,
    ControlRow,
    FileErrorOut,
    FrameworkDetail,
    FrameworkOut,
    GapRef,
    LinkedDocumentOut,
    ListImportIn,
    ListImportOut,
    NotApplicableIn,
    OfferIn,
    OfferOut,
    OwnListOut,
    OwnListsOut,
    PreviewControl,
    PublishedControl,
    PublishedFrameworkOut,
    RelatedOut,
    ScopeFrameworkOut,
    SourceChoice,
    SourceChoices,
    SourceOut,
)
from app.schemas.questionnaires import LinkedAnswerOut
from app.schemas.reports import AssessmentOut
from app.services import audits as audit_svc
from app.services.audit import record_event
from app.services.compliance import assessments as svc
from app.services.compliance import catalogs, importing, lists, published, sources
from app.services.engagement_access import AuditAccess, load_audit_access
from app.services.fixes import following
from app.services.library import engagement as library
from app.services.questionnaires import engagement as questionnaires

router = APIRouter(
    prefix="/organizations/{org_id}/compliance", tags=["compliance"], dependencies=[WriteLimit]
)
audit_router = APIRouter(
    prefix="/audits/{audit_id}", tags=["compliance"], dependencies=[WriteLimit]
)

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT
CLIENT = OrganizationKind.CLIENT
SAMPLE = 25


def _member(tenant: Tenant) -> TenantContext:
    """Members only, a platform administrator included."""
    if tenant.role is None:
        raise not_found()
    return tenant


def _manager(tenant: Tenant) -> TenantContext:
    if tenant.role is None:
        raise not_found()
    if not has_permission(tenant.role, Permission.CONTROL_LIST_MANAGE):
        raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)
    return tenant


Member = Annotated[TenantContext, Depends(_member)]
Manager = Annotated[TenantContext, Depends(_manager)]
Offer = Annotated[TenantContext, Depends(_guard(CLIENT, Permission.CONTROL_LIST_OFFER))]
Reader = Annotated[TenantContext, Depends(_guard(CLIENT, Permission.CLIENT_COMPLIANCE_READ))]


def _record(
    db: Session, tenant: TenantContext, ctx: Ctx, action: str, target: uuid.UUID, **details: Any
) -> None:
    record_event(
        db,
        action=f"compliance.{action}",
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        organization_id=tenant.organization.id,
        target_type="compliance_catalog",
        target_id=target,
        details=details,
    )


# --- own lists --------------------------------------------------------------------------------


def _own(db: Session, tenant: TenantContext, catalog_id: uuid.UUID) -> ComplianceCatalog:
    row = db.scalar(
        select(ComplianceCatalog).where(
            ComplianceCatalog.id == catalog_id,
            ComplianceCatalog.organization_id == tenant.organization.id,
        )
    )
    if row is None:
        raise not_found()
    return row


def _lists_out(db: Session, tenant: TenantContext) -> OwnListsOut:
    org = tenant.organization
    assert tenant.role is not None
    c = ComplianceCatalog
    rows = db.scalars(
        select(c)
        .where(c.organization_id == org.id)
        .order_by(c.framework, c.imported_at.desc(), c.revision.desc())
    ).all()
    ids = [r.id for r in rows]
    counts = dict(
        db.execute(
            select(ComplianceCatalogControl.catalog_id, func.count())
            .where(
                ComplianceCatalogControl.catalog_id.in_(ids),
                ComplianceCatalogControl.kind != ControlKind.INFORMATIVE,
            )
            .group_by(ComplianceCatalogControl.catalog_id)
        ).all()
    )
    used = dict(
        db.execute(
            select(AuditControlList.catalog_id, func.count())
            .where(AuditControlList.catalog_id.in_(ids))
            .group_by(AuditControlList.catalog_id)
        ).all()
    )
    reviews = lists.statuses(db, ids)
    replaced = {r.supersedes_id for r in rows}
    is_client = org.kind == CLIENT
    providers: dict[uuid.UUID, str] = {}

    def offers(r: ComplianceCatalog) -> list[OfferOut]:
        out = []
        for o, a, in_use in lists.offers(db, r.id):
            if a.provider_organization_id not in providers:
                p = db.get(Organization, a.provider_organization_id)
                providers[a.provider_organization_id] = p.name if p else ""
            out.append(
                OfferOut(
                    id=o.id,
                    audit=_audit_ref(a, providers[a.provider_organization_id]),
                    offered_at=o.offered_at,
                    in_use=in_use,
                )
            )
        return out

    return OwnListsOut(
        organization=audit_svc.org_ref(org),
        kind=org.kind.value,
        manage=has_permission(tenant.role, Permission.CONTROL_LIST_MANAGE),
        offer=is_client and has_permission(tenant.role, Permission.CONTROL_LIST_OFFER),
        lists=[
            OwnListOut(
                id=r.id,
                framework=r.framework,
                name=r.name,
                version=r.version,
                revision=r.revision,
                language=r.language,
                content_class=r.content_class,
                publisher=r.publisher,
                source=r.source_url,
                licence=r.licence,
                usage_rights=r.usage_rights,
                status=reviews.get(r.id, r.verification_status),
                completeness=r.completeness,
                completeness_note=r.completeness_note,
                controls=counts.get(r.id, 0),
                imported_at=r.imported_at,
                newest=r.id not in replaced,
                audits=used.get(r.id, 0),
                offers=offers(r) if is_client else [],
            )
            for r in rows
        ],
        running_audits=[_audit_ref(a, n) for a, n in following.running_audits(db, org.id)]
        if is_client
        else [],
    )


@router.get("/lists", response_model=OwnListsOut)
def own_lists(tenant: Member, db: DB) -> OwnListsOut:
    return _lists_out(db, tenant)


def _changes(
    db: Session, org_id: uuid.UUID, framework: str, controls: list[dict[str, Any]]
) -> ChangesOut | None:
    c = ComplianceCatalog
    last = db.scalar(
        select(c)
        .where(c.organization_id == org_id, c.framework == framework)
        .order_by(c.imported_at.desc(), c.revision.desc())
        .limit(1)
    )
    if last is None:
        return None

    def content(x: Any) -> tuple[Any, ...]:
        return x["title"], x["body"], x["parent_control_id"], x["kind"], x["title_translations"]

    before = {
        r.control_id: (r.title, r.body, r.parent_control_id, r.kind, r.title_translations)
        for r in db.scalars(
            select(ComplianceCatalogControl).where(ComplianceCatalogControl.catalog_id == last.id)
        )
    }
    now = {x["control_id"]: content(x) for x in controls}
    return ChangesOut(
        version=last.version,
        revision=last.revision,
        added=len(now.keys() - before.keys()),
        removed=len(before.keys() - now.keys()),
        changed=sum(now[k] != before[k] for k in now.keys() & before.keys()),
    )


def _metadata(raw: str) -> ListImportIn:
    try:
        return ListImportIn.model_validate_json(raw)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors(include_url=False)) from None


@router.post("/catalogs/import-file", response_model=ListImportOut, dependencies=[UploadLimit])
async def import_file(
    tenant: Manager,
    db: DB,
    ctx: Ctx,
    file: UploadFile = File(...),
    metadata: Annotated[str, Form(max_length=20_000)] = "",
    dry_run: Annotated[bool, Form()] = True,
) -> ListImportOut:
    """Reads the file; with ``dry_run`` (the default) nothing is stored. A file with an
    error is never imported: the answer lists the errors by row."""
    about = _metadata(metadata)
    parsed = importing.parse(await file.read(importing.MAX_BYTES + 1), file.filename or "")
    org_id = tenant.organization.id
    headings = sum(c["kind"] == ControlKind.INFORMATIVE for c in parsed.controls)
    out = ListImportOut(
        imported=False,
        created=False,
        catalog_id=None,
        sha256=parsed.sha256,
        controls=len(parsed.controls) - headings,
        headings=headings,
        errors=[FileErrorOut(row=e.row, code=e.code, detail=e.detail) for e in parsed.errors],
        sample=[
            PreviewControl(
                control_id=c["control_id"],
                parent=c["parent_control_id"],
                kind=c["kind"],
                title=lists.titles(c["title"], c["title_translations"]),
                body=c["body"],
            )
            for c in parsed.controls[:SAMPLE]
        ],
        changes=None if parsed.errors else _changes(db, org_id, about.framework, parsed.controls),
    )
    if dry_run or parsed.errors:
        return out
    try:
        row, created = catalogs.import_org_catalog(
            db,
            org_id,
            tenant.auth.user.id,
            {
                "framework": about.framework,
                "name": about.name,
                "version": about.version,
                "language": about.language,
                "content_class": about.content_class,
                "publisher": about.publisher,
                "source_url": about.source,
                "source_document": None,
                # The file that was read: what a review by the organisation refers to.
                "source_sha256": parsed.sha256,
                "source_retrieved_at": None,
                "published_on": None,
                "licence": about.licence,
                "usage_rights": about.usage_rights,
                "licence_attestation": about.licence_attestation,
                "text_included": parsed.text_included,
                "verification_status": VerificationStatus.UNVERIFIED.value,
                "verification_note": "Imported by the organisation; not checked by the platform.",
                "completeness": (
                    Completeness.IDENTIFIERS_ONLY
                    if not parsed.text_included
                    else Completeness.COMPLETE
                    if about.complete
                    else Completeness.PARTIAL
                ).value,
                "completeness_note": about.completeness_note,
                "requires_human_interpretation": True,
                "controls": parsed.controls,
            },
            read_at=utcnow(),
        )
    except catalogs.CatalogError as exc:
        raise AppError(exc.code, UNPROCESSABLE) from None
    _record(
        db,
        tenant,
        ctx,
        "catalog_import",
        row.id,
        framework=row.framework,
        version=row.version,
        revision=row.revision,
        content_class=row.content_class,
        created=created,
        file_sha256=parsed.sha256,
    )
    db.commit()
    return out.model_copy(update={"imported": True, "created": created, "catalog_id": row.id})


@router.get("/catalogs/{catalog_id}/export", dependencies=[DownloadLimit])
def export_list(catalog_id: uuid.UUID, tenant: Manager, db: DB, ctx: Ctx) -> Response:
    """The organisation's own list as CSV, safe to open in a spreadsheet."""
    row = _own(db, tenant, catalog_id)
    data = importing.export_csv(
        db.scalars(
            select(ComplianceCatalogControl)
            .where(ComplianceCatalogControl.catalog_id == row.id)
            .order_by(ComplianceCatalogControl.position)
        )
    )
    _record(db, tenant, ctx, "catalog_export", row.id)
    db.commit()
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="controls-{row.framework}-r{row.revision}.csv"'
            ),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post(
    "/catalogs/{catalog_id}/offers",
    response_model=OwnListsOut,
    status_code=status.HTTP_201_CREATED,
)
def offer_list(
    catalog_id: uuid.UUID, body: OfferIn, tenant: Offer, db: DB, ctx: Ctx
) -> OwnListsOut:
    row = _own(db, tenant, catalog_id)
    audit = db.scalar(
        select(Audit).where(
            Audit.id == body.audit_id, Audit.client_organization_id == tenant.organization.id
        )
    )
    if audit is None:
        raise not_found()
    offered = lists.offer(db, row, audit, tenant.auth.user.id)
    if offered is not None:
        _record(db, tenant, ctx, "list_offer", row.id, audit_id=str(audit.id))
    db.commit()
    return _lists_out(db, tenant)


@router.post("/catalogs/{catalog_id}/offers/{offer_id}/withdraw", response_model=OwnListsOut)
def withdraw_offer(
    catalog_id: uuid.UUID, offer_id: uuid.UUID, tenant: Offer, db: DB, ctx: Ctx
) -> OwnListsOut:
    row = _own(db, tenant, catalog_id)
    o = db.scalar(
        select(ControlListOffer).where(
            ControlListOffer.id == offer_id, ControlListOffer.catalog_id == row.id
        )
    )
    if o is None:
        raise not_found()
    lists.withdraw(db, o, tenant.auth.user.id)
    _record(db, tenant, ctx, "list_offer_withdraw", row.id, audit_id=str(o.audit_id))
    db.commit()
    return _lists_out(db, tenant)


# --- the client's page ------------------------------------------------------------------------


@router.get("/overview", response_model=ComplianceOverview)
def compliance_overview(tenant: Reader, db: DB) -> ComplianceOverview:
    found = published.overview(db, tenant.organization.id)
    same = [(f.key, f.owner) for f in found]
    return ComplianceOverview(
        organization=audit_svc.org_ref(tenant.organization),
        frameworks=[
            PublishedFrameworkOut(
                key=f.key,
                name=f.name,
                version=f.version,
                owner=f.owner,
                other_versions=same.count((f.key, f.owner)) > 1,
                columns=[
                    ColumnOut(
                        audit=_audit_ref(x.audit, x.provider),
                        published_at=x.published_at,
                        report_id=x.report_id,
                        version_id=x.version_id,
                    )
                    for x in f.columns
                ],
                controls=[
                    PublishedControl(
                        id=cid,
                        title=title or None,
                        cells=[
                            CellOut.model_validate(cell)
                            if (cell := f.cells[cid].get(x.audit.id))
                            else None
                            for x in f.columns
                        ],
                    )
                    for cid, title in f.controls.items()
                ],
            )
            for f in found
        ],
    )


# --- the scope --------------------------------------------------------------------------------


@audit_router.get("/scope/frameworks", response_model=list[ScopeFrameworkOut])
def scope_frameworks(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[ScopeFrameworkOut]:
    audit = load_audit_access(db, auth, audit_id).audit
    return [
        ScopeFrameworkOut(
            key=f.key,
            name=f.name,
            owner=f.lists[0].owner if f.lists else None,
            has_list=bool(f.lists),
        )
        for f in lists.for_scope(db, audit)
    ]


# --- the team's pages -------------------------------------------------------------------------


def _team(db: Session, auth: CurrentAuth, audit_id: uuid.UUID) -> AuditAccess:
    access = load_audit_access(db, auth, audit_id)
    if not _provider(access):
        raise not_found()
    return access


def _list_out(x: lists.ControlList) -> ControlListOut:
    return ControlListOut(
        id=x.id,
        owner=x.owner,
        name=x.name,
        version=x.version,
        source=x.source,
        licence=x.licence,
        reviewed=x.reviewed,
        completeness=x.completeness,
        completeness_note=x.completeness_note,
        needs_interpretation=x.needs_interpretation,
    )


def _framework(f: svc.FrameworkState) -> dict[str, Any]:
    rows = f.assessable
    return {
        "key": f.key,
        "name": f.name,
        "in_scope": f.in_scope,
        "fixed": f.fixed,
        "lists": [_list_out(x) for x in f.lists],
        "current": _list_out(f.current) if f.current else None,
        "total": f.total,
        "assessed": f.assessed,
        "counts": f.counts,
        "no_source": sum(s.no_source for s in rows),
        "source_problems": sum(s.source_problem for s in rows),
        "unassessed": svc.unassessed(f),
    }


def _state(
    db: Session, audit: Audit, framework: str, list_id: str | None = None
) -> svc.FrameworkState:
    f = svc.frameworks(db, audit, only=framework, list_id=list_id)[0]
    if f.current is None:
        raise not_found()
    return f


@audit_router.get("/compliance", response_model=list[FrameworkOut])
def audit_frameworks(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[FrameworkOut]:
    audit = _team(db, auth, audit_id).audit
    return [FrameworkOut(**_framework(f)) for f in svc.frameworks(db, audit)]


@audit_router.get("/compliance/framework", response_model=FrameworkDetail)
def audit_framework(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    framework: Annotated[str, Query(max_length=32)],
    list_id: Annotated[str | None, Query(max_length=40)] = None,
) -> FrameworkDetail:
    """Every control with its status. ``list_id`` previews a list before the first
    assessment fixes one."""
    f = _state(db, _team(db, auth, audit_id).audit, framework, list_id)
    ids = {s.control.id for s in f.assessable}
    return FrameworkDetail(
        **_framework(f),
        controls=[
            ControlRow(
                id=s.control.id,
                title=s.control.title,
                heading=s.control.id not in ids,
                parent=s.control.parent,
                recommended=s.control.kind == ControlKind.RECOMMENDATION,
                status=s.status,
                assessment_id=s.assessment.id if s.assessment else None,
                assessed_at=s.assessment.assessed_at if s.assessment else None,
                sources=len(s.used),
                no_source=s.no_source,
                source_problem=s.source_problem,
                documents=s.documents,
                answers=s.answers,
                shared=s.shared is not None,
            )
            for s in f.controls
        ],
    )


def _views(db: Session, audit: Audit, rows: list[ComplianceAssessment]) -> list[AssessmentView]:
    used = sources.of(db, audit, rows)
    names = _names(db, {r.assessed_by_user_id for r in rows})
    return [
        AssessmentView(
            **_assessment_out(r, names).model_dump(),
            sources=[SourceOut.model_validate(u) for u in used[r.id]],
            no_source=r.status in NEEDS_SOURCE and not used[r.id],
        )
        for r in rows
    ]


@audit_router.get("/compliance/control", response_model=ControlDetail)
def audit_control(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    framework: Annotated[str, Query(max_length=32)],
    control_id: Annotated[str, Query(max_length=40)],
    list_id: Annotated[str | None, Query(max_length=40)] = None,
) -> ControlDetail:
    """One control: the current conclusion and the earlier ones, with their sources."""
    access = _team(db, auth, audit_id)
    audit = access.audit
    f = _state(db, audit, framework, list_id)
    s = next((s for s in f.assessable if s.control.id == control_id), None)
    if s is None or f.current is None:
        raise not_found()
    running = audit.status not in TERMINAL_STATUSES
    documents = []
    for ln, share in library.links_for_target(
        db, audit, LinkKind.COMPLIANCE, framework=framework, control_id=control_id
    ):
        documents.append(
            LinkedDocumentOut(
                share_id=share.id,
                label=library.share_label(db, audit, share.id) or "",
                status=share.status,
                note=ln.note,
            )
        )
    return ControlDetail(
        framework=FrameworkOut(**_framework(f)),
        id=s.control.id,
        title=s.control.title,
        body=s.control.body,
        status=s.status,
        can_assess=running and access.can(Permission.COMPLIANCE_ASSESS),
        can_verify=running and access.can(Permission.FINDING_REVIEW),
        history=_views(db, audit, svc.history(db, audit, framework, control_id)),
        documents=documents,
        answers=[
            LinkedAnswerOut(**row)
            for row in questionnaires.linked_answers(db, audit, framework, control_id)
        ],
        related=[
            RelatedOut.model_validate(r) for r in svc.related(db, audit, f.current, control_id)
        ],
        shared=_team_out(audit, s.shared) if s.shared else None,
    )


@audit_router.get("/compliance/sources", response_model=SourceChoices)
def source_choices(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> SourceChoices:
    """What a conclusion may rest on now, to choose from."""
    audit = _team(db, auth, audit_id).audit

    def out(found: list[sources.Candidate]) -> list[SourceChoice]:
        return [SourceChoice(id=c.id, label=c.label, on=c.on, text=c.text) for c in found]

    return SourceChoices(
        evidence=out(sources.evidence(db, audit)),
        documents=out(sources.documents(db, audit)),
        answers=out(sources.answers(db, audit)),
    )


@audit_router.post(
    "/compliance/not-applicable",
    response_model=list[AssessmentOut],
    status_code=status.HTTP_201_CREATED,
)
def not_applicable(
    audit_id: uuid.UUID, body: NotApplicableIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> list[AssessmentOut]:
    """Several controls that do not apply for the same written reason. All or none."""
    access = _team(db, auth, audit_id)
    access.require(Permission.COMPLIANCE_ASSESS, db, ctx)
    rows = svc.assess(
        db,
        access.audit,
        auth.user.id,
        framework=body.framework,
        list_id=body.list_id,
        control_ids=body.control_ids,
        entry=svc.Entry(ComplianceStatus.NOT_APPLICABLE, body.justification),
    )
    for row in rows:
        _log(
            db,
            access,
            ctx,
            "compliance.assess",
            "compliance_assessment",
            row.id,
            {"framework": row.framework, "control_id": row.control_id, "status": row.status.value},
        )
    db.commit()
    names = _names(db, {auth.user.id})
    return [_assessment_out(r, names) for r in rows]


@audit_router.get("/compliance/before-completion", response_model=list[BeforeFramework])
def compliance_before_completion(
    audit_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[BeforeFramework]:
    """What to look at before the audit is completed. A list to read, not a condition."""
    audit = _team(db, auth, audit_id).audit

    def refs(rows: list[lists.Control]) -> list[ControlRef]:
        return [ControlRef(id=c.id, title=c.title) for c in rows]

    return [
        BeforeFramework(
            key=b.key,
            name=b.name,
            unassessed=b.unassessed,
            total=b.total,
            not_assessed=refs(b.not_assessed),
            no_source=refs(b.no_source),
            source_problem=refs(b.source_problem),
            gaps=[
                GapRef(id=s.control.id, title=s.control.title, status=s.status, published=told)
                for s, told in b.gaps
            ],
        )
        for b in svc.before_completion(db, audit)
    ]
