"""Risk register API (Sprint 09): methodology library and the audit's risk register.

Methodologies: organisation-level, provider side only; reading and authoring need
``risk:manage`` in the methodology's provider organisation (``org_admin``,
``lead_auditor``); anyone else gets 404.

Register: every endpoint loads the audit through ``load_audit_access`` (404 for
outsiders) and checks the permission server-side: provider ``risk:manage``
(team-gated), independent reviewer ``risk:approve``, client ``risk:respond``. The
client sees the register only once it is shared, and never a risk that has not been
assessed, internal sources, rating rationales or the history. Every write locks the
register row, is recorded in the audit log and in ``risk_events``.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import WriteLimit
from app.api.routes.operations import _client_view, _history_out, _log, _writable
from app.core.errors import AppError, not_found
from app.core.rbac import OrganizationKind, Permission, has_permission
from app.core.risks import (
    CLIENT_VISIBLE_RISK,
    MethodologyStatus,
    RegisterStatus,
    UpdateStatus,
)
from app.models import (
    AuditRisk,
    RiskAcceptance,
    RiskClientUpdate,
    RiskMethodology,
    RiskMethodologyVersion,
    RiskRegister,
    RiskSource,
)
from app.schemas.audits import UserRef
from app.schemas.client_risks import SeenEntry
from app.schemas.operations import HistoryOut
from app.schemas.risks import (
    AcceptanceIn,
    AcceptanceOut,
    ClientUpdateIn,
    ClientUpdateOut,
    ControlRef,
    DecisionIn,
    MethodologyCreate,
    MethodologyOut,
    MethodologyVersionOut,
    MethodologyVersionSave,
    MethodologyVersionSummary,
    PublishedMethodologyOut,
    Rating,
    RatingIn,
    RatingOut,
    RegisterCreate,
    RegisterOut,
    RevisionIn,
    RiskCreate,
    RiskDetail,
    RiskOut,
    RiskUpdate,
    SourceIn,
    SourceOut,
    SuggestionOut,
    TransitionIn,
    UpdateReviewIn,
    VersionIn,
)
from app.services import audits as svc
from app.services import contestations
from app.services.audit import record_event
from app.services.engagement_access import AuditAccess, active_role_in, load_audit_access
from app.services.operations.common import idempotency_key
from app.services.risks import following
from app.services.risks import methodologies as meth
from app.services.risks import register as reg_svc

methodology_router = APIRouter(tags=["risks"], dependencies=[WriteLimit])
router = APIRouter(prefix="/audits/{audit_id}", tags=["risks"], dependencies=[WriteLimit])


# ---------------------------------------------------------------------------
# Methodology library
# ---------------------------------------------------------------------------


def _manager_orgs(auth: Any) -> list[uuid.UUID]:
    out = []
    for m in auth.memberships:
        role = active_role_in(auth, m.organization_id)
        if (
            role is not None
            and m.organization.kind == OrganizationKind.PROVIDER
            and has_permission(role, Permission.RISK_MANAGE)
        ):
            out.append(m.organization_id)
    return out


def _methodology(
    db: Session, auth: Any, methodology_id: uuid.UUID, *, lock: bool = False
) -> RiskMethodology:
    stmt = select(RiskMethodology).where(
        RiskMethodology.id == methodology_id,
        RiskMethodology.organization_id.in_(_manager_orgs(auth)),
    )
    if lock:
        stmt = stmt.with_for_update()
    row = db.scalar(stmt)
    if row is None:
        raise not_found()
    return row


def _mversion(
    db: Session, m: RiskMethodology, version_id: uuid.UUID, *, lock: bool = False
) -> RiskMethodologyVersion:
    stmt = select(RiskMethodologyVersion).where(
        RiskMethodologyVersion.id == version_id,
        RiskMethodologyVersion.methodology_id == m.id,
        RiskMethodologyVersion.organization_id == m.organization_id,
    )
    if lock:
        stmt = stmt.with_for_update()
    row = db.scalar(stmt)
    if row is None:
        raise not_found()
    return row


def _methodology_out(db: Session, m: RiskMethodology) -> MethodologyOut:
    refs = svc.user_refs(db, [m.created_by_user_id])
    return MethodologyOut(
        id=m.id,
        organization_id=m.organization_id,
        name=m.name,
        archived=m.archived,
        created_by=refs.get(m.created_by_user_id) if m.created_by_user_id else None,
        created_at=m.created_at,
        versions=[
            MethodologyVersionSummary(
                id=v.id,
                number=v.number,
                status=v.status,
                title=v.definition["title"],
                published_at=v.published_at,
            )
            for v in meth.versions(db, m.id)
        ],
    )


def _mversion_out(db: Session, v: RiskMethodologyVersion) -> MethodologyVersionOut:
    refs = svc.user_refs(db, [v.published_by_user_id])
    return MethodologyVersionOut(
        id=v.id,
        methodology_id=v.methodology_id,
        number=v.number,
        status=v.status,
        revision=v.revision,
        definition=v.definition,
        definition_sha256=v.definition_sha256,
        published_at=v.published_at,
        published_by=refs.get(v.published_by_user_id) if v.published_by_user_id else None,
        retired_at=v.retired_at,
        created_at=v.created_at,
        updated_at=v.updated_at,
    )


def _org_event(
    db: Session, auth: Any, ctx: Ctx, action: str, m: RiskMethodology, **details: Any
) -> None:
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=m.organization_id,
        target_type="risk_methodology",
        target_id=m.id,
        details=details,
    )


@methodology_router.get("/risk-methodologies", response_model=list[MethodologyOut])
def list_methodologies(
    auth: CurrentAuth, db: DB, include_archived: bool = False
) -> list[MethodologyOut]:
    stmt = select(RiskMethodology).where(RiskMethodology.organization_id.in_(_manager_orgs(auth)))
    if not include_archived:
        stmt = stmt.where(RiskMethodology.archived.is_(False))
    rows = db.scalars(stmt.order_by(RiskMethodology.created_at.desc()).limit(200))
    return [_methodology_out(db, m) for m in rows]


@methodology_router.post(
    "/organizations/{org_id}/risk-methodologies",
    response_model=MethodologyOut,
    status_code=status.HTTP_201_CREATED,
)
def create_methodology(
    org_id: uuid.UUID, body: MethodologyCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> MethodologyOut:
    role = active_role_in(auth, org_id)
    membership = next((m for m in auth.memberships if m.organization_id == org_id), None)
    if role is None or membership is None:
        raise not_found()
    if membership.organization.kind != OrganizationKind.PROVIDER or not has_permission(
        role, Permission.RISK_MANAGE
    ):
        record_event(
            db,
            action="authz.denied",
            outcome="denied",
            ctx=ctx,
            actor_user_id=auth.user.id,
            organization_id=org_id,
            details={"permission": Permission.RISK_MANAGE.value},
            commit=True,
        )
        raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)
    m, _v = meth.create(
        db,
        org_id,
        auth.user.id,
        name=body.name,
        definition=body.definition,
        from_starter=body.from_starter,
    )
    _org_event(db, auth, ctx, "risk.methodology_create", m, from_starter=body.from_starter)
    db.commit()
    return _methodology_out(db, m)


@methodology_router.get("/risk-methodologies/{methodology_id}", response_model=MethodologyOut)
def get_methodology(methodology_id: uuid.UUID, auth: CurrentAuth, db: DB) -> MethodologyOut:
    return _methodology_out(db, _methodology(db, auth, methodology_id))


@methodology_router.get(
    "/risk-methodologies/{methodology_id}/versions/{version_id}",
    response_model=MethodologyVersionOut,
)
def get_methodology_version(
    methodology_id: uuid.UUID, version_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> MethodologyVersionOut:
    m = _methodology(db, auth, methodology_id)
    return _mversion_out(db, _mversion(db, m, version_id))


@methodology_router.put(
    "/risk-methodologies/{methodology_id}/versions/{version_id}",
    response_model=MethodologyVersionOut,
)
def save_methodology_version(
    methodology_id: uuid.UUID,
    version_id: uuid.UUID,
    body: MethodologyVersionSave,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> MethodologyVersionOut:
    m = _methodology(db, auth, methodology_id, lock=True)
    v = _mversion(db, m, version_id, lock=True)
    meth.save_draft(db, m, v, auth.user.id, body.definition, body.revision)
    _org_event(db, auth, ctx, "risk.methodology_save", m, version=v.number)
    db.commit()
    return _mversion_out(db, v)


@methodology_router.post(
    "/risk-methodologies/{methodology_id}/versions/{version_id}/publish",
    response_model=MethodologyVersionOut,
)
def publish_methodology_version(
    methodology_id: uuid.UUID,
    version_id: uuid.UUID,
    body: RevisionIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> MethodologyVersionOut:
    m = _methodology(db, auth, methodology_id, lock=True)
    v = _mversion(db, m, version_id, lock=True)
    meth.publish(db, m, v, auth.user.id, body.revision)
    _org_event(
        db, auth, ctx, "risk.methodology_publish", m, version=v.number, sha256=v.definition_sha256
    )
    db.commit()
    return _mversion_out(db, v)


@methodology_router.post(
    "/risk-methodologies/{methodology_id}/versions/{version_id}/retire",
    response_model=MethodologyVersionOut,
)
def retire_methodology_version(
    methodology_id: uuid.UUID, version_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> MethodologyVersionOut:
    m = _methodology(db, auth, methodology_id, lock=True)
    v = _mversion(db, m, version_id, lock=True)
    meth.retire(db, m, v, auth.user.id)
    _org_event(db, auth, ctx, "risk.methodology_retire", m, version=v.number)
    db.commit()
    return _mversion_out(db, v)


@methodology_router.post(
    "/risk-methodologies/{methodology_id}/versions",
    response_model=MethodologyVersionOut,
    status_code=status.HTTP_201_CREATED,
)
def new_methodology_version(
    methodology_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> MethodologyVersionOut:
    m = _methodology(db, auth, methodology_id, lock=True)
    v = meth.new_draft(db, m, auth.user.id)
    _org_event(db, auth, ctx, "risk.methodology_new_version", m, version=v.number)
    db.commit()
    return _mversion_out(db, v)


@methodology_router.post(
    "/risk-methodologies/{methodology_id}/archive", response_model=MethodologyOut
)
def archive_methodology(
    methodology_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> MethodologyOut:
    m = _methodology(db, auth, methodology_id, lock=True)
    meth.archive(db, m, auth.user.id)
    _org_event(db, auth, ctx, "risk.methodology_archive", m)
    db.commit()
    return _methodology_out(db, m)


@methodology_router.get(
    "/risk-methodologies/{methodology_id}/history", response_model=list[HistoryOut]
)
def methodology_history(methodology_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[HistoryOut]:
    m = _methodology(db, auth, methodology_id)
    return _history_out(db, meth.history(db, m.id))


# ---------------------------------------------------------------------------
# The audit's register
# ---------------------------------------------------------------------------


def _register(db: Session, access: AuditAccess, *, lock: bool = False) -> RiskRegister:
    reg = reg_svc.register_of(db, access.audit, lock=lock)
    if reg is None or (_client_view(access) and reg.status != RegisterStatus.SHARED):
        raise not_found()
    if lock:
        # The audit may have ended while this request waited for the register (Sprint 14:
        # its risks are then already in the client's list).
        db.refresh(access.audit)
        _writable(access)
    return reg


def _risk(
    db: Session, access: AuditAccess, reg: RiskRegister, risk_id: uuid.UUID, *, lock: bool = False
) -> AuditRisk:
    stmt = select(AuditRisk).where(
        AuditRisk.id == risk_id,
        AuditRisk.register_id == reg.id,
        AuditRisk.audit_id == access.audit.id,
        AuditRisk.client_organization_id == access.audit.client_organization_id,
    )
    if lock:
        stmt = stmt.with_for_update()
    r = db.scalar(stmt)
    if r is None or (_client_view(access) and r.status not in CLIENT_VISIBLE_RISK):
        raise not_found()
    return r


def _ref(refs: dict[uuid.UUID, UserRef], uid: uuid.UUID | None) -> UserRef | None:
    return refs.get(uid) if uid else None


def _acceptance_out(a: RiskAcceptance, refs: dict[uuid.UUID, UserRef]) -> AcceptanceOut:
    return AcceptanceOut(
        id=a.id,
        level=a.level,
        requires_approval=a.requires_approval,
        justification=a.justification,
        review_until=a.review_until,
        status=a.status,
        requested_by=_ref(refs, a.requested_by_user_id),
        requested_at=a.requested_at,
        decided_by=_ref(refs, a.decided_by_user_id),
        decided_at=a.decided_at,
        decision_note=a.decision_note,
    )


def _rating(likelihood: int | None, impact: int | None, level: Any) -> Rating | None:
    if likelihood is None or impact is None or level is None:
        return None
    return Rating(likelihood=likelihood, impact=impact, level=level)


def _risk_outs(db: Session, access: AuditAccess, risks: list[AuditRisk]) -> list[RiskOut]:
    client = _client_view(access)
    ids = [r.id for r in risks]
    sources = reg_svc.sources_of(db, ids)
    pending = {
        a.risk_id: a
        for a in db.scalars(
            select(RiskAcceptance).where(
                RiskAcceptance.risk_id.in_(ids), RiskAcceptance.status == "PENDING"
            )
        )
    }
    proposals: dict[uuid.UUID, int] = {}
    for u in db.scalars(
        select(RiskClientUpdate).where(
            RiskClientUpdate.risk_id.in_(ids), RiskClientUpdate.status == UpdateStatus.OPEN
        )
    ):
        proposals[u.risk_id] = proposals.get(u.risk_id, 0) + 1
    uids: list[uuid.UUID | None] = [r.owner_user_id for r in risks]
    uids += [s.added_by_user_id for ss in sources.values() for s in ss]
    uids += [a.requested_by_user_id for a in pending.values()]
    refs = svc.user_refs(db, uids)
    # Sprint 11: badge only; the level never changes because a source is contested.
    contested = contestations.open_targets(db, risks[0].audit_id) if risks else set()
    # Sprint 14: the entry of the client's list a risk assesses again.
    carried = (
        following.origins(db, access.audit) if any(r.origin_client_risk_id for r in risks) else {}
    )
    out = []
    for r in risks:
        srcs = sources.get(r.id, [])
        if client:
            srcs = [s for s in srcs if reg_svc.client_visible_source(db, s)]
        out.append(
            RiskOut(
                id=r.id,
                number=r.number,
                label=reg_svc.label(r),
                title=r.title,
                description=r.description,
                threat=r.threat,
                vulnerability=r.vulnerability,
                consequence=r.consequence,
                categories=r.categories,
                asset_ids=[uuid.UUID(a) for a in r.asset_ids],
                existing_controls=r.existing_controls,
                control_refs=[ControlRef(**c) for c in r.control_refs],
                inherent=_rating(r.inherent_likelihood, r.inherent_impact, r.inherent_level),
                residual=_rating(r.residual_likelihood, r.residual_impact, r.residual_level),
                treatment=r.treatment,
                treatment_plan=r.treatment_plan,
                owner=_ref(refs, r.owner_user_id),
                due_date=r.due_date,
                status=r.status,
                closed_reason=r.closed_reason,
                version=r.version,
                created_at=r.created_at,
                updated_at=r.updated_at,
                sources=[
                    SourceOut(
                        id=s.id,
                        kind=s.kind,
                        source_id=s.source_id,
                        label=s.label,
                        note=None if client else s.note,
                        added_by=None if client else _ref(refs, s.added_by_user_id),
                        added_at=s.added_at,
                        contested=s.source_id in contested,
                    )
                    for s in srcs
                ],
                pending_acceptance=(
                    _acceptance_out(pending[r.id], refs) if r.id in pending else None
                ),
                open_proposals=proposals.get(r.id, 0),
                origin_id=r.origin_client_risk_id if client else None,
                origin=SeenEntry.model_validate(carried[r.id]) if r.id in carried else None,
            )
        )
    return out


def _detail(db: Session, access: AuditAccess, r: AuditRisk) -> RiskDetail:
    base = _risk_outs(db, access, [r])[0]
    client = _client_view(access)
    ratings = [] if client else reg_svc.ratings_of(db, r)
    accs = reg_svc.acceptances_of(db, r)
    updates = reg_svc.updates_of(db, r)
    refs = svc.user_refs(
        db,
        [x.rated_by_user_id for x in ratings]
        + [a.requested_by_user_id for a in accs]
        + [a.decided_by_user_id for a in accs]
        + [u.author_user_id for u in updates]
        + [u.reviewed_by_user_id for u in updates],
    )
    return RiskDetail(
        **base.model_dump(),
        ratings=[
            RatingOut(
                kind=x.kind,
                likelihood=x.likelihood,
                impact=x.impact,
                level=x.level,
                rationale=x.rationale,
                rated_by=_ref(refs, x.rated_by_user_id),
                created_at=x.created_at,
            )
            for x in ratings
        ],
        acceptances=[_acceptance_out(a, refs) for a in accs],
        updates=[
            ClientUpdateOut(
                id=u.id,
                kind=u.kind,
                body=u.body,
                proposed_treatment=u.proposed_treatment,
                proposed_due_date=u.proposed_due_date,
                status=u.status,
                author=_ref(refs, u.author_user_id),
                created_at=u.created_at,
                reviewed_by=None if client else _ref(refs, u.reviewed_by_user_id),
                reviewed_at=u.reviewed_at,
                review_note=u.review_note,
            )
            for u in updates
        ],
    )


def _register_out(db: Session, access: AuditAccess, reg: RiskRegister) -> RegisterOut:
    v = reg_svc.version_of(db, reg)
    m = db.get(RiskMethodology, v.methodology_id)
    risks = reg_svc.risks_of(db, reg, client=_client_view(access))
    return RegisterOut(
        id=reg.id,
        status=reg.status,
        version=reg.version,
        shared_at=reg.shared_at,
        methodology_version=_mversion_out(db, v),
        methodology_name=m.name if m else "",
        maps=reg_svc.maps(v.definition, risks),
        counts=reg_svc.level_counts(risks),
        risks=_risk_outs(db, access, risks),
    )


def _provider_read(access: AuditAccess) -> None:
    if _client_view(access):
        raise not_found()


@router.get("/risk-methodology-versions", response_model=list[PublishedMethodologyOut])
def published_methodologies(
    audit_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> list[PublishedMethodologyOut]:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    rows = db.execute(
        select(RiskMethodologyVersion, RiskMethodology)
        .join(RiskMethodology, RiskMethodology.id == RiskMethodologyVersion.methodology_id)
        .where(
            RiskMethodologyVersion.organization_id == access.audit.provider_organization_id,
            RiskMethodologyVersion.status == MethodologyStatus.PUBLISHED,
            RiskMethodology.archived.is_(False),
        )
        .order_by(RiskMethodology.name, RiskMethodologyVersion.number.desc())
    )
    return [
        PublishedMethodologyOut(
            id=v.id,
            methodology_id=m.id,
            methodology_name=m.name,
            number=v.number,
            title=v.definition["title"],
        )
        for v, m in rows
    ]


@router.get("/risk-register", response_model=RegisterOut)
def get_register(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> RegisterOut:
    access = load_audit_access(db, auth, audit_id)
    return _register_out(db, access, _register(db, access))


@router.post("/risk-register", response_model=RegisterOut, status_code=status.HTTP_201_CREATED)
def create_register(
    audit_id: uuid.UUID, body: RegisterCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> RegisterOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    version = db.get(RiskMethodologyVersion, body.methodology_version_id)
    if version is None:
        raise AppError("risk.invalid_methodology_version", status.HTTP_422_UNPROCESSABLE_CONTENT)
    reg = reg_svc.create_register(db, access.audit, auth.user.id, version)
    _log(db, access, ctx, "risk.register_create", "risk_register", reg.id,
         {"methodology_version_id": str(version.id)})  # fmt: skip
    db.commit()
    return _register_out(db, access, reg)


@router.post("/risk-register/share", response_model=RegisterOut)
def share_register(
    audit_id: uuid.UUID, body: VersionIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> RegisterOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    reg_svc.share(db, access.audit, reg, auth.user.id, body.version)
    _log(db, access, ctx, "risk.register_share", "risk_register", reg.id)
    db.commit()
    return _register_out(db, access, reg)


@router.get("/risk-register/history", response_model=list[HistoryOut])
def register_history(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[HistoryOut]:
    access = load_audit_access(db, auth, audit_id)
    _provider_read(access)
    return _history_out(db, reg_svc.history(db, _register(db, access)))


@router.get("/risk-register/suggestions", response_model=list[SuggestionOut])
def register_suggestions(
    audit_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> list[SuggestionOut]:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _register(db, access)
    return [SuggestionOut(**s) for s in reg_svc.suggestions(db, access.audit)]


@router.post("/risks", response_model=RiskDetail, status_code=status.HTTP_201_CREATED)
def create_risk(
    audit_id: uuid.UUID,
    body: RiskCreate,
    request: Request,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    fields = body.model_dump(exclude_unset=True, mode="python")
    if "control_refs" in fields and fields["control_refs"] is not None:
        fields["control_refs"] = [dict(c) for c in fields["control_refs"]]
    r, created = reg_svc.create_risk(
        db, access.audit, reg, auth.user.id, fields, idempotency_key=idempotency_key(request)
    )
    if created:
        _log(db, access, ctx, "risk.create", "audit_risk", r.id, {"number": r.number})
    db.commit()
    return _detail(db, access, r)


@router.get("/risks/{risk_id}", response_model=RiskDetail)
def get_risk(audit_id: uuid.UUID, risk_id: uuid.UUID, auth: CurrentAuth, db: DB) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    reg = _register(db, access)
    return _detail(db, access, _risk(db, access, reg, risk_id))


@router.patch("/risks/{risk_id}", response_model=RiskDetail)
def update_risk(
    audit_id: uuid.UUID, risk_id: uuid.UUID, body: RiskUpdate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    r = _risk(db, access, reg, risk_id, lock=True)
    fields = body.model_dump(exclude_unset=True, mode="python")
    version = fields.pop("version")
    if "control_refs" in fields and fields["control_refs"] is not None:
        fields["control_refs"] = [dict(c) for c in fields["control_refs"]]
    if fields.get("title", "") is None:
        raise AppError("risk.invalid_title", status.HTTP_422_UNPROCESSABLE_CONTENT)
    for key in ("categories", "asset_ids", "control_refs"):
        if key in fields and fields[key] is None:
            fields[key] = []
    reg_svc.update_risk(db, access.audit, reg, r, auth.user.id, fields, version)
    _log(db, access, ctx, "risk.update", "audit_risk", r.id, {"fields": sorted(fields)})
    db.commit()
    return _detail(db, access, r)


@router.post("/risks/{risk_id}/ratings", response_model=RiskDetail)
def rate_risk(
    audit_id: uuid.UUID, risk_id: uuid.UUID, body: RatingIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    r = _risk(db, access, reg, risk_id, lock=True)
    reg_svc.rate(
        db,
        reg,
        r,
        auth.user.id,
        kind=body.kind,
        likelihood=body.likelihood,
        impact=body.impact,
        rationale=body.rationale,
        expected=body.version,
    )
    _log(db, access, ctx, "risk.rate", "audit_risk", r.id, {"kind": body.kind})
    db.commit()
    return _detail(db, access, r)


@router.post("/risks/{risk_id}/status", response_model=RiskDetail)
def transition_risk(
    audit_id: uuid.UUID,
    risk_id: uuid.UUID,
    body: TransitionIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    r = _risk(db, access, reg, risk_id, lock=True)
    before = r.status.value
    reg_svc.transition(db, reg, r, auth.user.id, body.status, body.note, body.version)
    _log(db, access, ctx, "risk.status", "audit_risk", r.id,
         {"from": before, "to": r.status.value})  # fmt: skip
    db.commit()
    return _detail(db, access, r)


@router.post("/risks/{risk_id}/sources", response_model=RiskDetail)
def add_source(
    audit_id: uuid.UUID, risk_id: uuid.UUID, body: SourceIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    r = _risk(db, access, reg, risk_id, lock=True)
    s = reg_svc.add_source(
        db, access.audit, reg, r, auth.user.id, body.kind, body.source_id, body.note
    )
    _log(db, access, ctx, "risk.source_add", "audit_risk", r.id,
         {"kind": s.kind.value, "source_id": str(s.source_id)})  # fmt: skip
    db.commit()
    return _detail(db, access, r)


@router.post("/risks/{risk_id}/sources/{source_id}/remove", response_model=RiskDetail)
def remove_source(
    audit_id: uuid.UUID,
    risk_id: uuid.UUID,
    source_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    r = _risk(db, access, reg, risk_id, lock=True)
    s = db.scalar(select(RiskSource).where(RiskSource.id == source_id, RiskSource.risk_id == r.id))
    if s is None:
        raise not_found()
    reg_svc.remove_source(db, reg, r, s, auth.user.id)
    _log(db, access, ctx, "risk.source_remove", "audit_risk", r.id, {"source": str(s.id)})
    db.commit()
    return _detail(db, access, r)


@router.post("/risks/{risk_id}/acceptance", response_model=RiskDetail)
def request_acceptance(
    audit_id: uuid.UUID,
    risk_id: uuid.UUID,
    body: AcceptanceIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_RESPOND, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    r = _risk(db, access, reg, risk_id, lock=True)
    acc = reg_svc.request_acceptance(
        db,
        access.audit,
        reg,
        r,
        auth.user.id,
        justification=body.justification,
        review_until=body.review_until,
        expected=body.version,
    )
    _log(db, access, ctx, "risk.acceptance_request", "audit_risk", r.id,
         {"level": acc.level.value, "requires_approval": acc.requires_approval})  # fmt: skip
    db.commit()
    return _detail(db, access, r)


@router.post("/risks/{risk_id}/acceptance/decision", response_model=RiskDetail)
def decide_acceptance(
    audit_id: uuid.UUID,
    risk_id: uuid.UUID,
    body: DecisionIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_APPROVE, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    r = _risk(db, access, reg, risk_id, lock=True)
    acc = reg_svc.decide_acceptance(
        db, access.audit, reg, r, auth.user.id, approve=body.decision == "approve", note=body.note
    )
    _log(db, access, ctx, "risk.acceptance_decision", "audit_risk", r.id,
         {"decision": acc.status.value})  # fmt: skip
    db.commit()
    return _detail(db, access, r)


@router.post("/risks/{risk_id}/updates", response_model=RiskDetail)
def post_update(
    audit_id: uuid.UUID,
    risk_id: uuid.UUID,
    body: ClientUpdateIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_RESPOND, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    r = _risk(db, access, reg, risk_id, lock=True)
    u = reg_svc.client_update(
        db,
        access.audit,
        reg,
        r,
        auth.user.id,
        kind=body.kind,
        body=body.body,
        proposed_treatment=body.proposed_treatment,
        proposed_due_date=body.proposed_due_date,
    )
    _log(db, access, ctx, "risk.client_update", "audit_risk", r.id, {"kind": u.kind.value})
    db.commit()
    return _detail(db, access, r)


@router.post("/risks/{risk_id}/updates/{update_id}/review", response_model=RiskDetail)
def review_update(
    audit_id: uuid.UUID,
    risk_id: uuid.UUID,
    update_id: uuid.UUID,
    body: UpdateReviewIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RiskDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.RISK_MANAGE, db, ctx)
    _writable(access)
    reg = _register(db, access, lock=True)
    r = _risk(db, access, reg, risk_id, lock=True)
    u = db.scalar(
        select(RiskClientUpdate)
        .where(RiskClientUpdate.id == update_id, RiskClientUpdate.risk_id == r.id)
        .with_for_update()
    )
    if u is None:
        raise not_found()
    reg_svc.review_update(
        db, reg, r, u, auth.user.id, apply=body.decision == "apply", note=body.note,
        expected=body.version,
    )  # fmt: skip
    _log(db, access, ctx, "risk.client_update_review", "audit_risk", r.id,
         {"decision": u.status.value})  # fmt: skip
    db.commit()
    return _detail(db, access, r)


@router.get("/risks/{risk_id}/history", response_model=list[HistoryOut])
def risk_history(
    audit_id: uuid.UUID, risk_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[HistoryOut]:
    access = load_audit_access(db, auth, audit_id)
    _provider_read(access)
    reg = _register(db, access)
    r = _risk(db, access, reg, risk_id)
    return _history_out(db, reg_svc.history(db, reg, r))
