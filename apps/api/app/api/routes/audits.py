"""Audit engagements: list/search/paginate, create, edit, status transitions, history and
the active-testing authorization gate."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, status
from sqlalchemy import Select, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import aliased

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.listing import cap
from app.api.ratelimit import WriteLimit
from app.core.audit_domain import AUDIT_PROGRESS, AUDIT_TRANSITIONS, AuditStatus, NotificationKind
from app.core.errors import AppError
from app.core.rbac import OrganizationKind, Permission, has_permission
from app.core.retention import hold_label
from app.models import Asset, Audit, AuditEvent, Organization
from app.schemas.audits import (
    AuditCreate,
    AuditDetail,
    AuditOut,
    AuditPermissions,
    AuditTransition,
    AuditUpdate,
    AuthorizationSummary,
    GateAssetResult,
    GateCheckOut,
    GateOut,
    HistoryItem,
    LegalHoldFlag,
    Page,
    ScopeSummary,
    UserRef,
)
from app.services import audits as svc
from app.services import notifications, teams, testing_gate
from app.services.engagement_access import (
    AuditAccess,
    active_role_in,
    deny,
    is_linked,
    load_audit_access,
    team_role_of,
)
from app.services.retention import holds
from app.services.security_log import reading

router = APIRouter(prefix="/audits", tags=["audits"], dependencies=[WriteLimit])


def _visible_audits(auth: CurrentAuth) -> Select[Audit]:
    stmt = select(Audit)
    if auth.user.is_platform_admin:
        return stmt
    org_ids = [
        m.organization_id for m in auth.memberships if m.is_active and m.organization.is_active
    ]
    return stmt.where(
        or_(
            Audit.provider_organization_id.in_(org_ids),
            Audit.client_organization_id.in_(org_ids),
        )
    )


def _out(audit: Audit) -> AuditOut:
    return AuditOut(
        id=audit.id,
        reference=audit.reference,
        title=audit.title,
        description=audit.description,
        status=audit.status,
        provider_organization=svc.org_ref(audit.provider_organization),
        client_organization=svc.org_ref(audit.client_organization),
        lead_auditor=UserRef(
            id=audit.lead_auditor.id,
            full_name=audit.lead_auditor.full_name,
            email=audit.lead_auditor.email,
        ),
        start_date=audit.start_date,
        end_date=audit.end_date,
        status_changed_at=audit.status_changed_at,
        cancellation_reason=audit.cancellation_reason,
        created_at=audit.created_at,
        updated_at=audit.updated_at,
    )


def _detail(db: DB, access: AuditAccess) -> AuditDetail:
    audit = access.audit
    approved = testing_gate.approved_scope(db, audit.id)
    open_v = svc.open_scope(db, audit.id)
    auths = svc.authorizations_of(db, audit.id)
    active = testing_gate.active_authorization(db, audit, approved)
    return AuditDetail(
        **_out(audit).model_dump(),
        viewer_side=access.side,
        permissions=AuditPermissions(
            manage=access.can(Permission.AUDIT_MANAGE),
            manage_scope=access.can(Permission.SCOPE_MANAGE),
            approve_scope=access.can(Permission.SCOPE_APPROVE),
            manage_authorization=access.can(Permission.AUTHORIZATION_MANAGE),
            approve_authorization=access.can(Permission.AUTHORIZATION_APPROVE),
            manage_assets=access.can(Permission.ASSET_MANAGE),
            verify_assets=access.can(Permission.ASSET_VERIFY),
            manage_team=access.can(Permission.TEAM_MANAGE),
            review=access.can(Permission.AUDIT_REVIEW),
            technical_execute=access.can(Permission.TECHNICAL_EXECUTE),
            technical_stop=access.can(Permission.TECHNICAL_STOP),
            technical_consent=access.can(Permission.TECHNICAL_CONSENT),
            review_findings=access.can(Permission.FINDING_REVIEW),
            manage_reports=access.can(Permission.REPORT_MANAGE),
            assess_compliance=access.can(Permission.COMPLIANCE_ASSESS),
            manage_tasks=access.can(Permission.TASK_MANAGE),
            work_tasks=access.can(Permission.TASK_WORK),
            manage_calendar=access.can(Permission.CALENDAR_MANAGE),
            manage_requests=access.can(Permission.REQUEST_MANAGE),
            respond_requests=access.can(Permission.REQUEST_RESPOND),
            post_messages=access.can(Permission.MESSAGE_POST),
            remediate=access.can(Permission.VULN_REMEDIATE),
            manage_questionnaires=access.can(Permission.QUESTIONNAIRE_MANAGE),
            answer_questionnaires=access.can(Permission.QUESTIONNAIRE_ANSWER),
            manage_risks=access.can(Permission.RISK_MANAGE),
            approve_risks=access.can(Permission.RISK_APPROVE),
            respond_risks=access.can(Permission.RISK_RESPOND),
            manage_documents=access.can(Permission.DOCUMENT_MANAGE),
            review_documents=access.can(Permission.DOCUMENT_REVIEW),
            contest_findings=access.can(Permission.FINDING_CONTEST),
            respond_contestations=access.can(Permission.FINDING_CONTEST_RESPOND),
            decide_contestations=access.can(Permission.FINDING_CONTEST_DECIDE),
        ),
        allowed_transitions=svc.allowed_transitions(db, access),
        progress=list(AUDIT_PROGRESS),
        legal_holds=[
            LegalHoldFlag(label=hold_label(h.number), scope=h.scope, since=h.placed_at)
            for h in holds.blocking(db, audit)
        ],
        scope=ScopeSummary(
            approved_version=approved.version if approved else None,
            open_version=open_v.version if open_v else None,
            open_status=open_v.status if open_v else None,
        ),
        authorization=AuthorizationSummary(
            total=len(auths), active_until=active.valid_until if active else None
        ),
    )


@router.get("", response_model=Page[AuditOut])
def list_audits(
    auth: CurrentAuth,
    db: DB,
    q: Annotated[str | None, Query(max_length=100)] = None,
    status_filter: Annotated[AuditStatus | None, Query(alias="status")] = None,
    organization_id: uuid.UUID | None = None,
    lead_auditor_id: uuid.UUID | None = None,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> Page[AuditOut]:
    stmt = _visible_audits(auth)
    if q and q.strip():
        client = aliased(Organization)
        pattern = f"%{q.strip().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.join(client, client.id == Audit.client_organization_id).where(
            or_(
                Audit.title.ilike(pattern, escape="\\"),
                Audit.reference.ilike(pattern, escape="\\"),
                client.name.ilike(pattern, escape="\\"),
            )
        )
    if status_filter:
        stmt = stmt.where(Audit.status == status_filter)
    if organization_id:
        stmt = stmt.where(
            or_(
                Audit.provider_organization_id == organization_id,
                Audit.client_organization_id == organization_id,
            )
        )
    if lead_auditor_id:
        stmt = stmt.where(Audit.lead_auditor_id == lead_auditor_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(Audit.created_at.desc(), Audit.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return Page[AuditOut](
        items=[_out(a) for a in rows], total=total, page=page, page_size=page_size
    )


@router.post("", response_model=AuditDetail, status_code=status.HTTP_201_CREATED)
def create_audit(body: AuditCreate, auth: CurrentAuth, db: DB, ctx: Ctx) -> AuditDetail:
    provider = db.get(Organization, body.provider_organization_id)
    role = active_role_in(auth, body.provider_organization_id)
    if provider is None or role is None:
        raise AppError("resource.not_found", status.HTTP_404_NOT_FOUND)
    if provider.kind != OrganizationKind.PROVIDER:
        raise AppError("audit.provider_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if not has_permission(role, Permission.AUDIT_MANAGE):
        raise deny(db, ctx, auth, Permission.AUDIT_MANAGE, provider.id)
    # The client must be linked to this provider; otherwise it is invisible (404).
    if not is_linked(db, provider.id, body.client_organization_id):
        raise AppError("audit.client_not_linked", status.HTTP_404_NOT_FOUND)
    svc.ensure_provider_auditor(db, provider.id, body.lead_auditor_id)

    for attempt in range(3):
        audit = Audit(
            reference=svc.next_reference(db, provider.id),
            title=body.title,
            description=body.description,
            provider_organization_id=provider.id,
            client_organization_id=body.client_organization_id,
            lead_auditor_id=body.lead_auditor_id,
            start_date=body.start_date,
            end_date=body.end_date,
            status=AuditStatus.DRAFT,
            created_by_user_id=auth.user.id,
        )
        try:
            with db.begin_nested():
                db.add(audit)
                db.flush()
            break
        except IntegrityError:
            if attempt == 2:
                raise AppError("resource.conflict", status.HTTP_409_CONFLICT) from None
    db.refresh(audit)
    teams.sync_lead(db, audit, auth.user.id)
    access = AuditAccess(
        auth,
        audit,
        role,
        active_role_in(auth, audit.client_organization_id),
        team_role=team_role_of(db, audit.id, auth.user.id),
    )
    svc.log_audit_event(
        db,
        access,
        "audit.create",
        ctx,
        details={
            "reference": audit.reference,
            "client_organization_id": str(audit.client_organization_id),
            "lead_auditor_id": str(audit.lead_auditor_id),
        },
    )
    db.commit()
    return _detail(db, access)


@router.get("/{audit_id}", response_model=AuditDetail)
def get_audit(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> AuditDetail:
    return _detail(db, load_audit_access(db, auth, audit_id))


@router.patch("/{audit_id}", response_model=AuditDetail)
def update_audit(
    audit_id: uuid.UUID, body: AuditUpdate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AuditDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.AUDIT_MANAGE, db, ctx)
    audit = access.audit
    svc.ensure_not_terminal(audit)
    data = body.model_dump(exclude_unset=True)
    start = data.get("start_date", audit.start_date)
    end = data.get("end_date", audit.end_date)
    if start and end and end < start:
        raise AppError("validation.end_before_start", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if "lead_auditor_id" in data:
        svc.ensure_provider_auditor(db, audit.provider_organization_id, data["lead_auditor_id"])
    changes: dict[str, dict[str, str | None]] = {}
    for key, value in data.items():
        old = getattr(audit, key)
        if old != value:
            changes[key] = {
                "from": None if old is None else str(old)[:200],
                "to": None if value is None else str(value)[:200],
            }
            setattr(audit, key, value)
    if changes:
        svc.log_audit_event(db, access, "audit.update", ctx, details={"changes": changes})
        if "lead_auditor_id" in changes:
            teams.sync_lead(db, audit, auth.user.id)
            access.team_role = team_role_of(db, audit.id, auth.user.id)
        db.commit()
        db.refresh(audit)
    return _detail(db, access)


@router.post("/{audit_id}/transitions", response_model=AuditDetail)
def transition_audit(
    audit_id: uuid.UUID, body: AuditTransition, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AuditDetail:
    access = load_audit_access(db, auth, audit_id)
    if not (access.can(Permission.AUDIT_MANAGE) or access.can(Permission.AUDIT_REVIEW)):
        access.require(Permission.AUDIT_MANAGE, db, ctx)
    if body.to_status in AUDIT_TRANSITIONS[access.audit.status]:
        # COMPLETED needs the independent reviewer; everything else audit:manage.
        access.require(svc.transition_permission(body.to_status), db, ctx)
    previous = access.audit.status
    svc.apply_transition(db, access, body.to_status, body.reason, ctx)
    audit = access.audit
    notifications.notify(
        db,
        notifications.team_users(db, audit.id),
        NotificationKind.AUDIT_STATUS_CHANGED,
        dedupe_key=f"audit_status:{audit.id}:{previous.value}:{audit.status.value}:"
        f"{audit.status_changed_at.isoformat() if audit.status_changed_at else ''}",
        audit_id=audit.id,
        params={"reference": audit.reference, "status": audit.status.value},
        link=f"/app/audits/{audit.id}",
        actor_id=auth.user.id,
    )
    db.commit()
    db.refresh(access.audit)
    return _detail(db, access)


@router.get("/{audit_id}/history", response_model=list[HistoryItem])
def audit_history(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    before_id: Annotated[int | None, Query(ge=1)] = None,
) -> list[HistoryItem]:
    """The audit's history. The audit team reads all of it; the client what it did itself,
    what was addressed to it and what touched its data (Sprint 20, R118)."""
    access = load_audit_access(db, auth, audit_id)
    as_client = access.provider_role is None
    stmt = select(AuditEvent).where(reading.history_filter(access.audit, as_client=as_client))
    if before_id:
        stmt = stmt.where(AuditEvent.id < before_id)
    events = db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(cap(limit))).all()
    reader = (
        None if auth.user.is_platform_admin else db.get(Organization, access.acting_organization_id)
    )
    presenter = reading.Presenter(db, reader, events)
    items = []
    for e in events:
        shown = presenter.out(e)
        if not as_client:
            shown.details = e.details  # the team's own work
        items.append(HistoryItem.model_validate(shown, from_attributes=True))
    return items


@router.get("/{audit_id}/active-testing-eligibility", response_model=GateOut)
def active_testing_eligibility(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    asset_id: uuid.UUID | None = None,
) -> GateOut:
    """Whether active technical testing would be permitted. No scanner exists yet."""
    access = load_audit_access(db, auth, audit_id)
    audit = access.audit
    asset = None
    if asset_id is not None:
        asset = db.scalar(
            select(Asset).where(
                Asset.id == asset_id, Asset.organization_id == audit.client_organization_id
            )
        )
        if asset is None:
            raise AppError("resource.not_found", status.HTTP_404_NOT_FOUND)
    result = testing_gate.evaluate(db, audit, asset)
    per_asset: list[GateAssetResult] = []
    if result.authorization_id is not None:
        authorized_ids = [
            link.asset_id
            for a in svc.authorizations_of(db, audit.id)
            if a.id == result.authorization_id
            for link in a.asset_links
        ]
        for candidate in db.scalars(
            select(Asset).where(Asset.id.in_(authorized_ids)).order_by(Asset.name)
        ):
            r = testing_gate.evaluate(db, audit, candidate)
            per_asset.append(
                GateAssetResult(
                    asset_id=candidate.id,
                    asset_name=candidate.name,
                    allowed=r.allowed,
                    failed_checks=r.failed,
                )
            )
    return GateOut(
        allowed=result.allowed,
        checks=[GateCheckOut(code=c.code, passed=c.passed) for c in result.checks],
        scope_version_id=result.scope_version_id,
        authorization_id=result.authorization_id,
        assets=per_asset,
    )
