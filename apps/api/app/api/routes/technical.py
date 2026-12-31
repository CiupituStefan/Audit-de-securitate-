"""Technical audit engine — user-facing API (Sprint 04).

* Provider team members with ``technical:execute`` request tasks for a versioned
  profile; every request goes through :func:`testing_gate.require_active_testing_allowed`.
  The browser never supplies commands, ports, scripts or scanner arguments.
* Evidence (raw results) is visible to the provider side of the audit only; findings
  are visible to the client once a human auditor confirmed them.
* Client administrators enrol / revoke their local agents and grant the extra consent
  required by some profiles. Platform administrators manage cloud scanners.
* Emergency stops exist at task, audit, agent, organisation and platform level.
"""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Query, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth, PlatformAdmin
from app.api.listing import cap
from app.api.ratelimit import AdminLimit, DownloadLimit, SensitiveLimit, WriteLimit
from app.core.audit_domain import TERMINAL_STATUSES
from app.core.config import get_settings
from app.core.contestations import TargetKind
from app.core.errors import AppError, not_found
from app.core.rbac import Permission, has_permission
from app.core.technical import (
    CLIENT_VISIBLE_FINDINGS,
    FINDING_TRANSITIONS,
    PROFILES,
    ExecutionLocation,
    ExecutorKind,
    FindingStatus,
    StopScope,
    TaskStatus,
    get_profile,
    halt_state,
)
from app.db.base import utcnow
from app.models import (
    Agent,
    AgentRegistrationToken,
    Asset,
    EmergencyStop,
    ProfileConsent,
    TechnicalEvidence,
    TechnicalFinding,
    TechnicalTask,
)
from app.models.vulnerability import SoftwareInventoryCollection
from app.schemas.technical import (
    AgentLogCentralization,
    AgentLogCentralizationChange,
    AgentOut,
    AgentRevoke,
    ConsentCreate,
    ConsentOut,
    EligibilityCheckOut,
    EligibilityOut,
    EmergencyStopCreate,
    EmergencyStopOut,
    EvidenceOut,
    EvidenceReview,
    EvidenceVerifyOut,
    FindingOut,
    FindingReview,
    ProfileOut,
    RegistrationTokenCreate,
    RegistrationTokenCreated,
    RegistrationTokenOut,
    StopLift,
    StopRequest,
    TaskCreate,
    TaskDetailOut,
    TaskEventOut,
    TaskOut,
)
from app.schemas.vulnerabilities import InventoryCollectionOut
from app.services import contestations, testing_gate
from app.services.audit import record_event
from app.services.audits import user_refs
from app.services.engagement_access import (
    AuditAccess,
    active_role_in,
    deny,
    load_audit_access,
    load_inventory_access,
)
from app.services.storage import (
    StorageError,
    StorageIntegrityError,
    StorageMissingError,
    get_document_store,
)
from app.services.technical import agents as agent_svc
from app.services.technical import findings, orchestrator
from app.services.technical.findings import RULES

router = APIRouter(tags=["technical"], dependencies=[WriteLimit])


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------


@router.get("/technical/profiles", response_model=list[ProfileOut])
def list_profiles(auth: CurrentAuth) -> list[ProfileOut]:
    del auth
    settings = get_settings()
    return [
        ProfileOut(
            key=p.key,
            version=p.version,
            operations=[o.value for o in p.operations],
            impact=p.impact,
            asset_types=sorted(t.value for t in p.asset_types),
            locations=sorted(p.locations),
            limits=p.limits.as_dict(),
            requires_additional_approval=p.requires_additional_approval,
            network_target=p.network_target,
            needs_hostname=p.needs_hostname,
            enabled=settings.technical_engine_enabled
            and (p.feature_flag is None or bool(getattr(settings, p.feature_flag, False))),
            permissions=list(p.permissions),
        )
        for p in PROFILES
    ]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _provider_reader(access: AuditAccess, db: Session, ctx: Ctx) -> None:
    """Raw technical data is for the provider side (and platform admins, read-only)."""
    if access.provider_role is None and not access.auth.user.is_platform_admin:
        raise deny(
            db,
            ctx,
            access.auth,
            Permission.FINDING_REVIEW,
            access.acting_organization_id,
            audit_id=access.audit.id,
            reason="provider_only",
        )


def _task_out(db: Session, tasks: list[TechnicalTask]) -> list[TaskOut]:
    refs = user_refs(db, [t.requested_by_user_id for t in tasks])
    asset_ids = {t.asset_id for t in tasks if t.asset_id}
    names = (
        dict(db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(asset_ids))).all())
        if asset_ids
        else {}
    )
    executor_ids = {t.executor_id for t in tasks if t.executor_id}
    executors = (
        dict(db.execute(select(Agent.id, Agent.name).where(Agent.id.in_(executor_ids))).all())
        if executor_ids
        else {}
    )
    return [
        TaskOut(
            id=t.id,
            audit_id=t.audit_id,
            asset_id=t.asset_id,
            asset_name=names.get(t.asset_id) if t.asset_id else None,
            target_network=t.target_network,
            profile_key=t.profile_key,
            profile_version=t.profile_version,
            location=t.location,
            executor_id=t.executor_id,
            executor_name=executors.get(t.executor_id) if t.executor_id else None,
            status=t.status,
            progress=t.progress,
            requested_by=refs.get(t.requested_by_user_id) if t.requested_by_user_id else None,
            created_at=t.created_at,
            expires_at=t.expires_at,
            claimed_at=t.claimed_at,
            started_at=t.started_at,
            finished_at=t.finished_at,
            block_reasons=list(t.block_reasons),
            stop_reason=t.stop_reason,
            stopped_at=t.stopped_at,
            result_summary=dict(t.result_summary),
            halt_state=halt_state(t.status, t.started_at, t.result_summary),
            scope_version_id=t.scope_version_id,
            authorization_id=t.authorization_id,
            payload_sha256=t.payload_sha256,
        )
        for t in tasks
    ]


def _task(db: Session, access: AuditAccess, task_id: uuid.UUID) -> TechnicalTask:
    task = db.scalar(
        select(TechnicalTask).where(
            TechnicalTask.id == task_id, TechnicalTask.audit_id == access.audit.id
        )
    )
    if task is None:
        raise not_found()
    return task


def _stop_out(
    db: Session, stops: list[EmergencyStop], counts: dict[uuid.UUID, int] | None = None
) -> list[EmergencyStopOut]:
    refs = user_refs(
        db, [s.created_by_user_id for s in stops] + [s.lifted_by_user_id for s in stops]
    )
    return [
        EmergencyStopOut(
            id=s.id,
            scope=s.scope,
            target_id=s.target_id,
            reason=s.reason,
            created_by=refs.get(s.created_by_user_id) if s.created_by_user_id else None,
            created_at=s.created_at,
            lifted_at=s.lifted_at,
            lifted_by=refs.get(s.lifted_by_user_id) if s.lifted_by_user_id else None,
            lift_reason=s.lift_reason,
            stopped_tasks=(counts or {}).get(s.id),
        )
        for s in stops
    ]


# ---------------------------------------------------------------------------
# Eligibility & tasks
# ---------------------------------------------------------------------------


@router.get("/audits/{audit_id}/technical/eligibility", response_model=EligibilityOut)
def eligibility(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    profile_key: str = Query(max_length=64),
    location: ExecutionLocation = Query(),
    asset_id: uuid.UUID | None = None,
    target_network: str | None = Query(default=None, max_length=64),
    agent_id: uuid.UUID | None = None,
) -> EligibilityOut:
    """Dry run of the gate for the current user (nothing is queued, nothing executed)."""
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
            raise not_found()
    agent = None
    if agent_id is not None:
        agent = db.scalar(
            select(Agent).where(
                Agent.id == agent_id, Agent.organization_id == audit.client_organization_id
            )
        )
        if agent is None:
            raise not_found()
    result = testing_gate.evaluate(
        db,
        audit,
        asset,
        execution=testing_gate.ExecutionRequest(
            phase="eligibility",
            profile_key=profile_key,
            profile_version=None,
            location=location,
            requester_id=auth.user.id,
            executor=agent,
            target_network=target_network,
        ),
    )
    return EligibilityOut(
        allowed=result.allowed,
        checks=[EligibilityCheckOut(code=c.code, passed=c.passed) for c in result.checks],
        scope_version_id=result.scope_version_id,
        authorization_id=result.authorization_id,
    )


@router.post(
    "/audits/{audit_id}/technical/tasks",
    response_model=TaskOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[SensitiveLimit],
)
def create_task(
    audit_id: uuid.UUID, body: TaskCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> TaskOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.TECHNICAL_EXECUTE, db, ctx)
    task = orchestrator.create_task(
        db,
        ctx,
        audit=access.audit,
        requester_id=auth.user.id,
        profile_key=body.profile_key,
        location=body.location,
        asset_id=body.asset_id,
        target_network=body.target_network,
        agent_id=body.agent_id,
    )
    db.commit()
    return _task_out(db, [task])[0]


@router.get("/audits/{audit_id}/technical/tasks", response_model=list[TaskOut])
def list_tasks(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    status_filter: TaskStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[TaskOut]:
    access = load_audit_access(db, auth, audit_id)
    stmt = select(TechnicalTask).where(TechnicalTask.audit_id == access.audit.id)
    if status_filter is not None:
        stmt = stmt.where(TechnicalTask.status == status_filter)
    return _task_out(
        db, list(db.scalars(stmt.order_by(TechnicalTask.created_at.desc()).limit(cap(limit))))
    )


@router.get(
    "/audits/{audit_id}/technical/inventory-collections",
    response_model=list[InventoryCollectionOut],
)
def list_inventory_collections(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    asset_id: uuid.UUID | None = Query(default=None),
) -> list[SoftwareInventoryCollection]:
    """Software inventory collections of the audit (Sprint 05.1), newest first. The
    organisation is the audit's client organisation, derived server-side."""
    access = load_audit_access(db, auth, audit_id)
    stmt = select(SoftwareInventoryCollection).where(
        SoftwareInventoryCollection.audit_id == access.audit.id,
        SoftwareInventoryCollection.organization_id == access.audit.client_organization_id,
    )
    if asset_id is not None:
        stmt = stmt.where(SoftwareInventoryCollection.asset_id == asset_id)
    return list(
        db.scalars(stmt.order_by(SoftwareInventoryCollection.received_at.desc()).limit(cap(200)))
    )


@router.get("/audits/{audit_id}/technical/tasks/{task_id}", response_model=TaskDetailOut)
def get_task(audit_id: uuid.UUID, task_id: uuid.UUID, auth: CurrentAuth, db: DB) -> TaskDetailOut:
    access = load_audit_access(db, auth, audit_id)
    task = _task(db, access, task_id)
    refs = user_refs(db, [e.actor_user_id for e in task.events])
    base = _task_out(db, [task])[0]
    return TaskDetailOut(
        **base.model_dump(),
        events=[
            TaskEventOut(
                id=e.id,
                at=e.at,
                kind=e.kind,
                actor=refs.get(e.actor_user_id) if e.actor_user_id else None,
                executor_id=e.executor_id,
                details=dict(e.details),
            )
            for e in task.events
        ],
    )


@router.post("/audits/{audit_id}/technical/tasks/{task_id}/stop", response_model=TaskOut)
def stop_task(
    audit_id: uuid.UUID, task_id: uuid.UUID, body: StopRequest, auth: CurrentAuth, db: DB, ctx: Ctx
) -> TaskOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.TECHNICAL_STOP, db, ctx)
    task = _task(db, access, task_id)
    if task.status not in (TaskStatus.QUEUED, TaskStatus.CLAIMED, TaskStatus.RUNNING):
        raise AppError("technical.task_not_live", status.HTTP_409_CONFLICT)
    orchestrator.create_stop(
        db,
        ctx,
        scope=StopScope.TASK,
        target_id=task.id,
        reason=body.reason,
        actor_user_id=auth.user.id,
        actor_organization_id=access.acting_organization_id,
        audit_id=access.audit.id,
    )
    db.commit()
    db.refresh(task)
    return _task_out(db, [task])[0]


@router.post("/audits/{audit_id}/technical/stop", response_model=EmergencyStopOut)
def stop_audit(
    audit_id: uuid.UUID, body: StopRequest, auth: CurrentAuth, db: DB, ctx: Ctx
) -> EmergencyStopOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.TECHNICAL_STOP, db, ctx)
    stop, n = orchestrator.create_stop(
        db,
        ctx,
        scope=StopScope.AUDIT,
        target_id=access.audit.id,
        reason=body.reason,
        actor_user_id=auth.user.id,
        actor_organization_id=access.acting_organization_id,
        audit_id=access.audit.id,
    )
    db.commit()
    return _stop_out(db, [stop], {stop.id: n})[0]


@router.get("/audits/{audit_id}/technical/stops", response_model=list[EmergencyStopOut])
def list_audit_stops(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[EmergencyStopOut]:
    access = load_audit_access(db, auth, audit_id)
    audit = access.audit
    task_ids = select(TechnicalTask.id).where(TechnicalTask.audit_id == audit.id)
    stops = list(
        db.scalars(
            select(EmergencyStop)
            .where(
                or_(
                    EmergencyStop.scope == StopScope.PLATFORM,
                    (EmergencyStop.scope == StopScope.AUDIT)
                    & (EmergencyStop.target_id == audit.id),
                    (EmergencyStop.scope == StopScope.TASK) & EmergencyStop.target_id.in_(task_ids),
                    (EmergencyStop.scope == StopScope.ORGANIZATION)
                    & EmergencyStop.target_id.in_(
                        [audit.provider_organization_id, audit.client_organization_id]
                    ),
                )
            )
            .order_by(EmergencyStop.created_at.desc())
            .limit(cap(200))
        )
    )
    return _stop_out(db, stops)


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------


def _evidence_out(e: TechnicalEvidence) -> EvidenceOut:
    return EvidenceOut.model_validate(e)


def _evidence(db: Session, access: AuditAccess, evidence_id: uuid.UUID) -> TechnicalEvidence:
    row = db.scalar(
        select(TechnicalEvidence).where(
            TechnicalEvidence.id == evidence_id,
            TechnicalEvidence.audit_id == access.audit.id,
            TechnicalEvidence.organization_id == access.audit.client_organization_id,
        )
    )
    if row is None:
        raise not_found()
    return row


@router.get("/audits/{audit_id}/technical/evidence", response_model=list[EvidenceOut])
def list_evidence(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    task_id: uuid.UUID | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[EvidenceOut]:
    access = load_audit_access(db, auth, audit_id)
    _provider_reader(access, db, ctx)
    stmt = select(TechnicalEvidence).where(TechnicalEvidence.audit_id == access.audit.id)
    if task_id is not None:
        stmt = stmt.where(TechnicalEvidence.task_id == task_id)
    rows = db.scalars(stmt.order_by(TechnicalEvidence.collected_at.desc()).limit(cap(limit)))
    return [_evidence_out(e) for e in rows]


@router.get("/audits/{audit_id}/technical/evidence/{evidence_id}/raw", dependencies=[DownloadLimit])
def download_evidence(
    audit_id: uuid.UUID, evidence_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> Response:
    access = load_audit_access(db, auth, audit_id)
    _provider_reader(access, db, ctx)
    ev = _evidence(db, access, evidence_id)
    if ev.purged_at is not None:
        raise AppError("document.disposed", status.HTTP_410_GONE)
    try:
        data = get_document_store().get(ev.organization_id, ev.storage_key, sha256=ev.sha256)
    except StorageError as exc:
        altered = isinstance(exc, StorageIntegrityError)
        record_event(
            db,
            action="document.integrity_failure",
            outcome="failure",
            ctx=ctx,
            actor_user_id=auth.user.id,
            actor_email=auth.user.email,
            organization_id=access.acting_organization_id,
            target_type="technical_evidence",
            target_id=ev.id,
            details={"audit_id": str(access.audit.id), "error": type(exc).__name__},
            commit=True,
        )
        raise AppError(
            "technical.evidence_integrity_failed" if altered else "document.unavailable",
            status.HTTP_409_CONFLICT,
        ) from None
    record_event(
        db,
        action="technical.evidence_download",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=access.acting_organization_id,
        target_type="technical_evidence",
        target_id=ev.id,
        details={"audit_id": str(access.audit.id), "sha256": ev.sha256},
    )
    db.commit()
    return Response(
        content=data,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="evidence-{ev.id}.json"',
            "X-Content-SHA256": ev.sha256,
        },
    )


@router.post(
    "/audits/{audit_id}/technical/evidence/{evidence_id}/verify", response_model=EvidenceVerifyOut
)
def verify_evidence(
    audit_id: uuid.UUID, evidence_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> EvidenceVerifyOut:
    access = load_audit_access(db, auth, audit_id)
    _provider_reader(access, db, ctx)
    ev = _evidence(db, access, evidence_id)
    if ev.purged_at is not None:
        raise AppError("document.disposed", status.HTTP_410_GONE)
    try:
        get_document_store().get(ev.organization_id, ev.storage_key, sha256=ev.sha256)
        intact = True
    except (StorageIntegrityError, StorageMissingError):
        intact = False
    except StorageError as exc:
        raise AppError(
            "technical.evidence_storage_unavailable", status.HTTP_503_SERVICE_UNAVAILABLE
        ) from exc
    record_event(
        db,
        action="technical.evidence_verify",
        outcome="success" if intact else "failure",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=access.acting_organization_id,
        target_type="technical_evidence",
        target_id=ev.id,
        details={"audit_id": str(access.audit.id), "intact": intact},
    )
    db.commit()
    return EvidenceVerifyOut(id=ev.id, sha256=ev.sha256, intact=intact)


@router.post(
    "/audits/{audit_id}/technical/evidence/{evidence_id}/review", response_model=EvidenceOut
)
def review_evidence(
    audit_id: uuid.UUID,
    evidence_id: uuid.UUID,
    body: EvidenceReview,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> EvidenceOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    ev = _evidence(db, access, evidence_id)
    ev.validation = body.validation
    ev.review_note = body.note
    ev.reviewed_by_user_id = auth.user.id
    ev.reviewed_at = utcnow()
    record_event(
        db,
        action="technical.evidence_review",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=access.acting_organization_id,
        target_type="technical_evidence",
        target_id=ev.id,
        details={"audit_id": str(access.audit.id), "validation": body.validation.value},
    )
    db.commit()
    return _evidence_out(ev)


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


def _finding_out(
    db: Session, access: AuditAccess, rows: list[TechnicalFinding]
) -> list[FindingOut]:
    states = contestations.item_states(db, access, TargetKind.FINDING, rows)
    refs = user_refs(db, [f.reviewed_by_user_id for f in rows])
    asset_ids = {f.asset_id for f in rows if f.asset_id}
    names = (
        dict(db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(asset_ids))).all())
        if asset_ids
        else {}
    )
    out = []
    for f in rows:
        meta = RULES.get(f.rule_id)
        out.append(
            FindingOut(
                id=f.id,
                audit_id=f.audit_id,
                asset_id=f.asset_id,
                asset_name=names.get(f.asset_id) if f.asset_id else None,
                target=f.target,
                rule_id=f.rule_id,
                title=meta.title if meta else f.rule_id,
                recommendation=meta.recommendation if meta else "",
                external_title=f.external_title,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                status=f.status,
                source=f.source,
                scanner=f.scanner,
                params=dict(f.params),
                references=list(f.references),
                cve=f.cve,
                first_seen_at=f.first_seen_at,
                last_seen_at=f.last_seen_at,
                occurrences=f.occurrences,
                evidence_ids=[e.id for e in f.evidence],
                reviewed_by=refs.get(f.reviewed_by_user_id) if f.reviewed_by_user_id else None,
                reviewed_at=f.reviewed_at,
                review_note=f.review_note,
                # The conclusions of an ended audit are final (Sprint 16).
                allowed_transitions=[]
                if access.audit.status in TERMINAL_STATUSES
                else sorted(FINDING_TRANSITIONS.get(f.status, frozenset())),
                contestation_id=states[f.id].open_id,
                contestation_label=states[f.id].open_label,
                can_contest=states[f.id].can_contest,
            )
        )
    return out


@router.get("/audits/{audit_id}/technical/findings", response_model=list[FindingOut])
def list_findings(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=500, ge=1, le=2000),
) -> list[FindingOut]:
    access = load_audit_access(db, auth, audit_id)
    stmt = select(TechnicalFinding).where(
        TechnicalFinding.audit_id == access.audit.id,
        TechnicalFinding.organization_id == access.audit.client_organization_id,
    )
    if access.provider_role is None and not auth.user.is_platform_admin:
        # The client only sees what a human auditor confirmed.
        stmt = stmt.where(TechnicalFinding.status.in_(CLIENT_VISIBLE_FINDINGS))
    if status_filter is not None:
        stmt = stmt.where(TechnicalFinding.status == status_filter)
    rows = list(db.scalars(stmt.order_by(TechnicalFinding.last_seen_at.desc()).limit(cap(limit))))
    out = _finding_out(db, access, rows)
    if access.provider_role is None:
        for f in out:
            f.allowed_transitions = []
            f.evidence_ids = []
    return out


@router.post("/audits/{audit_id}/technical/findings/{finding_id}/review", response_model=FindingOut)
def review_finding(
    audit_id: uuid.UUID,
    finding_id: uuid.UUID,
    body: FindingReview,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> FindingOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    finding = db.scalar(
        select(TechnicalFinding)
        .where(TechnicalFinding.id == finding_id, TechnicalFinding.audit_id == access.audit.id)
        .with_for_update()
    )
    if finding is None:
        raise not_found()
    previous = findings.apply_review(
        finding, body.status, body.note, auth.user.id, cve=body.cve, severity=body.severity
    )
    record_event(
        db,
        action="technical.finding_review",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=access.acting_organization_id,
        target_type="technical_finding",
        target_id=finding.id,
        details={
            "audit_id": str(access.audit.id),
            "from": previous.value,
            "to": body.status.value,
            "cve": body.cve,
            "severity": body.severity.value if body.severity else None,
        },
    )
    db.commit()
    return _finding_out(db, access, [finding])[0]


# ---------------------------------------------------------------------------
# Client consent for profiles that require it
# ---------------------------------------------------------------------------


def _consent_out(db: Session, rows: list[ProfileConsent]) -> list[ConsentOut]:
    refs = user_refs(db, [c.approved_by_user_id for c in rows])
    return [
        ConsentOut(
            id=c.id,
            audit_id=c.audit_id,
            profile_key=c.profile_key,
            note=c.note,
            approved_by=refs.get(c.approved_by_user_id) if c.approved_by_user_id else None,
            approved_at=c.approved_at,
            revoked_at=c.revoked_at,
        )
        for c in rows
    ]


@router.get("/audits/{audit_id}/technical/consents", response_model=list[ConsentOut])
def list_consents(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[ConsentOut]:
    access = load_audit_access(db, auth, audit_id)
    rows = list(
        db.scalars(
            select(ProfileConsent)
            .where(ProfileConsent.audit_id == access.audit.id)
            .order_by(ProfileConsent.approved_at.desc())
        )
    )
    return _consent_out(db, rows)


@router.post(
    "/audits/{audit_id}/technical/consents",
    response_model=ConsentOut,
    status_code=status.HTTP_201_CREATED,
)
def grant_consent(
    audit_id: uuid.UUID, body: ConsentCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> ConsentOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.TECHNICAL_CONSENT, db, ctx)
    profile = get_profile(body.profile_key)
    if profile is None or not profile.requires_additional_approval:
        raise AppError("technical.consent_not_applicable", status.HTTP_422_UNPROCESSABLE_CONTENT)
    existing = db.scalar(
        select(ProfileConsent).where(
            ProfileConsent.audit_id == access.audit.id,
            ProfileConsent.profile_key == profile.key,
            ProfileConsent.revoked_at.is_(None),
        )
    )
    if existing is not None:
        raise AppError("technical.consent_exists", status.HTTP_409_CONFLICT)
    consent = ProfileConsent(
        audit_id=access.audit.id,
        client_organization_id=access.audit.client_organization_id,
        profile_key=profile.key,
        note=body.note,
        approved_by_user_id=auth.user.id,
        approved_at=utcnow(),
    )
    db.add(consent)
    db.flush()
    record_event(
        db,
        action="technical.consent_grant",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=access.audit.client_organization_id,
        target_type="profile_consent",
        target_id=consent.id,
        details={"audit_id": str(access.audit.id), "profile": profile.key},
    )
    db.commit()
    return _consent_out(db, [consent])[0]


@router.post("/audits/{audit_id}/technical/consents/{consent_id}/revoke", response_model=ConsentOut)
def revoke_consent(
    audit_id: uuid.UUID, consent_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> ConsentOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.TECHNICAL_CONSENT, db, ctx)
    consent = db.scalar(
        select(ProfileConsent).where(
            ProfileConsent.id == consent_id, ProfileConsent.audit_id == access.audit.id
        )
    )
    if consent is None:
        raise not_found()
    if consent.revoked_at is not None:
        raise AppError("technical.consent_revoked", status.HTTP_409_CONFLICT)
    consent.revoked_at = utcnow()
    consent.revoked_by_user_id = auth.user.id
    record_event(
        db,
        action="technical.consent_revoke",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=access.audit.client_organization_id,
        target_type="profile_consent",
        target_id=consent.id,
        details={"audit_id": str(access.audit.id), "profile": consent.profile_key},
    )
    db.commit()
    return _consent_out(db, [consent])[0]


# ---------------------------------------------------------------------------
# Local agents of a client organisation
# ---------------------------------------------------------------------------


def _agent_out(rows: list[Agent]) -> list[AgentOut]:
    now = utcnow()
    return [
        AgentOut(
            id=a.id,
            kind=a.kind,
            organization_id=a.organization_id,
            audit_id=a.audit_id,
            name=a.name,
            allowed_profiles=list(a.allowed_profiles),
            status=a.status,
            online=agent_svc.is_online(a, now),
            version=a.version,
            hostname=a.hostname,
            os_info=a.os_info,
            last_heartbeat_at=a.last_heartbeat_at,
            last_seen_ip=a.last_seen_ip,
            cert_not_after=a.cert_not_after,
            created_at=a.created_at,
            revoked_at=a.revoked_at,
            revocation_reason=a.revocation_reason,
        )
        for a in rows
    ]


def _org_agent(db: Session, org_id: uuid.UUID, agent_id: uuid.UUID) -> Agent:
    agent = db.scalar(
        select(Agent).where(
            Agent.id == agent_id, Agent.organization_id == org_id, Agent.kind == ExecutorKind.AGENT
        )
    )
    if agent is None:
        raise not_found()
    return agent


@router.get("/organizations/{org_id}/agents", response_model=list[AgentOut])
def list_agents(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[AgentOut]:
    access = load_inventory_access(db, auth, org_id)
    rows = list(
        db.scalars(
            select(Agent)
            .where(
                Agent.organization_id == access.organization.id, Agent.kind == ExecutorKind.AGENT
            )
            .order_by(Agent.created_at.desc())
        )
    )
    return _agent_out(rows)


@router.get("/organizations/{org_id}/agents/{agent_id}", response_model=AgentOut)
def get_agent(org_id: uuid.UUID, agent_id: uuid.UUID, auth: CurrentAuth, db: DB) -> AgentOut:
    access = load_inventory_access(db, auth, org_id)
    return _agent_out([_org_agent(db, access.organization.id, agent_id)])[0]


@router.get("/organizations/{org_id}/agents/{agent_id}/tasks", response_model=list[TaskOut])
def agent_tasks(org_id: uuid.UUID, agent_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[TaskOut]:
    access = load_inventory_access(db, auth, org_id)
    agent = _org_agent(db, access.organization.id, agent_id)
    rows = list(
        db.scalars(
            select(TechnicalTask)
            .where(
                TechnicalTask.executor_id == agent.id,
                TechnicalTask.client_organization_id == access.organization.id,
            )
            .order_by(TechnicalTask.created_at.desc())
            .limit(cap(100))
        )
    )
    return _task_out(db, rows)


def _require_client_admin(
    access_org_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx, permission: Permission
) -> None:
    role = active_role_in(auth, access_org_id)
    if role is None or not has_permission(role, permission):
        raise deny(db, ctx, auth, permission, access_org_id)


@router.get(
    "/organizations/{org_id}/agent-log-centralization", response_model=AgentLogCentralization
)
def get_agent_log_centralization(
    org_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AgentLogCentralization:
    access = load_inventory_access(db, auth, org_id)
    _require_client_admin(access.organization.id, auth, db, ctx, Permission.AGENT_MANAGE)
    return AgentLogCentralization(enabled=access.organization.agent_log_centralization)


@router.put(
    "/organizations/{org_id}/agent-log-centralization",
    response_model=AgentLogCentralization,
    dependencies=[SensitiveLimit],
)
def set_agent_log_centralization(
    org_id: uuid.UUID, body: AgentLogCentralizationChange, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AgentLogCentralization:
    """Sprint 06.4 (R10): the client organisation decides whether its local agents may
    send their operational logs to the platform (off by default). Only a client
    administrator of that organisation can change it; audited with the reason."""
    access = load_inventory_access(db, auth, org_id)
    _require_client_admin(access.organization.id, auth, db, ctx, Permission.AGENT_MANAGE)
    org = access.organization
    if org.agent_log_centralization != body.enabled:
        org.agent_log_centralization = body.enabled
        record_event(
            db,
            action="organization.agent_log_centralization_changed",
            outcome="success",
            ctx=ctx,
            actor_user_id=auth.user.id,
            organization_id=org.id,
            target_type="organization",
            target_id=org.id,
            details={"enabled": body.enabled, "reason": body.reason},
        )
        db.commit()
    return AgentLogCentralization(enabled=org.agent_log_centralization)


@router.get("/organizations/{org_id}/agent-tokens", response_model=list[RegistrationTokenOut])
def list_registration_tokens(
    org_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> list[RegistrationTokenOut]:
    access = load_inventory_access(db, auth, org_id)
    _require_client_admin(access.organization.id, auth, db, ctx, Permission.AGENT_MANAGE)
    rows = db.scalars(
        select(AgentRegistrationToken)
        .where(AgentRegistrationToken.organization_id == access.organization.id)
        .order_by(AgentRegistrationToken.created_at.desc())
        .limit(cap(100))
    )
    return [RegistrationTokenOut.model_validate(r) for r in rows]


@router.post(
    "/organizations/{org_id}/agent-tokens",
    response_model=RegistrationTokenCreated,
    status_code=status.HTTP_201_CREATED,
    dependencies=[SensitiveLimit],
)
def create_registration_token(
    org_id: uuid.UUID, body: RegistrationTokenCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> RegistrationTokenCreated:
    access = load_inventory_access(db, auth, org_id)
    _require_client_admin(access.organization.id, auth, db, ctx, Permission.AGENT_MANAGE)
    if body.audit_id is not None:
        audit_access = load_audit_access(db, auth, body.audit_id)
        if audit_access.audit.client_organization_id != access.organization.id:
            raise not_found()
    plain, row = agent_svc.create_registration_token(
        db,
        ctx,
        kind=ExecutorKind.AGENT,
        organization_id=access.organization.id,
        audit_id=body.audit_id,
        name=body.name,
        allowed_profiles=body.allowed_profiles,
        actor_user_id=auth.user.id,
    )
    db.commit()
    return RegistrationTokenCreated(
        **RegistrationTokenOut.model_validate(row).model_dump(), token=plain
    )


@router.post(
    "/organizations/{org_id}/agent-tokens/{token_id}/revoke", response_model=RegistrationTokenOut
)
def revoke_registration_token(
    org_id: uuid.UUID, token_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> RegistrationTokenOut:
    access = load_inventory_access(db, auth, org_id)
    _require_client_admin(access.organization.id, auth, db, ctx, Permission.AGENT_MANAGE)
    row = db.scalar(
        select(AgentRegistrationToken).where(
            AgentRegistrationToken.id == token_id,
            AgentRegistrationToken.organization_id == access.organization.id,
        )
    )
    if row is None:
        raise not_found()
    if row.used_at is None and row.revoked_at is None:
        row.revoked_at = utcnow()
        record_event(
            db,
            action="agent.registration_token_revoke",
            outcome="success",
            ctx=ctx,
            actor_user_id=auth.user.id,
            organization_id=access.organization.id,
            target_type="agent_registration_token",
            target_id=row.id,
        )
        db.commit()
    return RegistrationTokenOut.model_validate(row)


@router.post("/organizations/{org_id}/agents/{agent_id}/revoke", response_model=AgentOut)
def revoke_agent(
    org_id: uuid.UUID, agent_id: uuid.UUID, body: AgentRevoke, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AgentOut:
    access = load_inventory_access(db, auth, org_id)
    _require_client_admin(access.organization.id, auth, db, ctx, Permission.AGENT_MANAGE)
    agent = _org_agent(db, access.organization.id, agent_id)
    agent_svc.revoke(
        db,
        ctx,
        agent,
        actor_user_id=auth.user.id,
        actor_organization_id=access.organization.id,
        reason=body.reason,
    )
    db.commit()
    return _agent_out([agent])[0]


@router.post("/organizations/{org_id}/agents/{agent_id}/stop", response_model=EmergencyStopOut)
def stop_agent(
    org_id: uuid.UUID, agent_id: uuid.UUID, body: StopRequest, auth: CurrentAuth, db: DB, ctx: Ctx
) -> EmergencyStopOut:
    access = load_inventory_access(db, auth, org_id)
    _require_client_admin(access.organization.id, auth, db, ctx, Permission.TECHNICAL_STOP)
    agent = _org_agent(db, access.organization.id, agent_id)
    stop, n = orchestrator.create_stop(
        db,
        ctx,
        scope=StopScope.AGENT,
        target_id=agent.id,
        reason=body.reason,
        actor_user_id=auth.user.id,
        actor_organization_id=access.organization.id,
    )
    db.commit()
    return _stop_out(db, [stop], {stop.id: n})[0]


# ---------------------------------------------------------------------------
# Organisation-level stop (either side) and lifting stops
# ---------------------------------------------------------------------------


@router.post("/organizations/{org_id}/technical/stop", response_model=EmergencyStopOut)
def stop_organization(
    org_id: uuid.UUID, body: StopRequest, auth: CurrentAuth, db: DB, ctx: Ctx
) -> EmergencyStopOut:
    role = active_role_in(auth, org_id)
    if role is None:
        raise not_found()
    if not has_permission(role, Permission.TECHNICAL_STOP):
        raise deny(db, ctx, auth, Permission.TECHNICAL_STOP, org_id)
    stop, n = orchestrator.create_stop(
        db,
        ctx,
        scope=StopScope.ORGANIZATION,
        target_id=org_id,
        reason=body.reason,
        actor_user_id=auth.user.id,
        actor_organization_id=org_id,
    )
    db.commit()
    return _stop_out(db, [stop], {stop.id: n})[0]


@router.get("/organizations/{org_id}/technical/stops", response_model=list[EmergencyStopOut])
def list_org_stops(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[EmergencyStopOut]:
    if active_role_in(auth, org_id) is None and not auth.user.is_platform_admin:
        raise not_found()
    stops = list(
        db.scalars(
            select(EmergencyStop)
            .where(
                or_(
                    EmergencyStop.actor_organization_id == org_id,
                    EmergencyStop.scope == StopScope.PLATFORM,
                    (EmergencyStop.scope == StopScope.ORGANIZATION)
                    & (EmergencyStop.target_id == org_id),
                )
            )
            .order_by(EmergencyStop.created_at.desc())
            .limit(cap(200))
        )
    )
    return _stop_out(db, stops)


@router.post("/technical/stops/{stop_id}/lift", response_model=EmergencyStopOut)
def lift_stop(
    stop_id: uuid.UUID, body: StopLift, auth: CurrentAuth, db: DB, ctx: Ctx
) -> EmergencyStopOut:
    """Lift a stop so that *new* tasks may run again. Stopped tasks stay stopped."""
    stop = db.get(EmergencyStop, stop_id)
    if stop is None:
        raise not_found()
    allowed = auth.user.is_platform_admin
    if not allowed and stop.scope != StopScope.PLATFORM and stop.actor_organization_id is not None:
        role = active_role_in(auth, stop.actor_organization_id)
        allowed = role is not None and has_permission(role, Permission.TECHNICAL_STOP)
    if not allowed:
        if (
            stop.actor_organization_id is None
            or active_role_in(auth, stop.actor_organization_id) is None
        ):
            raise not_found()
        raise deny(
            db, ctx, auth, Permission.TECHNICAL_STOP, stop.actor_organization_id, stop_id=stop.id
        )
    if stop.lifted_at is not None:
        raise AppError("technical.stop_already_lifted", status.HTTP_409_CONFLICT)
    stop.lifted_at = utcnow()
    stop.lifted_by_user_id = auth.user.id
    stop.lift_reason = body.reason
    record_event(
        db,
        action="technical.emergency_stop_lift",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=stop.actor_organization_id,
        target_type=f"stop_{stop.scope.value}",
        target_id=stop.target_id,
        details={"stop_id": str(stop.id), "reason": body.reason},
        about=orchestrator.stopped_organizations(db, stop),
    )
    db.commit()
    return _stop_out(db, [stop])[0]


# ---------------------------------------------------------------------------
# Cross-audit overview for the dashboard
# ---------------------------------------------------------------------------


@router.get("/technical/tasks", response_model=list[TaskOut])
def my_recent_tasks(
    auth: CurrentAuth,
    db: DB,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[TaskOut]:
    org_ids = [
        m.organization_id for m in auth.memberships if m.is_active and m.organization.is_active
    ]
    if not org_ids:
        return []
    rows = list(
        db.scalars(
            select(TechnicalTask)
            .where(
                or_(
                    TechnicalTask.provider_organization_id.in_(org_ids),
                    TechnicalTask.client_organization_id.in_(org_ids),
                )
            )
            .order_by(TechnicalTask.created_at.desc())
            .limit(limit)
        )
    )
    return _task_out(db, rows)


# ---------------------------------------------------------------------------
# Platform administration: cloud scanners & platform-wide stop
# ---------------------------------------------------------------------------

admin_router = APIRouter(
    prefix="/admin/technical", tags=["technical administration"], dependencies=[AdminLimit]
)


@admin_router.get("/cloud-executors", response_model=list[AgentOut])
def list_cloud_executors(auth: PlatformAdmin, db: DB) -> list[AgentOut]:
    del auth
    rows = list(
        db.scalars(
            select(Agent).where(Agent.kind == ExecutorKind.CLOUD).order_by(Agent.created_at.desc())
        )
    )
    return _agent_out(rows)


@admin_router.get("/cloud-executors/tokens", response_model=list[RegistrationTokenOut])
def list_cloud_tokens(auth: PlatformAdmin, db: DB) -> list[RegistrationTokenOut]:
    del auth
    rows = db.scalars(
        select(AgentRegistrationToken)
        .where(AgentRegistrationToken.kind == ExecutorKind.CLOUD)
        .order_by(AgentRegistrationToken.created_at.desc())
        .limit(100)
    )
    return [RegistrationTokenOut.model_validate(r) for r in rows]


@admin_router.post(
    "/cloud-executors/tokens",
    response_model=RegistrationTokenCreated,
    status_code=status.HTTP_201_CREATED,
)
def create_cloud_token(
    body: RegistrationTokenCreate, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> RegistrationTokenCreated:
    if body.audit_id is not None:
        raise AppError(
            "technical.cloud_executor_not_audit_bound", status.HTTP_422_UNPROCESSABLE_CONTENT
        )
    plain, row = agent_svc.create_registration_token(
        db,
        ctx,
        kind=ExecutorKind.CLOUD,
        organization_id=None,
        audit_id=None,
        name=body.name,
        allowed_profiles=body.allowed_profiles,
        actor_user_id=auth.user.id,
    )
    db.commit()
    return RegistrationTokenCreated(
        **RegistrationTokenOut.model_validate(row).model_dump(), token=plain
    )


@admin_router.post("/cloud-executors/{agent_id}/revoke", response_model=AgentOut)
def revoke_cloud_executor(
    agent_id: uuid.UUID, body: AgentRevoke, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> AgentOut:
    agent = db.scalar(select(Agent).where(Agent.id == agent_id, Agent.kind == ExecutorKind.CLOUD))
    if agent is None:
        raise not_found()
    agent_svc.revoke(
        db, ctx, agent, actor_user_id=auth.user.id, actor_organization_id=None, reason=body.reason
    )
    db.commit()
    return _agent_out([agent])[0]


@admin_router.post("/stop", response_model=EmergencyStopOut)
def stop_platform(
    body: EmergencyStopCreate, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> EmergencyStopOut:
    if body.scope != StopScope.PLATFORM or body.target_id is not None:
        raise AppError("technical.stop_scope_invalid", status.HTTP_422_UNPROCESSABLE_CONTENT)
    stop, n = orchestrator.create_stop(
        db,
        ctx,
        scope=StopScope.PLATFORM,
        target_id=None,
        reason=body.reason,
        actor_user_id=auth.user.id,
        actor_organization_id=None,
    )
    db.commit()
    return _stop_out(db, [stop], {stop.id: n})[0]


@admin_router.get("/stops", response_model=list[EmergencyStopOut])
def list_all_stops(
    auth: PlatformAdmin, db: DB, active: Literal["all", "active"] = "active"
) -> list[EmergencyStopOut]:
    del auth
    stmt = select(EmergencyStop)
    if active == "active":
        stmt = stmt.where(EmergencyStop.lifted_at.is_(None))
    return _stop_out(
        db, list(db.scalars(stmt.order_by(EmergencyStop.created_at.desc()).limit(500)))
    )
