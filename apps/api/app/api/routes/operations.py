"""Audit operations API (Sprint 07): calendar, tasks, client requests (with secure
uploads) and the remediation lifecycle.

Every endpoint loads the audit through ``load_audit_access`` (404 for anyone outside
the two organisations of the audit), checks the permission server-side, filters by
tenant in the query, and records changes in the audit log and in the module's own
append-only history.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, File, Form, Query, Request, Response, UploadFile, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.listing import cap, reading_all
from app.api.ratelimit import DownloadLimit, UploadLimit, WriteLimit
from app.core.audit_domain import AuditStatus, DocumentScanStatus
from app.core.errors import AppError, not_found
from app.core.operations import (
    TASK_TERMINAL,
    TASK_TRANSITIONS,
    CalendarEventStatus,
    CalendarVisibility,
    FileOwnerKind,
    RemediationLifecycle,
    RequestKind,
    RequestStatus,
    TaskPriority,
    TaskStatus,
    TeamMemberStatus,
)
from app.core.rbac import TEAM_SCOPED_ROLES, Permission, Role
from app.core.retention import disposed_at
from app.core.vuln import CLIENT_VISIBLE
from app.models import (
    Audit,
    AuditTask,
    AuditTeamMember,
    CalendarAttendee,
    CalendarEvent,
    DocumentRequest,
    Membership,
    OperationFile,
    Organization,
    Remediation,
    User,
    VulnerabilityMatch,
)
from app.schemas.audits import OrgRef, Page, UserRef
from app.schemas.library import FromLibraryIn
from app.schemas.operations import (
    CalendarCancel,
    CalendarEventCreate,
    CalendarEventOut,
    CalendarEventUpdate,
    CalendarFiltersOut,
    EmailDeliveryOut,
    HistoryOut,
    OperationFileOut,
    RemediationLifecycleOut,
    RemediationPlan,
    RequestCreate,
    RequestDecision,
    RequestOut,
    RequestReopen,
    RequestRespond,
    RequestVersion,
    RetestRequest,
    TaskCreate,
    TaskOut,
    TaskTransition,
    TaskUpdate,
)
from app.services import audits as svc
from app.services import notifications
from app.services.engagement_access import AuditAccess, active_role_in, load_audit_access
from app.services.fixes import following as fixes
from app.services.operations import calendar as cal
from app.services.operations import files as op_files
from app.services.operations import remediation as rem_ops
from app.services.operations import requests as req_ops
from app.services.operations import tasks as task_ops
from app.services.operations.common import check_version, idempotency_key, require_any
from app.services.storage import StorageAccessDeniedError, StorageError, get_document_store
from app.services.uploads import read_validated_upload
from app.services.vuln import workflow as vuln_wf

router = APIRouter(prefix="/audits/{audit_id}", tags=["operations"], dependencies=[WriteLimit])
global_router = APIRouter(tags=["operations"], dependencies=[WriteLimit])

MAX_RANGE = timedelta(days=93)


# --- helpers --------------------------------------------------------------------------


def _client_view(access: AuditAccess) -> bool:
    """The caller sees the audit as the client (or the read-only platform admin)."""
    return access.provider_role is None


def _writable(access: AuditAccess) -> None:
    svc.ensure_not_terminal(access.audit)


def _log(
    db: Session,
    access: AuditAccess,
    ctx: Ctx,
    action: str,
    target_type: str,
    target_id: uuid.UUID,
    details: dict[str, Any] | None = None,
    outcome: Literal["success", "failure", "denied"] = "success",
    client_may_see: bool = False,
) -> None:
    svc.log_audit_event(
        db,
        access,
        action,
        ctx,
        outcome=outcome,
        target_type=target_type,
        target_id=target_id,
        details=details or {},
        client_may_see=client_may_see,
    )


def _ref(refs: dict[uuid.UUID, UserRef], uid: uuid.UUID | None) -> UserRef | None:
    return refs.get(uid) if uid else None


def _history_out(db: Session, rows: list[Any]) -> list[HistoryOut]:
    refs = svc.user_refs(db, [r.actor_user_id for r in rows])
    return [
        HistoryOut(
            id=r.id,
            action=r.action,
            actor=_ref(refs, r.actor_user_id),
            actor_side=r.actor_side,
            from_status=r.from_status,
            to_status=r.to_status,
            note=r.note,
            details=r.details or {},
            created_at=r.created_at,
        )
        for r in rows
    ]


# --- calendar -------------------------------------------------------------------------


def _events_out(db: Session, rows: list[CalendarEvent]) -> list[CalendarEventOut]:
    ids = [e.id for e in rows]
    attendees: dict[uuid.UUID, list[uuid.UUID]] = {i: [] for i in ids}
    if ids:
        for a in db.scalars(select(CalendarAttendee).where(CalendarAttendee.event_id.in_(ids))):
            attendees[a.event_id].append(a.user_id)
    refs = svc.user_refs(db, [u for lst in attendees.values() for u in lst])
    audits = {
        a.id: a for a in db.scalars(select(Audit).where(Audit.id.in_({e.audit_id for e in rows})))
    }
    return [
        CalendarEventOut(
            id=e.id,
            audit_id=e.audit_id,
            audit_reference=audits[e.audit_id].reference,
            client_organization_id=e.client_organization_id,
            kind=e.kind,
            title=e.title,
            description=e.description,
            location=e.location,
            starts_at=e.starts_at,
            ends_at=e.ends_at,
            timezone=e.timezone,
            visibility=e.visibility,
            status=e.status,
            cancel_reason=e.cancel_reason,
            remind_minutes=e.remind_minutes,
            attendees=[r for u in attendees[e.id] if (r := refs.get(u))],
            version=e.version,
            created_at=e.created_at,
            updated_at=e.updated_at,
        )
        for e in rows
    ]


def _range(start: datetime | None, end: datetime | None) -> tuple[datetime, datetime]:
    now = datetime.now(UTC)
    start = start or now - timedelta(days=7)
    end = end or start + timedelta(days=62)
    if start.tzinfo is None or end.tzinfo is None:
        raise AppError("calendar.timezone_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if end <= start or (end - start > MAX_RANGE and not reading_all()):
        raise AppError("calendar.invalid_range", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return start, end


def _event(db: Session, access: AuditAccess, event_id: uuid.UUID) -> CalendarEvent:
    ev = db.get(CalendarEvent, event_id)
    if ev is None or ev.audit_id != access.audit.id:
        raise not_found()
    if _client_view(access) and ev.visibility != CalendarVisibility.ENGAGEMENT:
        raise not_found()
    return ev


@router.get("/calendar", response_model=list[CalendarEventOut])
def list_audit_calendar(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    start: Annotated[datetime | None, Query(alias="from")] = None,
    end: Annotated[datetime | None, Query(alias="to")] = None,
    include_cancelled: bool = False,
) -> list[CalendarEventOut]:
    access = load_audit_access(db, auth, audit_id)
    start, end = _range(start, end)
    stmt = select(CalendarEvent).where(
        CalendarEvent.audit_id == access.audit.id,
        CalendarEvent.starts_at < end,
        CalendarEvent.ends_at >= start,
    )
    if _client_view(access):
        stmt = stmt.where(CalendarEvent.visibility == CalendarVisibility.ENGAGEMENT)
    if not include_cancelled:
        stmt = stmt.where(CalendarEvent.status == CalendarEventStatus.SCHEDULED)
    return _events_out(db, list(db.scalars(stmt.order_by(CalendarEvent.starts_at).limit(cap(500)))))


@router.post("/calendar", response_model=CalendarEventOut, status_code=status.HTTP_201_CREATED)
def create_event(
    audit_id: uuid.UUID,
    body: CalendarEventCreate,
    request: Request,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> CalendarEventOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.CALENDAR_MANAGE, db, ctx)
    _writable(access)
    ev, created = cal.create(
        db,
        access.audit,
        auth.user.id,
        kind=body.kind,
        title=body.title,
        description=body.description,
        location=body.location,
        starts_at=body.starts_at,
        ends_at=body.ends_at,
        timezone=body.timezone,
        visibility=body.visibility,
        remind_minutes=body.remind_minutes,
        attendees=body.attendee_ids,
        idempotency_key=idempotency_key(request),
    )
    if created:
        _log(db, access, ctx, "calendar.create", "calendar_event", ev.id, {"kind": ev.kind.value})
        db.commit()
    return _events_out(db, [ev])[0]


@router.patch("/calendar/{event_id}", response_model=CalendarEventOut)
def update_event(
    audit_id: uuid.UUID,
    event_id: uuid.UUID,
    body: CalendarEventUpdate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> CalendarEventOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.CALENDAR_MANAGE, db, ctx)
    _writable(access)
    ev = _event(db, access, event_id)
    db.refresh(ev, with_for_update=True)
    check_version(ev.version, body.version)
    fields = body.model_dump(exclude_unset=True, exclude={"version", "attendee_ids"})
    if body.attendee_ids is not None:
        fields["attendees"] = body.attendee_ids
    before = ev.version
    cal.update(db, access.audit, ev, auth.user.id, fields=fields)
    if ev.version != before:
        _log(
            db, access, ctx, "calendar.update", "calendar_event", ev.id, {"fields": sorted(fields)}
        )
        db.commit()
    return _events_out(db, [ev])[0]


@router.post("/calendar/{event_id}/cancel", response_model=CalendarEventOut)
def cancel_event(
    audit_id: uuid.UUID,
    event_id: uuid.UUID,
    body: CalendarCancel,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> CalendarEventOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.CALENDAR_MANAGE, db, ctx)
    ev = _event(db, access, event_id)
    db.refresh(ev, with_for_update=True)
    if ev.status != CalendarEventStatus.CANCELLED:
        check_version(ev.version, body.version)
        cal.cancel(db, access.audit, ev, auth.user.id, body.reason)
        _log(db, access, ctx, "calendar.cancel", "calendar_event", ev.id)
        db.commit()
    return _events_out(db, [ev])[0]


@router.get("/calendar/{event_id}/history", response_model=list[HistoryOut])
def event_history(
    audit_id: uuid.UUID, event_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[HistoryOut]:
    access = load_audit_access(db, auth, audit_id)
    ev = _event(db, access, event_id)
    return _history_out(db, cal.history(db, ev.id))


def _calendar_scope(
    auth: Any,
) -> tuple[list[uuid.UUID], list[uuid.UUID], list[uuid.UUID]]:
    """The caller's organisations split by how far the calendar reaches in each:
    provider managers, team-scoped provider auditors, client users."""
    managed: list[uuid.UUID] = []
    scoped: list[uuid.UUID] = []
    client: list[uuid.UUID] = []
    for m in auth.memberships:
        if not (m.is_active and m.organization.is_active):
            continue
        role = active_role_in(auth, m.organization_id)
        if role in (Role.CLIENT_ADMIN, Role.CLIENT_USER, Role.VIEWER):
            client.append(m.organization_id)
        elif role in TEAM_SCOPED_ROLES:
            scoped.append(m.organization_id)
        elif role is not None:
            managed.append(m.organization_id)
    return managed, scoped, client


@global_router.get("/calendar/filters", response_model=CalendarFiltersOut)
def calendar_filters(auth: CurrentAuth, db: DB) -> CalendarFiltersOut:
    """Choices for the per-auditor and per-client views, limited to what the caller
    may filter by: the auditors whose agenda ``GET /calendar`` would show them, and
    the client organisations of the audits they can see."""
    me = auth.user
    if me.is_platform_admin:
        auditor_ids = select(Membership.user_id).where(
            Membership.is_active.is_(True),
            Membership.role.not_in([Role.CLIENT_ADMIN, Role.CLIENT_USER, Role.VIEWER]),
        )
        clients_q = select(Audit.client_organization_id)
    else:
        managed, scoped, client = _calendar_scope(auth)
        auditor_ids = select(Membership.user_id).where(
            Membership.organization_id.in_(managed), Membership.is_active.is_(True)
        )
        team_audits = select(AuditTeamMember.audit_id).where(
            AuditTeamMember.user_id == me.id,
            AuditTeamMember.status == TeamMemberStatus.ACTIVE,
        )
        clients_q = select(Audit.client_organization_id).where(
            or_(
                Audit.provider_organization_id.in_(managed),
                Audit.provider_organization_id.in_(scoped) & Audit.id.in_(team_audits),
                Audit.client_organization_id.in_(client),
            )
        )
    users = db.scalars(
        select(User)
        .where(User.id.in_(auditor_ids), User.is_active.is_(True))
        .order_by(User.full_name, User.id)
        .limit(500)
    ).all()
    auditors = [UserRef(id=u.id, full_name=u.full_name, email=u.email) for u in users]
    if not me.is_platform_admin and not any(a.id == me.id for a in auditors):
        auditors.insert(0, UserRef(id=me.id, full_name=me.full_name, email=me.email))
    orgs = db.scalars(
        select(Organization)
        .where(Organization.id.in_(clients_q))
        .order_by(Organization.name, Organization.id)
        .limit(500)
    ).all()
    return CalendarFiltersOut(
        auditors=auditors, clients=[OrgRef(id=o.id, name=o.name) for o in orgs]
    )


@global_router.get("/calendar", response_model=list[CalendarEventOut])
def my_calendar(
    auth: CurrentAuth,
    db: DB,
    start: Annotated[datetime | None, Query(alias="from")] = None,
    end: Annotated[datetime | None, Query(alias="to")] = None,
    audit_id: uuid.UUID | None = None,
    client_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    include_cancelled: bool = False,
) -> list[CalendarEventOut]:
    """General, per-auditor and per-client views across the caller's audits.

    * provider managers (non team-scoped roles) see every event of their provider
      organisations and may filter by any auditor of those organisations;
    * team-scoped auditors see the events of audits where they are an active team
      member or an attendee, and only their own agenda in the per-auditor view;
    * client users see only ``engagement`` events of their own organisation's audits;
    * the platform administrator sees everything, read-only.
    """
    start, end = _range(start, end)
    me = auth.user
    stmt = (
        select(CalendarEvent)
        .join(Audit, Audit.id == CalendarEvent.audit_id)
        .where(CalendarEvent.starts_at < end, CalendarEvent.ends_at >= start)
    )
    if not me.is_platform_admin:
        managed, scoped, client = _calendar_scope(auth)
        team_audits = select(AuditTeamMember.audit_id).where(
            AuditTeamMember.user_id == me.id,
            AuditTeamMember.status == TeamMemberStatus.ACTIVE,
        )
        attending = select(CalendarAttendee.event_id).where(CalendarAttendee.user_id == me.id)
        conds = [
            Audit.provider_organization_id.in_(managed),
            (Audit.provider_organization_id.in_(scoped))
            & (Audit.id.in_(team_audits) | CalendarEvent.id.in_(attending)),
            (Audit.client_organization_id.in_(client))
            & (CalendarEvent.visibility == CalendarVisibility.ENGAGEMENT),
        ]
        stmt = stmt.where(or_(*conds))
        if user_id is not None and user_id != me.id:
            # Somebody else's agenda: provider managers only, for their own colleagues.
            colleague = db.scalar(
                select(Membership.id).where(
                    Membership.user_id == user_id,
                    Membership.organization_id.in_(managed),
                    Membership.is_active.is_(True),
                )
            )
            if colleague is None:
                raise not_found()
    if user_id is not None:
        stmt = stmt.where(
            CalendarEvent.id.in_(
                select(CalendarAttendee.event_id).where(CalendarAttendee.user_id == user_id)
            )
        )
    if audit_id is not None:
        stmt = stmt.where(CalendarEvent.audit_id == audit_id)
    if client_id is not None:
        stmt = stmt.where(CalendarEvent.client_organization_id == client_id)
    if not include_cancelled:
        stmt = stmt.where(CalendarEvent.status == CalendarEventStatus.SCHEDULED)
    rows = list(db.scalars(stmt.order_by(CalendarEvent.starts_at, CalendarEvent.id).limit(1000)))
    return _events_out(db, rows)


@global_router.get("/notifications/email-delivery", response_model=EmailDeliveryOut)
def email_delivery(auth: CurrentAuth) -> EmailDeliveryOut:
    """Whether notification e-mail can be delivered (an SMTP relay is configured)."""
    return EmailDeliveryOut(
        email_delivery="available" if notifications.email_channel_available() else "unavailable"
    )


# --- tasks ----------------------------------------------------------------------------


def _task_out(
    db: Session, rows: list[AuditTask], access: AuditAccess | None, audits: dict[uuid.UUID, Audit]
) -> list[TaskOut]:
    refs = svc.user_refs(db, [u for t in rows for u in (t.assignee_user_id, t.created_by_user_id)])
    today = date.today()
    out: list[TaskOut] = []
    for t in rows:
        allowed: list[TaskStatus] = []
        if access is not None and access.provider_role is not None:
            manage = access.can(Permission.TASK_MANAGE)
            work = access.can(Permission.TASK_WORK) and t.assignee_user_id == access.auth.user.id
            for target in sorted(TASK_TRANSITIONS[t.status]):
                if manage or (work and target != TaskStatus.CANCELLED):
                    if (
                        t.status == TaskStatus.WAITING_REVIEW
                        and target == TaskStatus.DONE
                        and (not manage or t.assignee_user_id == access.auth.user.id)
                    ):
                        continue
                    allowed.append(target)
        out.append(
            TaskOut(
                id=t.id,
                audit_id=t.audit_id,
                audit_reference=audits[t.audit_id].reference,
                title=t.title,
                description=t.description,
                assignee=_ref(refs, t.assignee_user_id),
                priority=t.priority,
                due_date=t.due_date,
                overdue=bool(t.due_date and t.due_date < today and t.status not in TASK_TERMINAL),
                status=t.status,
                status_note=t.status_note,
                client_visible=t.client_visible,
                technical_evidence_id=t.technical_evidence_id
                if access is None or access.provider_role is not None
                else None,
                document_request_id=t.document_request_id,
                version=t.version,
                created_by=_ref(refs, t.created_by_user_id),
                created_at=t.created_at,
                updated_at=t.updated_at,
                completed_at=t.completed_at,
                allowed_transitions=allowed,
            )
        )
    return out


def _task(db: Session, access: AuditAccess, task_id: uuid.UUID, *, lock: bool = False) -> AuditTask:
    t = db.get(AuditTask, task_id, with_for_update=lock)
    if t is None or t.audit_id != access.audit.id:
        raise not_found()
    if _client_view(access) and not t.client_visible:
        raise not_found()
    return t


@router.get("/tasks", response_model=Page[TaskOut])
def list_tasks(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    status_filter: Annotated[list[TaskStatus] | None, Query(alias="status")] = None,
    assignee_id: uuid.UUID | None = None,
    priority: TaskPriority | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    overdue: bool = False,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
) -> Page[TaskOut]:
    access = load_audit_access(db, auth, audit_id)
    stmt = select(AuditTask).where(AuditTask.audit_id == access.audit.id)
    if _client_view(access):
        stmt = stmt.where(AuditTask.client_visible.is_(True))
    if status_filter:
        stmt = stmt.where(AuditTask.status.in_(status_filter))
    if assignee_id:
        stmt = stmt.where(AuditTask.assignee_user_id == assignee_id)
    if priority:
        stmt = stmt.where(AuditTask.priority == priority)
    if q and q.strip():
        pattern = f"%{q.strip().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(AuditTask.title.ilike(pattern, escape="\\"))
    if overdue:
        stmt = stmt.where(
            AuditTask.due_date < date.today(), AuditTask.status.not_in(list(TASK_TERMINAL))
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(AuditTask.due_date.asc().nulls_last(), AuditTask.created_at, AuditTask.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return Page[TaskOut](
        items=_task_out(db, rows, access, {access.audit.id: access.audit}),
        total=total,
        page=page,
        page_size=page_size,
    )


@global_router.get("/tasks/mine", response_model=Page[TaskOut])
def my_tasks(
    auth: CurrentAuth,
    db: DB,
    include_closed: bool = False,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
) -> Page[TaskOut]:
    """Tasks assigned to the caller, across audits where the caller is still entitled."""
    stmt = select(AuditTask).where(AuditTask.assignee_user_id == auth.user.id)
    if not include_closed:
        stmt = stmt.where(AuditTask.status.not_in(list(TASK_TERMINAL)))
    org_ids = [m.organization_id for m in auth.memberships if m.is_active]
    stmt = stmt.join(Audit, Audit.id == AuditTask.audit_id).where(
        Audit.provider_organization_id.in_(org_ids)
    )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(AuditTask.due_date.asc().nulls_last(), AuditTask.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    audits = {
        a.id: a for a in db.scalars(select(Audit).where(Audit.id.in_({t.audit_id for t in rows})))
    }
    return Page[TaskOut](
        items=_task_out(db, rows, None, audits), total=total, page=page, page_size=page_size
    )


@router.post("/tasks", response_model=TaskOut, status_code=status.HTTP_201_CREATED)
def create_task(
    audit_id: uuid.UUID, body: TaskCreate, request: Request, auth: CurrentAuth, db: DB, ctx: Ctx
) -> TaskOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.TASK_MANAGE, db, ctx)
    _writable(access)
    task, created = task_ops.create(
        db,
        access.audit,
        auth.user.id,
        title=body.title,
        description=body.description,
        assignee_user_id=body.assignee_user_id,
        priority=body.priority,
        due_date=body.due_date,
        client_visible=body.client_visible,
        technical_evidence_id=body.technical_evidence_id,
        document_request_id=body.document_request_id,
        idempotency_key=idempotency_key(request),
    )
    if created:
        _log(
            db, access, ctx, "task.create", "audit_task", task.id, {"priority": task.priority.value}
        )
        db.commit()
    return _task_out(db, [task], access, {access.audit.id: access.audit})[0]


@router.patch("/tasks/{task_id}", response_model=TaskOut)
def update_task(
    audit_id: uuid.UUID, task_id: uuid.UUID, body: TaskUpdate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> TaskOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.TASK_MANAGE, db, ctx)
    _writable(access)
    task = _task(db, access, task_id, lock=True)
    fields = body.model_dump(exclude_unset=True, exclude={"version"})
    before = task.version
    task_ops.update(
        db, access.audit, task, auth.user.id, fields=fields, expected_version=body.version
    )
    if task.version != before:
        _log(db, access, ctx, "task.update", "audit_task", task.id, {"fields": sorted(fields)})
        db.commit()
    return _task_out(db, [task], access, {access.audit.id: access.audit})[0]


@router.post("/tasks/{task_id}/transition", response_model=TaskOut)
def transition_task(
    audit_id: uuid.UUID,
    task_id: uuid.UUID,
    body: TaskTransition,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> TaskOut:
    access = load_audit_access(db, auth, audit_id)
    require_any(access, db, ctx, Permission.TASK_MANAGE, Permission.TASK_WORK)
    _writable(access)
    task = _task(db, access, task_id, lock=True)
    before = task.status
    task_ops.transition(
        db,
        access.audit,
        task,
        auth.user.id,
        target=body.status,
        note=body.note,
        expected_version=body.version,
        can_manage=access.can(Permission.TASK_MANAGE),
    )
    _log(
        db,
        access,
        ctx,
        "task.transition",
        "audit_task",
        task.id,
        {"from": before.value, "to": body.status.value},
    )
    db.commit()
    return _task_out(db, [task], access, {access.audit.id: access.audit})[0]


@router.get("/tasks/{task_id}/history", response_model=list[HistoryOut])
def task_history(
    audit_id: uuid.UUID, task_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[HistoryOut]:
    access = load_audit_access(db, auth, audit_id)
    task = _task(db, access, task_id)
    return _history_out(db, task_ops.history(db, task.id))


# --- client requests ------------------------------------------------------------------


def _files_out(db: Session, rows: list[OperationFile]) -> list[OperationFileOut]:
    refs = svc.user_refs(db, [f.uploaded_by_user_id for f in rows])
    return [
        OperationFileOut(
            id=f.id,
            filename=f.filename,
            version=f.version,
            supersedes_id=f.supersedes_id,
            content_type=f.content_type,
            size_bytes=f.size_bytes,
            sha256=f.sha256,
            description=f.description,
            uploaded_by=_ref(refs, f.uploaded_by_user_id),
            uploaded_side=f.uploaded_side,
            uploaded_at=f.uploaded_at,
            scan_status=f.scan_status.value,
            attached_message_id=f.attached_message_id,
            disposed_at=disposed_at(f),
        )
        for f in rows
    ]


def _requests_out(db: Session, audit: Audit, rows: list[DocumentRequest]) -> list[RequestOut]:
    refs = svc.user_refs(
        db,
        [
            u
            for r in rows
            for u in (
                r.assignee_user_id,
                r.responded_by_user_id,
                r.decided_by_user_id,
                r.created_by_user_id,
            )
        ],
    )
    today = date.today()
    waiting = (RequestStatus.OPEN, RequestStatus.REJECTED)
    return [
        RequestOut(
            id=r.id,
            audit_id=r.audit_id,
            audit_reference=audit.reference,
            label=req_ops.label(r),
            kind=r.kind,
            title=r.title,
            description=r.description,
            due_date=r.due_date,
            overdue=r.due_date < today and r.status in waiting,
            status=r.status,
            assignee=_ref(refs, r.assignee_user_id),
            match_id=r.match_id,
            response_text=r.response_text,
            responded_at=r.responded_at,
            responded_by=_ref(refs, r.responded_by_user_id),
            decision_note=r.decision_note,
            decided_at=r.decided_at,
            decided_by=_ref(refs, r.decided_by_user_id),
            version=r.version,
            created_by=_ref(refs, r.created_by_user_id),
            created_at=r.created_at,
            files=_files_out(
                db, op_files.owned(db, audit.id, FileOwnerKind.DOCUMENT_REQUEST, r.id)
            ),
        )
        for r in rows
    ]


def _request(
    db: Session, access: AuditAccess, request_id: uuid.UUID, *, lock: bool = False
) -> DocumentRequest:
    r = db.get(DocumentRequest, request_id, with_for_update=lock)
    if (
        r is None
        or r.audit_id != access.audit.id
        or r.client_organization_id != access.audit.client_organization_id
    ):
        raise not_found()
    return r


@router.get("/client-contacts", response_model=list[UserRef])
def client_contacts(audit_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx) -> list[UserRef]:
    """Active members of the audit's client organisation, so that the audit team can
    address a request, invite the client to an engagement meeting or name a risk owner
    (Sprint 09). Only for provider users who manage requests, the calendar or the risks of
    this audit; nobody else."""
    access = load_audit_access(db, auth, audit_id)
    if access.side != "provider":
        access.require(Permission.REQUEST_MANAGE, db, ctx)  # records the denial
    require_any(
        access,
        db,
        ctx,
        Permission.REQUEST_MANAGE,
        Permission.CALENDAR_MANAGE,
        Permission.RISK_MANAGE,
    )
    users = db.scalars(
        select(User)
        .join(Membership, Membership.user_id == User.id)
        .where(
            Membership.organization_id == access.audit.client_organization_id,
            Membership.is_active.is_(True),
            User.is_active.is_(True),
        )
        .order_by(User.full_name, User.id)
        .limit(cap(200))
    ).all()
    return [UserRef(id=u.id, full_name=u.full_name, email=u.email) for u in users]


@router.get("/requests", response_model=Page[RequestOut])
def list_requests(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    status_filter: Annotated[list[RequestStatus] | None, Query(alias="status")] = None,
    kind: RequestKind | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
) -> Page[RequestOut]:
    access = load_audit_access(db, auth, audit_id)
    stmt = select(DocumentRequest).where(
        DocumentRequest.audit_id == access.audit.id,
        DocumentRequest.client_organization_id == access.audit.client_organization_id,
    )
    if status_filter:
        stmt = stmt.where(DocumentRequest.status.in_(status_filter))
    if kind:
        stmt = stmt.where(DocumentRequest.kind == kind)
    if q and q.strip():
        pattern = f"%{q.strip().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(DocumentRequest.title.ilike(pattern, escape="\\"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(DocumentRequest.number.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return Page[RequestOut](
        items=_requests_out(db, access.audit, rows), total=total, page=page, page_size=page_size
    )


@router.post("/requests", response_model=RequestOut, status_code=status.HTTP_201_CREATED)
def create_request(
    audit_id: uuid.UUID, body: RequestCreate, request: Request, auth: CurrentAuth, db: DB, ctx: Ctx
) -> RequestOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REQUEST_MANAGE, db, ctx)
    _writable(access)
    req, created = req_ops.create(
        db,
        access.audit,
        auth.user.id,
        kind=body.kind,
        title=body.title,
        description=body.description,
        due_date=body.due_date,
        assignee_user_id=body.assignee_user_id,
        match_id=body.match_id,
        idempotency_key=idempotency_key(request),
    )
    if created:
        _log(
            db, access, ctx, "request.create", "document_request", req.id, {"kind": req.kind.value}
        )
        db.commit()
    return _requests_out(db, access.audit, [req])[0]


@router.get("/requests/{request_id}", response_model=RequestOut)
def get_request(
    audit_id: uuid.UUID, request_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> RequestOut:
    access = load_audit_access(db, auth, audit_id)
    return _requests_out(db, access.audit, [_request(db, access, request_id)])[0]


@router.post(
    "/requests/{request_id}/files",
    response_model=OperationFileOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
async def upload_request_file(
    audit_id: uuid.UUID,
    request_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    file: UploadFile = File(...),
    description: Annotated[str | None, Form(max_length=2000)] = None,
    version: Annotated[int | None, Form(ge=1)] = None,
) -> OperationFileOut:
    """Client upload in answer to a request. The file is validated (real type, size,
    PDF active content, SHA-256), quarantined and scanned; the request moves to
    CLIENT_RESPONDED. Nothing about risk, findings or the verdict changes."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REQUEST_RESPOND, db, ctx)
    _writable(access)
    req = _request(db, access, request_id, lock=True)
    check_version(req.version, version)
    if req.status not in (
        RequestStatus.OPEN,
        RequestStatus.CLIENT_RESPONDED,
        RequestStatus.REJECTED,
    ):
        raise AppError("request.not_answerable", status.HTTP_409_CONFLICT, status=req.status.value)
    upload = await read_validated_upload(file)
    row = op_files.store_in_quarantine(
        db,
        access.audit,
        FileOwnerKind.DOCUMENT_REQUEST,
        req.id,
        upload,
        auth.user.id,
        "client",
        description=description,
        declared_type=file.content_type,
        request_id=ctx.request_id,
    )
    req_ops.respond(db, access.audit, req, auth.user.id, text=None, file=row, expected_version=None)
    _log(
        db,
        access,
        ctx,
        "request.upload",
        "operation_file",
        row.id,
        {
            "request_id": str(req.id),
            "filename": row.filename,
            "version": row.version,
            "sha256": row.sha256,
            "size_bytes": row.size_bytes,
        },
    )
    db.commit()
    op_files.schedule_scan(db, row.id, ctx)
    db.commit()
    db.refresh(row)
    return _files_out(db, [row])[0]


@router.post(
    "/requests/{request_id}/files/from-library",
    response_model=OperationFileOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
def answer_request_from_library(
    audit_id: uuid.UUID,
    request_id: uuid.UUID,
    body: FromLibraryIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> OperationFileOut:
    """Sprint 10: answer with a library version instead of uploading again. The version
    is shared with the audit (a restricted one must already be shared), then copied
    through the same pipeline (quarantine and scan) and marked with its origin."""
    from app.services.library import engagement as lib_eng
    from app.services.library import files as lib_files
    from app.services.uploads import ValidatedUpload

    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REQUEST_RESPOND, db, ctx)
    access.require(Permission.DOCUMENT_MANAGE, db, ctx)
    _writable(access)
    req = _request(db, access, request_id, lock=True)
    check_version(req.version, body.version)
    if req.status not in (
        RequestStatus.OPEN,
        RequestStatus.CLIENT_RESPONDED,
        RequestStatus.REJECTED,
    ):
        raise AppError("request.not_answerable", status.HTTP_409_CONFLICT, status=req.status.value)
    doc, v, share = lib_eng.share_for_reuse(db, access, body.library_version_id, "request")
    data = lib_files.read(
        db,
        v,
        actor=auth.user,
        organization_id=access.acting_organization_id,
        ctx=ctx,
        audit_id=access.audit.id,
    )
    upload = ValidatedUpload(
        filename=v.filename, content_type=v.content_type, data=data, sha256=v.sha256
    )
    row = op_files.store_in_quarantine(
        db,
        access.audit,
        FileOwnerKind.DOCUMENT_REQUEST,
        req.id,
        upload,
        auth.user.id,
        "client",
        description=None,
        declared_type=v.content_type,
        request_id=ctx.request_id,
    )
    row.provenance = {
        **row.provenance,
        "library_document_id": str(doc.id),
        "library_version_id": str(v.id),
        "library_share_id": str(share.id),
    }
    req_ops.respond(db, access.audit, req, auth.user.id, text=None, file=row, expected_version=None)
    _log(
        db,
        access,
        ctx,
        "request.upload",
        "operation_file",
        row.id,
        {
            "request_id": str(req.id),
            "filename": row.filename,
            "version": row.version,
            "sha256": row.sha256,
            "library_version_id": str(v.id),
        },
    )
    db.commit()
    op_files.schedule_scan(db, row.id, ctx)
    db.commit()
    db.refresh(row)
    return _files_out(db, [row])[0]


@router.post("/requests/{request_id}/respond", response_model=RequestOut)
def respond_request(
    audit_id: uuid.UUID,
    request_id: uuid.UUID,
    body: RequestRespond,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RequestOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REQUEST_RESPOND, db, ctx)
    _writable(access)
    req = _request(db, access, request_id, lock=True)
    req_ops.respond(
        db,
        access.audit,
        req,
        auth.user.id,
        text=body.text,
        file=None,
        expected_version=body.version,
    )
    _log(db, access, ctx, "request.respond", "document_request", req.id)
    db.commit()
    return _requests_out(db, access.audit, [req])[0]


@router.post("/requests/{request_id}/review", response_model=RequestOut)
def review_request(
    audit_id: uuid.UUID,
    request_id: uuid.UUID,
    body: RequestVersion,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RequestOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REQUEST_MANAGE, db, ctx)
    _writable(access)
    req = _request(db, access, request_id, lock=True)
    req_ops.start_review(db, req, auth.user.id, body.version)
    _log(db, access, ctx, "request.review", "document_request", req.id)
    db.commit()
    return _requests_out(db, access.audit, [req])[0]


@router.post("/requests/{request_id}/decide", response_model=RequestOut)
def decide_request(
    audit_id: uuid.UUID,
    request_id: uuid.UUID,
    body: RequestDecision,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RequestOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REQUEST_MANAGE, db, ctx)
    _writable(access)
    req = _request(db, access, request_id, lock=True)
    req_ops.decide(
        db,
        access.audit,
        req,
        auth.user.id,
        accept=body.accept,
        note=body.note,
        expected_version=body.version,
    )
    _log(
        db,
        access,
        ctx,
        "request.decide",
        "document_request",
        req.id,
        {"decision": "accepted" if body.accept else "rejected"},
    )
    db.commit()
    return _requests_out(db, access.audit, [req])[0]


@router.post("/requests/{request_id}/reopen", response_model=RequestOut)
def reopen_request(
    audit_id: uuid.UUID,
    request_id: uuid.UUID,
    body: RequestReopen,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RequestOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REQUEST_MANAGE, db, ctx)
    _writable(access)
    req = _request(db, access, request_id, lock=True)
    req_ops.reopen(
        db,
        access.audit,
        req,
        auth.user.id,
        due_date=body.due_date,
        note=body.note,
        expected_version=body.version,
    )
    _log(db, access, ctx, "request.reopen", "document_request", req.id)
    db.commit()
    return _requests_out(db, access.audit, [req])[0]


@router.get("/requests/{request_id}/history", response_model=list[HistoryOut])
def request_history(
    audit_id: uuid.UUID, request_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[HistoryOut]:
    access = load_audit_access(db, auth, audit_id)
    req = _request(db, access, request_id)
    return _history_out(db, req_ops.history(db, req.id))


def file_response(
    db: Session,
    access: AuditAccess,
    ctx: Ctx,
    row: OperationFile,
    action: str,
    *,
    client_may_see: bool = False,
) -> Response:
    """Download of an operation file: CLEAN only, integrity checked, audited."""
    if row.scan_status == DocumentScanStatus.INFECTED:
        raise AppError("document.infected", status.HTTP_410_GONE)
    if row.purged_at is not None:
        raise AppError("document.disposed", status.HTTP_410_GONE)
    if row.scan_status != DocumentScanStatus.CLEAN:
        _log(
            db,
            access,
            ctx,
            action,
            "operation_file",
            row.id,
            {"scan_status": row.scan_status.value},
            "denied",
            client_may_see,
        )
        db.commit()
        raise AppError("document.scan_pending", status.HTTP_409_CONFLICT)
    try:
        data = get_document_store().get(
            row.client_organization_id, row.storage_key, sha256=row.sha256
        )
    except (StorageAccessDeniedError, StorageError) as exc:
        _log(
            db,
            access,
            ctx,
            "document.integrity_failure",
            "operation_file",
            row.id,
            {"error": type(exc).__name__},
            "failure",
        )
        db.commit()
        raise AppError("document.unavailable", status.HTTP_409_CONFLICT) from None
    _log(db, access, ctx, action, "operation_file", row.id, client_may_see=client_may_see)
    db.commit()
    return Response(
        content=data,
        media_type=row.content_type,
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(row.filename)}",
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.get("/requests/{request_id}/files/{file_id}/download", dependencies=[DownloadLimit])
def download_request_file(
    audit_id: uuid.UUID,
    request_id: uuid.UUID,
    file_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Response:
    access = load_audit_access(db, auth, audit_id)
    req = _request(db, access, request_id)
    row = db.get(OperationFile, file_id)
    if (
        row is None
        or row.owner_kind != FileOwnerKind.DOCUMENT_REQUEST
        or row.owner_id != req.id
        or row.client_organization_id != access.audit.client_organization_id
    ):
        raise not_found()
    return file_response(db, access, ctx, row, "request.download")


# --- remediation lifecycle ------------------------------------------------------------


def _remediation(
    db: Session, access: AuditAccess, match_id: uuid.UUID, *, lock: bool = True
) -> tuple[VulnerabilityMatch, Remediation]:
    match = db.scalar(
        select(VulnerabilityMatch).where(
            VulnerabilityMatch.id == match_id,
            VulnerabilityMatch.audit_id == access.audit.id,
            VulnerabilityMatch.organization_id == access.audit.client_organization_id,
        )
    )
    if match is None or (_client_view(access) and match.status not in CLIENT_VISIBLE):
        raise not_found()
    if lock and access.audit.status == AuditStatus.COMPLETED:
        # Sprint 16: the client's list records the same facts; its lock comes first.
        fixes.lock_list(db, access.audit.client_organization_id)
        db.refresh(match)
    stmt = select(Remediation).where(Remediation.match_id == match.id)
    rem = db.scalar(stmt.with_for_update() if lock else stmt)
    if rem is None:
        raise not_found()
    return match, rem


def _rem_out(db: Session, rem: Remediation) -> RemediationLifecycleOut:
    refs = svc.user_refs(db, [rem.owner_user_id])
    today = date.today()
    return RemediationLifecycleOut(
        id=rem.id,
        match_id=rem.match_id,
        lifecycle_status=rem.lifecycle_status,
        status=rem.status.value,
        measure=rem.measure,
        owner=_ref(refs, rem.owner_user_id),
        priority=rem.priority.value,
        due_date=rem.due_date,
        overdue=bool(
            rem.due_date
            and rem.due_date < today
            and rem.lifecycle_status
            not in (
                RemediationLifecycle.IMPLEMENTED,
                RemediationLifecycle.RETEST_REQUIRED,
                RemediationLifecycle.VERIFIED,
                RemediationLifecycle.ACCEPTED_RISK,
            )
        ),
        retest_requested_at=rem.retest_requested_at,
        history=_history_out(db, rem_ops.history(db, rem.id)),
    )


@router.get(
    "/vulnerabilities/{match_id}/remediation/lifecycle", response_model=RemediationLifecycleOut
)
def remediation_lifecycle(
    audit_id: uuid.UUID, match_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> RemediationLifecycleOut:
    access = load_audit_access(db, auth, audit_id)
    _, rem = _remediation(db, access, match_id, lock=False)
    return _rem_out(db, rem)


@router.post("/vulnerabilities/{match_id}/remediation/plan", response_model=RemediationLifecycleOut)
def plan_remediation(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    body: RemediationPlan,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RemediationLifecycleOut:
    """Client: the planned measure, its owner and due date (status PLANNED)."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.VULN_REMEDIATE, db, ctx)
    vuln_wf.require_open(access.audit)
    _, rem = _remediation(db, access, match_id)
    rem_ops.plan(
        db,
        access.audit,
        rem,
        auth.user.id,
        measure=body.measure,
        owner_user_id=body.owner_user_id,
        due_date=body.due_date,
        start=False,
    )
    _log(db, access, ctx, "remediation.plan", "remediation", rem.id)
    db.commit()
    return _rem_out(db, rem)


@router.post(
    "/vulnerabilities/{match_id}/remediation/request-retest",
    response_model=RemediationLifecycleOut,
)
def request_retest(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    body: RetestRequest,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RemediationLifecycleOut:
    """Auditor: the client's implementation must be retested (RETEST_REQUIRED). Only
    the auditor's retest (``/retest`` with result FIXED and evidence) reaches VERIFIED."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    vuln_wf.require_open(access.audit)
    match, rem = _remediation(db, access, match_id)
    rem_ops.request_retest(db, access.audit, match, rem, auth.user.id, body.note)
    _log(db, access, ctx, "remediation.request_retest", "remediation", rem.id)
    db.commit()
    return _rem_out(db, rem)
