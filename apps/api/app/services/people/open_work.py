"""What is open in somebody's name, and handing it over.

One list for three uses: what an administrator sees before removing a member, the
hand-over itself, and the check that nobody is removed from the platform while something
open still names them. Who may own what is decided where it always was: a successor who is
not allowed to take an item does not get it, and it is left without an owner.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.audit_domain import TERMINAL_STATUSES, TeamRole
from app.core.client_fixes import ACTIVE as FIX_ACTIVE
from app.core.client_risks import ACTIVE as FOLLOW_ACTIVE
from app.core.errors import AppError
from app.core.library import DocStatus
from app.core.library import label as doc_label
from app.core.operations import (
    TASK_TERMINAL,
    CalendarEventStatus,
    RemediationLifecycle,
    RequestStatus,
    TeamMemberStatus,
)
from app.core.questionnaires import CLIENT_EDITABLE, QuestionnaireStatus
from app.core.rbac import OrganizationKind
from app.core.risks import RiskStatus
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditQuestionnaire,
    AuditRisk,
    AuditTask,
    AuditTeamMember,
    CalendarAttendee,
    CalendarEvent,
    ClientFix,
    ClientRisk,
    DocumentRequest,
    LibraryDocument,
    Membership,
    Organization,
    Remediation,
    RiskRegister,
    VulnerabilityMatch,
)
from app.services import audits as audit_svc
from app.services import teams
from app.services.fixes import following as fixes
from app.services.library import documents as library
from app.services.operations import calendar, requests, tasks
from app.services.operations import remediation as remediations
from app.services.operations import team as team_ops
from app.services.operations.common import client_member
from app.services.questionnaires import engagement as questionnaires
from app.services.risks import following as followed
from app.services.risks import register

CLIENT, PROVIDER = OrganizationKind.CLIENT, OrganizationKind.PROVIDER


@dataclass(frozen=True)
class Item:
    id: uuid.UUID
    label: str
    title: str
    audit: str | None  # its reference


@dataclass(frozen=True)
class Kind:
    key: str
    sides: tuple[OrganizationKind, ...]
    row: type  # what is locked while it is handed over
    find: Callable[[uuid.UUID, uuid.UUID], Any]  # (organisation, person)
    show: Callable[[Any], Item]
    # (db, row, successor or nobody, who does it) -> whether the successor has it now
    give: Callable[[Session, Any, uuid.UUID | None, uuid.UUID], bool]


def _client(db: Session, org_id: uuid.UUID, user_id: uuid.UUID | None) -> uuid.UUID | None:
    return user_id if user_id and client_member(db, org_id, user_id) else None


# --- the client's side ---------------------------------------------------------------------


def _requests(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(DocumentRequest, Audit)
        .join(Audit, Audit.id == DocumentRequest.audit_id)
        .where(
            Audit.client_organization_id == org,
            DocumentRequest.assignee_user_id == user,
            DocumentRequest.status.not_in([RequestStatus.ACCEPTED, RequestStatus.EXPIRED]),
            Audit.status.not_in(TERMINAL_STATUSES),
        )
        .order_by(DocumentRequest.due_date, DocumentRequest.id)
    )


def _give_request(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    req, audit = row
    to = _client(db, audit.client_organization_id, to)
    requests.hand_over(db, req, to, actor)
    return to is not None


def _questionnaires(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(AuditQuestionnaire, Audit)
        .join(Audit, Audit.id == AuditQuestionnaire.audit_id)
        .where(
            Audit.client_organization_id == org,
            AuditQuestionnaire.assignee_user_id == user,
            # a draft is the audit team's own; the client does not see it
            AuditQuestionnaire.status.in_(
                [*CLIENT_EDITABLE, QuestionnaireStatus.SUBMITTED, QuestionnaireStatus.UNDER_REVIEW]
            ),
            Audit.status.not_in(TERMINAL_STATUSES),
        )
        .order_by(AuditQuestionnaire.due_date, AuditQuestionnaire.id)
    )


def _give_questionnaire(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    q, audit = row
    to = _client(db, audit.client_organization_id, to)
    questionnaires.hand_over(db, q, to, actor)
    return to is not None


def _risks(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(AuditRisk, Audit, RiskRegister)
        .join(Audit, Audit.id == AuditRisk.audit_id)
        .join(RiskRegister, RiskRegister.id == AuditRisk.register_id)
        .where(
            AuditRisk.client_organization_id == org,
            AuditRisk.owner_user_id == user,
            AuditRisk.status != RiskStatus.CLOSED,
            Audit.status.not_in(TERMINAL_STATUSES),
        )
        .order_by(Audit.reference, AuditRisk.number)
    )


def _give_risk(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    risk, audit, reg = row
    to = _client(db, audit.client_organization_id, to)
    register.hand_over(db, reg, risk, to, actor)
    return to is not None


def _followed_risks(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(ClientRisk)
        .where(
            ClientRisk.organization_id == org,
            ClientRisk.owner_user_id == user,
            ClientRisk.status.in_(list(FOLLOW_ACTIVE)),
            ClientRisk.merged_into_id.is_(None),
        )
        .order_by(ClientRisk.number)
    )


def _give_followed_risk(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    (e,) = row
    if to not in followed.active_owners(db, e.organization_id):
        to = None
    followed.edit(db, e, actor, {"owner_user_id": to}, None, tell=False)
    return to is not None


def _followed_fixes(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(ClientFix)
        .where(
            ClientFix.organization_id == org,
            ClientFix.owner_user_id == user,
            ClientFix.status.in_(list(FIX_ACTIVE)),
        )
        .order_by(ClientFix.number)
    )


def _give_followed_fix(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    (e,) = row
    if to not in fixes.active_owners(db, e.organization_id):
        to = None
    fixes.edit(db, e, actor, {"owner_user_id": to}, None, tell=False)
    return to is not None


REMEDIATION_CLOSED = (RemediationLifecycle.VERIFIED, RemediationLifecycle.ACCEPTED_RISK)


def _remediations(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(Remediation, Audit, VulnerabilityMatch)
        .join(VulnerabilityMatch, VulnerabilityMatch.id == Remediation.match_id)
        .join(Audit, Audit.id == VulnerabilityMatch.audit_id)
        .where(
            Remediation.organization_id == org,
            Remediation.owner_user_id == user,
            Remediation.lifecycle_status.not_in(REMEDIATION_CLOSED),
        )
        .order_by(Audit.reference, Remediation.id)
    )


def _give_remediation(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    rem, audit, _match = row
    to = _client(db, rem.organization_id, to)
    remediations.hand_over(db, rem, to, actor, audit_id=audit.id)
    return to is not None


def _documents(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(LibraryDocument)
        .where(
            LibraryDocument.organization_id == org,
            LibraryDocument.owner_user_id == user,
            LibraryDocument.status != DocStatus.ARCHIVED,
        )
        .order_by(LibraryDocument.number)
    )


def _give_document(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    (doc,) = row
    to = _client(db, doc.organization_id, to)
    library.hand_over(db, doc, to, actor)
    return to is not None


# --- the firm's side -----------------------------------------------------------------------


def _lead(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(Audit)
        .where(
            Audit.provider_organization_id == org,
            Audit.lead_auditor_id == user,
            Audit.status.not_in(TERMINAL_STATUSES),
        )
        .order_by(Audit.reference)
    )


def _give_lead(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    """An audit always has a lead: without a successor it keeps the old one, and the
    firm's administrators are told."""
    (audit,) = row
    if to is None:
        return False
    try:
        audit_svc.ensure_provider_auditor(db, audit.provider_organization_id, to)
    except AppError:
        return False
    audit.lead_auditor_id = to
    db.flush()
    db.expire(audit, ["lead_auditor"])
    teams.sync_lead(db, audit, actor)
    return True


def _places(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(AuditTeamMember, Audit)
        .join(Audit, Audit.id == AuditTeamMember.audit_id)
        .where(
            Audit.provider_organization_id == org,
            AuditTeamMember.user_id == user,
            AuditTeamMember.role != TeamRole.LEAD_AUDITOR,
            AuditTeamMember.status != TeamMemberStatus.WITHDRAWN,
            Audit.status.not_in(TERMINAL_STATUSES),
        )
        .order_by(Audit.reference)
    )


def _give_place(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    member, audit = row
    team_ops.change_status(
        db, member, TeamMemberStatus.WITHDRAWN, actor, "The person left the organisation."
    )
    if to is None or to == actor:  # nobody gives themselves a place in a team
        return False
    current = db.scalar(
        select(AuditTeamMember).where(
            AuditTeamMember.audit_id == audit.id, AuditTeamMember.user_id == to
        )
    )
    if current is not None:  # has a place already, with a role of their own
        return False
    try:
        user = teams.ensure_eligible(db, audit, to, member.role)
    except AppError:
        return False
    place = AuditTeamMember(
        audit_id=audit.id,
        user_id=to,
        role=member.role,
        added_by_user_id=actor,
        responsibilities=member.responsibilities,
        domains=list(member.domains or []),
        starts_on=member.starts_on,
        ends_on=member.ends_on,
    )
    db.add(place)
    db.flush()
    team_ops.record(db, audit.id, to, "add", actor, details={"role": member.role.value})
    teams.notify_assigned(db, audit, user, member.role, actor, str(place.id))
    return True


def _tasks(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(AuditTask, Audit)
        .join(Audit, Audit.id == AuditTask.audit_id)
        .where(
            Audit.provider_organization_id == org,
            AuditTask.assignee_user_id == user,
            AuditTask.status.not_in(TASK_TERMINAL),
            Audit.status.not_in(TERMINAL_STATUSES),
        )
        .order_by(AuditTask.due_date, AuditTask.id)
    )


def _give_task(db: Session, row: Any, to: uuid.UUID | None, actor: uuid.UUID) -> bool:
    task, audit = row
    if to is not None and not team_ops.is_working_member(db, audit.id, to):
        to = None
    tasks.hand_over(db, task, to, actor)
    return to is not None


# --- both ----------------------------------------------------------------------------------


def _meetings(org: uuid.UUID, user: uuid.UUID) -> Any:
    return (
        select(CalendarEvent, Audit, CalendarAttendee)
        .join(CalendarAttendee, CalendarAttendee.event_id == CalendarEvent.id)
        .join(Audit, Audit.id == CalendarEvent.audit_id)
        .where(
            or_(Audit.client_organization_id == org, Audit.provider_organization_id == org),
            CalendarAttendee.user_id == user,
            CalendarEvent.status == CalendarEventStatus.SCHEDULED,
            CalendarEvent.starts_at > utcnow(),
        )
        .order_by(CalendarEvent.starts_at, CalendarEvent.id)
    )


KINDS: tuple[Kind, ...] = (
    # A place in the team first: with it the successor may take the tasks.
    Kind(
        "lead",
        (PROVIDER,),
        Audit,
        _lead,
        lambda r: Item(r[0].id, "", r[0].title, r[0].reference),
        _give_lead,
    ),
    Kind(
        "places",
        (PROVIDER,),
        AuditTeamMember,
        _places,
        lambda r: Item(r[0].id, r[0].role.value, r[1].title, r[1].reference),
        _give_place,
    ),
    Kind(
        "tasks",
        (PROVIDER,),
        AuditTask,
        _tasks,
        lambda r: Item(r[0].id, "", r[0].title, r[1].reference),
        _give_task,
    ),
    Kind(
        "requests",
        (CLIENT,),
        DocumentRequest,
        _requests,
        lambda r: Item(r[0].id, requests.label(r[0]), r[0].title, r[1].reference),
        _give_request,
    ),
    Kind(
        "questionnaires",
        (CLIENT,),
        AuditQuestionnaire,
        _questionnaires,
        lambda r: Item(r[0].id, questionnaires.label(r[0]), "", r[1].reference),
        _give_questionnaire,
    ),
    Kind(
        "risks",
        (CLIENT,),
        AuditRisk,
        _risks,
        lambda r: Item(r[0].id, register.label(r[0]), r[0].title, r[1].reference),
        _give_risk,
    ),
    Kind(
        "followed_risks",
        (CLIENT,),
        ClientRisk,
        _followed_risks,
        lambda r: Item(r[0].id, followed.label(r[0]), r[0].title, None),
        _give_followed_risk,
    ),
    Kind(
        "remediations",
        (CLIENT,),
        Remediation,
        _remediations,
        lambda r: Item(r[0].id, "", r[2].product or "", r[1].reference),
        _give_remediation,
    ),
    Kind(
        "followed_fixes",
        (CLIENT,),
        ClientFix,
        _followed_fixes,
        lambda r: Item(r[0].id, fixes.label(r[0]), r[0].title, None),
        _give_followed_fix,
    ),
    Kind(
        "documents",
        (CLIENT,),
        LibraryDocument,
        _documents,
        lambda r: Item(r[0].id, doc_label(r[0].number), r[0].title, None),
        _give_document,
    ),
    Kind(
        "meetings",
        (CLIENT, PROVIDER),
        CalendarEvent,
        _meetings,
        lambda r: Item(r[0].id, r[0].starts_at.date().isoformat(), r[0].title, r[1].reference),
        lambda db, r, to, actor: calendar.hand_over(db, r[1], r[0], r[2], to, actor),
    ),
)
BY_KEY = {k.key: k for k in KINDS}


def rows(
    db: Session, kind: Kind, org_id: uuid.UUID, user_id: uuid.UUID, *, lock: bool = False
) -> list[Any]:
    stmt = kind.find(org_id, user_id)
    return list(db.execute(stmt.with_for_update(of=kind.row) if lock else stmt).all())


def of(db: Session, org: Organization, user_id: uuid.UUID) -> dict[str, list[Item]]:
    """What is open in this person's name in ``org``, by kind; kinds without any left out."""
    out = {}
    for kind in KINDS:
        if org.kind in kind.sides:
            found = rows(db, kind, org.id, user_id)
            if found:
                out[kind.key] = [kind.show(r) for r in found]
    return out


def anywhere(db: Session, user_id: uuid.UUID) -> int:
    """How many open items name this person, in every organisation they were a member of."""
    orgs = db.scalars(
        select(Organization)
        .join(Membership, Membership.organization_id == Organization.id)
        .where(Membership.user_id == user_id)
    )
    return sum(len(items) for org in orgs for items in of(db, org, user_id).values())
