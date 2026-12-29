"""Operational dashboards (Sprint 07). Every figure is computed server-side and filtered
by tenant and role in the SQL itself; nothing here returns another organisation's rows.

* platform: the platform administrator only (aggregates over all tenants, no content);
* lead: audits the caller leads, or (provider managers) of their provider organisations;
* reviewer: audits where the caller is an active team reviewer;
* client: audits of the caller's client organisations, client-visible data only.
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import Auth
from app.core.audit_domain import AuditStatus, TeamRole
from app.core.operations import (
    TASK_TERMINAL,
    RemediationLifecycle,
    RequestStatus,
    TaskStatus,
    TeamMemberStatus,
)
from app.core.questionnaires import WAITING_CLIENT_Q, QuestionnaireStatus
from app.core.rbac import OrganizationKind, Role
from app.core.reports import RenderJobStatus, VersionStatus
from app.core.risks import OPEN_RISK, RegisterStatus
from app.core.technical import FindingStatus
from app.core.technical import TaskStatus as TechTaskStatus
from app.core.vuln import CLIENT_VISIBLE, SyncStatus, VulnStatus
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditQuestionnaire,
    AuditRisk,
    AuditTask,
    AuditTeamMember,
    ClientFixOccurrence,
    DocumentRequest,
    FeedSyncRun,
    Membership,
    Notification,
    Organization,
    Remediation,
    Report,
    ReportRenderJob,
    ReportVersion,
    RiskRegister,
    TechnicalFinding,
    TechnicalTask,
    User,
    VulnerabilityMatch,
)
from app.services import contestations
from app.services.fixes import following as fixes
from app.services.library import engagement as lib_eng
from app.services.retention import views as retention_views
from app.services.risks import following
from app.services.risks import register as risk_svc
from app.services.sso import common as sso

ACTIVE = [
    AuditStatus.APPROVED,
    AuditStatus.IN_PROGRESS,
    AuditStatus.EVIDENCE_COLLECTION,
    AuditStatus.REVIEW,
]
WAITING_CLIENT = [RequestStatus.OPEN, RequestStatus.REJECTED]
_OPEN_REM = [
    RemediationLifecycle.OPEN,
    RemediationLifecycle.PLANNED,
    RemediationLifecycle.IN_PROGRESS,
    RemediationLifecycle.REOPENED,
]


def _count(db: Session, stmt: Any) -> int:
    return db.scalar(select(func.count()).select_from(stmt.subquery())) or 0


def _orgs(auth: Auth, roles: set[Role]) -> list[uuid.UUID]:
    return [
        m.organization_id
        for m in auth.memberships
        if m.is_active and m.organization.is_active and m.role in roles
    ]


def _audit_rows(
    db: Session, audit_ids: list[uuid.UUID], *, client_only: bool = False
) -> list[dict[str, Any]]:
    if not audit_ids:
        return []
    today = date.today()
    # One query for all audits (Sprint 15, R53): this list has no upper limit.
    counts: dict[uuid.UUID, list[tuple[TaskStatus, int]]] = {}
    visible = [AuditTask.client_visible.is_(True)] if client_only else []
    for audit_id, status, n in db.execute(
        select(AuditTask.audit_id, AuditTask.status, func.count())
        .where(
            AuditTask.audit_id.in_(audit_ids), AuditTask.status != TaskStatus.CANCELLED, *visible
        )
        .group_by(AuditTask.audit_id, AuditTask.status)
    ):
        counts.setdefault(audit_id, []).append((status, n))
    out = []
    for a in db.scalars(
        select(Audit).where(Audit.id.in_(audit_ids)).order_by(Audit.end_date.asc().nulls_last())
    ):
        tasks = counts.get(a.id, [])
        total = sum(n for _, n in tasks)
        done = sum(n for s, n in tasks if s == TaskStatus.DONE)
        out.append(
            {
                "id": str(a.id),
                "reference": a.reference,
                "title": a.title,
                "status": a.status.value,
                "end_date": a.end_date.isoformat() if a.end_date else None,
                "overdue": bool(a.end_date and a.end_date < today and a.status in ACTIVE),
                "tasks_total": total,
                "tasks_done": done,
                "progress": round(100 * done / total) if total else None,
                "blocked_tasks": sum(n for s, n in tasks if s == TaskStatus.BLOCKED),
            }
        )
    return out


def platform(db: Session) -> tuple[dict[str, int], dict[str, list[dict[str, Any]]]]:
    day = utcnow() - timedelta(days=7)
    blocked_audits = select(AuditTask.audit_id).where(AuditTask.status == TaskStatus.BLOCKED)
    counters = {
        "active_audits": _count(db, select(Audit.id).where(Audit.status.in_(ACTIVE))),
        "blocked_audits": _count(
            db,
            select(Audit.id).where(Audit.status.in_(ACTIVE), Audit.id.in_(blocked_audits)),
        ),
        "clients": _count(
            db,
            select(Organization.id).where(
                Organization.kind == OrganizationKind.CLIENT, Organization.is_active.is_(True)
            ),
        ),
        "auditors": _count(
            db,
            select(func.distinct(Membership.user_id))
            .join(Organization, Organization.id == Membership.organization_id)
            .where(
                Organization.kind == OrganizationKind.PROVIDER,
                Membership.is_active.is_(True),
            ),
        ),
        "failed_notifications_7d": _count(
            db,
            select(Notification.id).where(
                Notification.email_status == "failed", Notification.created_at >= day
            ),
        ),
        "email_unavailable_7d": _count(
            db,
            select(Notification.id).where(
                Notification.email_status == "unavailable", Notification.created_at >= day
            ),
        ),
        "failed_render_jobs_7d": _count(
            db,
            select(ReportRenderJob.id).where(
                ReportRenderJob.status == RenderJobStatus.FAILED,
                ReportRenderJob.requested_at >= day,
            ),
        ),
        "failed_technical_tasks_7d": _count(
            db,
            select(TechnicalTask.id).where(
                TechnicalTask.status.in_([TechTaskStatus.FAILED, TechTaskStatus.BLOCKED]),
                TechnicalTask.created_at >= day,
            ),
        ),
        "failed_feed_syncs_7d": _count(
            db,
            select(FeedSyncRun.id).where(
                FeedSyncRun.status == SyncStatus.FAILED, FeedSyncRun.started_at >= day
            ),
        ),
        "overdue_remediations": _count(
            db,
            select(Remediation.id)
            .join(VulnerabilityMatch, VulnerabilityMatch.id == Remediation.match_id)
            .where(
                Remediation.due_date < date.today(),
                Remediation.lifecycle_status.in_(_OPEN_REM),
                # rejected by an upheld contestation (Sprint 11): nothing to remediate
                VulnerabilityMatch.status != VulnStatus.FALSE_POSITIVE,
            ),
        ),
        "expired_requests": _count(
            db, select(DocumentRequest.id).where(DocumentRequest.status == RequestStatus.EXPIRED)
        ),
    }
    load = db.execute(
        select(User.id, User.full_name, func.count(AuditTeamMember.id))
        .join(AuditTeamMember, AuditTeamMember.user_id == User.id)
        .join(Audit, Audit.id == AuditTeamMember.audit_id)
        .where(Audit.status.in_(ACTIVE), AuditTeamMember.status == TeamMemberStatus.ACTIVE)
        .group_by(User.id, User.full_name)
        .order_by(func.count(AuditTeamMember.id).desc())
        .limit(20)
    ).all()
    open_tasks = dict(
        db.execute(
            select(AuditTask.assignee_user_id, func.count())
            .where(AuditTask.status.not_in(list(TASK_TERMINAL)))
            .group_by(AuditTask.assignee_user_id)
        ).all()
    )
    risks = []
    if counters["failed_notifications_7d"]:
        risks.append({"key": "notifications_failed", "value": counters["failed_notifications_7d"]})
    if counters["email_unavailable_7d"]:
        risks.append({"key": "email_unavailable", "value": counters["email_unavailable_7d"]})
    for key in ("failed_render_jobs_7d", "failed_technical_tasks_7d", "failed_feed_syncs_7d"):
        if counters[key]:
            risks.append({"key": key, "value": counters[key]})
    if counters["overdue_remediations"]:
        risks.append({"key": "remediations_overdue", "value": counters["overdue_remediations"]})
    items = {
        "team_load": [
            {
                "user_id": str(uid),
                "name": name,
                "active_audits": n,
                "open_tasks": open_tasks.get(uid, 0),
            }
            for uid, name, n in load
        ],
        "operational_risks": risks,
    }
    return counters, items


def lead(db: Session, auth: Auth) -> tuple[dict[str, int], dict[str, list[dict[str, Any]]]]:
    me = auth.user.id
    managed = _orgs(auth, {Role.ORG_ADMIN})
    audits = list(
        db.scalars(
            select(Audit.id).where(
                Audit.status.not_in([AuditStatus.COMPLETED, AuditStatus.CANCELLED]),
                or_(
                    (Audit.lead_auditor_id == me)
                    & Audit.provider_organization_id.in_(_orgs(auth, set(Role))),
                    Audit.provider_organization_id.in_(managed),
                ),
            )
        )
    )
    today = date.today()
    soon = today + timedelta(days=7)
    tasks_open = select(AuditTask).where(
        AuditTask.audit_id.in_(audits), AuditTask.status.not_in(list(TASK_TERMINAL))
    )
    counters = {
        "assigned_audits": len(audits),
        "open_tasks": _count(db, tasks_open),
        "blocked_tasks": _count(db, tasks_open.where(AuditTask.status == TaskStatus.BLOCKED)),
        "deadlines_7d": _count(
            db, tasks_open.where(AuditTask.due_date <= soon, AuditTask.due_date.is_not(None))
        ),
        "pending_evidence": _count(
            db,
            select(DocumentRequest.id).where(
                DocumentRequest.audit_id.in_(audits),
                DocumentRequest.status.in_(
                    [RequestStatus.CLIENT_RESPONDED, RequestStatus.UNDER_REVIEW]
                ),
            ),
        ),
        "awaiting_client": _count(
            db,
            select(DocumentRequest.id).where(
                DocumentRequest.audit_id.in_(audits), DocumentRequest.status.in_(WAITING_CLIENT)
            ),
        ),
        # Sprint 08: questionnaires.
        "questionnaires_open": _count(
            db,
            select(AuditQuestionnaire.id).where(
                AuditQuestionnaire.audit_id.in_(audits),
                AuditQuestionnaire.status.in_(list(WAITING_CLIENT_Q)),
            ),
        ),
        "questionnaires_overdue": _count(
            db,
            select(AuditQuestionnaire.id).where(
                AuditQuestionnaire.audit_id.in_(audits),
                AuditQuestionnaire.status.in_(list(WAITING_CLIENT_Q)),
                AuditQuestionnaire.due_date < today,
            ),
        ),
        "questionnaires_to_review": _count(
            db,
            select(AuditQuestionnaire.id).where(
                AuditQuestionnaire.audit_id.in_(audits),
                AuditQuestionnaire.status.in_(
                    [QuestionnaireStatus.SUBMITTED, QuestionnaireStatus.UNDER_REVIEW]
                ),
            ),
        ),
        "findings_to_review": _count(
            db,
            select(TechnicalFinding.id).where(
                TechnicalFinding.audit_id.in_(audits),
                TechnicalFinding.status.in_([FindingStatus.DETECTED, FindingStatus.NEEDS_REVIEW]),
            ),
        )
        + _count(
            db,
            select(VulnerabilityMatch.id).where(
                VulnerabilityMatch.audit_id.in_(audits),
                or_(
                    VulnerabilityMatch.status.in_(
                        [
                            VulnStatus.DETECTED,
                            VulnStatus.POTENTIAL_MATCH,
                            VulnStatus.REQUIRES_REVIEW,
                            VulnStatus.READY_FOR_RETEST,
                        ]
                    ),
                    VulnerabilityMatch.needs_review.is_(True),
                ),
            ),
        ),
    }
    # Sprint 09: organisational risks.
    counters.update(risk_svc.open_counts_for_audits(db, audits))
    # Sprint 10: client library versions shared with these audits, not yet reviewed.
    counters["documents_to_review"] = lib_eng.unreviewed_for_audits(db, audits)
    # Sprint 11: contested findings waiting for the team, or past a deadline.
    counters.update(contestations.lead_counters(db, audits, today))
    # Sprint 12: retention, for the provider's administrators only.
    if managed:
        counters.update(retention_views.provider_counters(db, managed, me))
        counters.update(sso.dashboard_counters(db, managed, me))
    deadlines = [
        {
            "task_id": str(t.id),
            "audit_id": str(t.audit_id),
            "title": t.title,
            "due_date": t.due_date.isoformat() if t.due_date else None,
            "status": t.status.value,
            "overdue": bool(t.due_date and t.due_date < today),
        }
        for t in db.scalars(
            tasks_open.where(AuditTask.due_date <= soon).order_by(AuditTask.due_date).limit(20)
        )
    ]
    return counters, {"audits": _audit_rows(db, audits), "deadlines": deadlines}


def reviewer(db: Session, auth: Auth) -> tuple[dict[str, int], dict[str, list[dict[str, Any]]]]:
    me = auth.user.id
    today = date.today()
    audits = list(
        db.scalars(
            select(AuditTeamMember.audit_id)
            .join(Audit, Audit.id == AuditTeamMember.audit_id)
            .where(
                AuditTeamMember.user_id == me,
                AuditTeamMember.role == TeamRole.REVIEWER,
                AuditTeamMember.status == TeamMemberStatus.ACTIVE,
                or_(AuditTeamMember.starts_on.is_(None), AuditTeamMember.starts_on <= today),
                or_(AuditTeamMember.ends_on.is_(None), AuditTeamMember.ends_on >= today),
                Audit.lead_auditor_id != me,
                Audit.provider_organization_id.in_(_orgs(auth, set(Role))),
            )
        )
    )
    pending = list(
        db.execute(
            select(ReportVersion, Report)
            .join(Report, Report.id == ReportVersion.report_id)
            .where(
                Report.audit_id.in_(audits),
                ReportVersion.status.in_(
                    [VersionStatus.AUDITOR_REVIEW, VersionStatus.REVIEWER_APPROVAL]
                ),
            )
            .order_by(ReportVersion.status_changed_at)
        ).all()
    )
    contested = select(VulnerabilityMatch.id).where(
        VulnerabilityMatch.audit_id.in_(audits), VulnerabilityMatch.needs_review.is_(True)
    )
    counters = {
        "audits": len(audits),
        "pending_reports": len(pending),
        "approvals_needed": sum(
            1 for v, _ in pending if v.status == VersionStatus.REVIEWER_APPROVAL
        ),
        "contested_findings": _count(db, contested),
        # Sprint 11: contested findings this reviewer may decide.
        "contestations_to_decide": contestations.to_decide(db, audits, me),
        # Sprint 09: risk acceptances above the threshold waiting for this reviewer.
        "risk_acceptances_pending": risk_svc.pending_acceptances_for(db, audits),
        "decisions_7d": _count(
            db,
            select(ReportVersion.id)
            .join(Report, Report.id == ReportVersion.report_id)
            .where(
                Report.audit_id.in_(audits),
                ReportVersion.status.in_([VersionStatus.APPROVED, VersionStatus.DRAFT]),
                ReportVersion.status_changed_at >= utcnow() - timedelta(days=7),
            ),
        ),
    }
    items = {
        "pending_reports": [
            {
                "report_id": str(r.id),
                "version_id": str(v.id),
                "audit_id": str(r.audit_id),
                "kind": r.kind.value,
                "version": v.number,
                "status": v.status.value,
                "since": v.status_changed_at.isoformat() if v.status_changed_at else None,
            }
            for v, r in pending[:20]
        ],
    }
    return counters, items


def client(db: Session, auth: Auth) -> tuple[dict[str, int], dict[str, list[dict[str, Any]]]]:
    orgs = _orgs(auth, {Role.CLIENT_ADMIN, Role.CLIENT_USER, Role.VIEWER})
    statuses = dict(
        db.execute(
            select(Audit.id, Audit.status).where(
                Audit.client_organization_id.in_(orgs), Audit.status != AuditStatus.CANCELLED
            )
        ).all()
    )
    audits = list(statuses)
    open_requests = select(DocumentRequest).where(
        DocumentRequest.audit_id.in_(audits),
        DocumentRequest.client_organization_id.in_(orgs),
        DocumentRequest.status.in_(WAITING_CLIENT),
    )
    rems = (
        select(Remediation.id)
        .join(VulnerabilityMatch, VulnerabilityMatch.id == Remediation.match_id)
        .where(
            VulnerabilityMatch.audit_id.in_(audits),
            Remediation.organization_id.in_(orgs),
            VulnerabilityMatch.status.in_(list(CLIENT_VISIBLE)),
            # Sprint 16: after completion they are counted in the client's own list.
            ~select(ClientFixOccurrence.id)
            .where(ClientFixOccurrence.match_id == VulnerabilityMatch.id)
            .exists(),
        )
    )
    published = list(
        db.execute(
            select(ReportVersion, Report)
            .join(Report, Report.id == ReportVersion.report_id)
            .where(
                Report.audit_id.in_(audits),
                ReportVersion.status == VersionStatus.PUBLISHED,
            )
            .order_by(ReportVersion.status_changed_at.desc())
            .limit(20)
        ).all()
    )
    open_questionnaires = select(AuditQuestionnaire).where(
        AuditQuestionnaire.audit_id.in_(audits),
        AuditQuestionnaire.client_organization_id.in_(orgs),
        AuditQuestionnaire.status.in_(list(WAITING_CLIENT_Q)),
    )
    counters = {
        "audits": len(audits),
        "open_requests": _count(db, open_requests),
        "open_questionnaires": _count(db, open_questionnaires),
        "open_contestations": contestations.client_open(db, audits, auth.user.id),
        # Sprint 10: the client's document library (review and expiry dates, pending
        # restricted shares for an administrator other than the requester).
        **lib_eng.client_counters(db, orgs, auth.user.id, date.today()),
        # Sprint 09: open risks of shared registers that this user owns.
        "risks_owned": _count(
            db,
            select(AuditRisk.id)
            .join(RiskRegister, RiskRegister.id == AuditRisk.register_id)
            .where(
                AuditRisk.audit_id.in_(audits),
                AuditRisk.client_organization_id.in_(orgs),
                AuditRisk.owner_user_id == auth.user.id,
                AuditRisk.status.in_(list(OPEN_RISK)),
                RiskRegister.status == RegisterStatus.SHARED,
            ),
        ),
        "overdue_questionnaires": _count(
            db, open_questionnaires.where(AuditQuestionnaire.due_date < date.today())
        ),
        "missing_documents": _count(
            db,
            open_requests.where(DocumentRequest.kind != "clarification"),
        ),
        "overdue_requests": _count(
            db, open_requests.where(DocumentRequest.due_date < date.today())
        ),
        "open_remediations": _count(db, rems.where(Remediation.lifecycle_status.in_(_OPEN_REM))),
        "overdue_remediations": _count(
            db,
            rems.where(
                Remediation.lifecycle_status.in_(_OPEN_REM),
                Remediation.due_date < date.today(),
            ),
        ),
        "published_reports": len(published),
        # Sprint 12: files due for disposal within 90 days, active holds.
        **retention_views.client_counters(db, _orgs(auth, {Role.CLIENT_ADMIN})),
        # Sprint 13: single sign-on, for the client's administrators.
        **sso.dashboard_counters(db, _orgs(auth, {Role.CLIENT_ADMIN}), auth.user.id),
        # Sprint 14: the organisation's risks across audits.
        **following.dashboard_counters(db, orgs),
        # Sprint 16: its problems to fix across audits.
        **fixes.dashboard_counters(db, orgs),
    }
    items = {
        "audits": [
            {k: v for k, v in row.items() if k != "blocked_tasks"}
            for row in _audit_rows(
                db,
                [a for a, status in statuses.items() if status in ACTIVE],
                client_only=True,
            )
        ],
        "requests": [
            {
                "request_id": str(r.id),
                "audit_id": str(r.audit_id),
                "title": r.title,
                "kind": r.kind.value,
                "due_date": r.due_date.isoformat(),
                "status": r.status.value,
            }
            for r in db.scalars(open_requests.order_by(DocumentRequest.due_date).limit(20))
        ],
        "questionnaires": [
            {
                "questionnaire_id": str(q.id),
                "audit_id": str(q.audit_id),
                "reference": f"QST-{q.number:03d}",
                "due_date": q.due_date.isoformat(),
                "status": q.status.value,
            }
            for q in db.scalars(open_questionnaires.order_by(AuditQuestionnaire.due_date).limit(20))
        ],
        "published_reports": [
            {
                "report_id": str(r.id),
                "audit_id": str(r.audit_id),
                "kind": r.kind.value,
                "version": v.number,
                "published_at": v.status_changed_at.isoformat() if v.status_changed_at else None,
            }
            for v, r in published
        ],
    }
    return counters, items
