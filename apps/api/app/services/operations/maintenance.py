"""Periodic operations maintenance (Sprint 07; Celery beat, every 15 minutes).

* reminders before calendar events (``remind_minutes``), once per scheduled time;
* task and document-request deadlines approaching (due today or tomorrow), once;
* document requests past their due date while still waiting for the client: EXPIRED;
* questionnaires waiting for the client: deadline approaching (due today or tomorrow), once
  per due date (Sprint 08; a questionnaire never expires by itself);
* risk treatments due today or tomorrow: the lead and, once shared, the owner, once per
  due date (Sprint 09);
* client library documents whose review or expiry date is within two weeks (the owner)
  and expired versions still shared with an open audit (the lead), once per date
  (Sprint 10);
* contestations of findings: the team before the response deadline, the reviewers before
  the decision deadline, the lead once a deadline has passed (Sprint 11);
* remediations past their due date and not implemented / verified / accepted:
  "remediation overdue", once per due date.

Idempotent: every notification has an operation key and each row records that it was
handled, so a re-run (or two beat instances) never notifies twice. Never extends or
closes anything else.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind, TeamRole
from app.core.operations import (
    TASK_TERMINAL,
    CalendarEventStatus,
    RemediationLifecycle,
    RequestStatus,
)
from app.core.questionnaires import WAITING_CLIENT_Q
from app.core.rbac import Permission
from app.core.vuln import VulnStatus
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditQuestionnaire,
    AuditTask,
    CalendarEvent,
    DocumentRequest,
    Remediation,
    User,
    VulnerabilityMatch,
)
from app.services import contestations, notifications
from app.services.fixes import following as fixes
from app.services.library import engagement as library_engagement
from app.services.operations import calendar as cal
from app.services.operations import requests as req_ops
from app.services.questionnaires import engagement as questionnaires
from app.services.retention import disposal
from app.services.risks import register as risk_register

_OVERDUE_EXEMPT = frozenset(
    {
        RemediationLifecycle.IMPLEMENTED,
        RemediationLifecycle.RETEST_REQUIRED,
        RemediationLifecycle.VERIFIED,
        RemediationLifecycle.ACCEPTED_RISK,
    }
)


def _still(db: Session, user_id: uuid.UUID, audit: Audit) -> list[User]:
    return _still_all(db, [user_id], audit)


def _still_all(db: Session, ids: list[uuid.UUID], audit: Audit) -> list[User]:
    """Those of them who can still open the audit."""
    able = notifications.with_access(db, ids, audit_id=audit.id, organization_id=None)
    return [u for i in ids if i in able and (u := db.get(User, i))]


def run(db: Session, now: datetime | None = None) -> dict[str, int]:
    now = now or utcnow()
    today = now.date()
    counts = {
        "reminders": 0,
        "tasks_due": 0,
        "requests_due": 0,
        "expired": 0,
        "overdue": 0,
        "questionnaires_due": 0,
        "risk_treatments_due": 0,
        "library_reminders": 0,
        "contestation_reminders": 0,
    }

    # 1. Calendar reminders.
    events = db.scalars(
        select(CalendarEvent)
        .where(
            CalendarEvent.status == CalendarEventStatus.SCHEDULED,
            CalendarEvent.reminded_at.is_(None),
            CalendarEvent.remind_minutes.is_not(None),
            CalendarEvent.starts_at > now,
            CalendarEvent.starts_at <= now + timedelta(days=14),
        )
        .with_for_update(skip_locked=True)
    ).all()
    for ev in events:
        assert ev.remind_minutes is not None
        if ev.starts_at - timedelta(minutes=ev.remind_minutes) > now:
            continue
        audit = db.get(Audit, ev.audit_id)
        assert audit is not None
        users = _still_all(db, cal.attendee_ids(db, ev.id), audit)
        if not users:
            users = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
        notifications.notify(
            db,
            users,
            NotificationKind.DEADLINE_APPROACHING,
            dedupe_key=f"deadline:event:{ev.id}:{ev.starts_at.isoformat()}",
            audit_id=audit.id,
            params={
                "reference": audit.reference,
                "title": ev.title,
                "due": ev.starts_at.astimezone(ZoneInfo(ev.timezone)).strftime("%Y-%m-%d %H:%M")
                + f" ({ev.timezone})",
            },
            link=f"/app/audits/{audit.id}/operations?tab=calendar",
        )
        ev.reminded_at = now
        counts["reminders"] += 1

    # 2. Task deadlines.
    tasks = db.scalars(
        select(AuditTask)
        .where(
            AuditTask.status.not_in(list(TASK_TERMINAL)),
            AuditTask.due_date.is_not(None),
            AuditTask.due_date <= today + timedelta(days=1),
            AuditTask.due_notified_on.is_(None),
            AuditTask.assignee_user_id.is_not(None),
        )
        .with_for_update(skip_locked=True)
    ).all()
    for task in tasks:
        audit = db.get(Audit, task.audit_id)
        assert audit is not None and task.assignee_user_id is not None
        users = _still(db, task.assignee_user_id, audit)
        if not users:  # the person left (R105): the lead decides who takes the task
            users = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
        if users:
            notifications.notify(
                db,
                users,
                NotificationKind.DEADLINE_APPROACHING,
                dedupe_key=f"deadline:task:{task.id}:{task.due_date}",
                audit_id=audit.id,
                params={
                    "reference": audit.reference,
                    "title": task.title,
                    "due": str(task.due_date),
                },
                link=f"/app/audits/{audit.id}/operations?tab=tasks",
            )
            counts["tasks_due"] += 1
        task.due_notified_on = today

    # 3. Document requests: expiry, then approaching deadlines.
    waiting = [RequestStatus.OPEN, RequestStatus.REJECTED]
    for req in db.scalars(
        select(DocumentRequest)
        .where(DocumentRequest.status.in_(waiting), DocumentRequest.due_date < today)
        .with_for_update(skip_locked=True)
    ).all():
        if req_ops.expire(db, req):
            counts["expired"] += 1
    for req in db.scalars(
        select(DocumentRequest)
        .where(
            DocumentRequest.status.in_(waiting),
            DocumentRequest.due_date <= today + timedelta(days=1),
            DocumentRequest.due_notified_on.is_(None),
        )
        .with_for_update(skip_locked=True)
    ).all():
        audit = db.get(Audit, req.audit_id)
        assert audit is not None
        notifications.notify(
            db,
            req_ops.respondents(db, audit, req),
            NotificationKind.DEADLINE_APPROACHING,
            dedupe_key=f"deadline:request:{req.id}:{req.due_date}",
            audit_id=audit.id,
            params={
                "reference": audit.reference,
                "title": f"{req_ops.label(req)} {req.title}",
                "due": str(req.due_date),
            },
            link=f"/app/audits/{audit.id}/operations?tab=requests",
        )
        req.due_notified_on = today
        counts["requests_due"] += 1

    # 4. Questionnaire deadlines (Sprint 08).
    for q in db.scalars(
        select(AuditQuestionnaire)
        .where(
            AuditQuestionnaire.status.in_(list(WAITING_CLIENT_Q)),
            AuditQuestionnaire.due_date <= today + timedelta(days=1),
            AuditQuestionnaire.due_notified_on.is_(None),
        )
        .with_for_update(skip_locked=True)
    ).all():
        audit = db.get(Audit, q.audit_id)
        assert audit is not None
        notifications.notify(
            db,
            questionnaires.respondents(db, audit, q),
            NotificationKind.DEADLINE_APPROACHING,
            dedupe_key=f"deadline:questionnaire:{q.id}:{q.due_date}",
            audit_id=audit.id,
            params={
                "reference": audit.reference,
                "title": f"QST-{q.number:03d}",
                "due": str(q.due_date),
            },
            link=f"/app/audits/{audit.id}/operations?tab=questionnaires",
        )
        q.due_notified_on = today
        counts["questionnaires_due"] += 1

    # 4b. Risk treatment due dates (Sprint 09), once per due date.
    counts["risk_treatments_due"] = risk_register.due_reminders(db, today)

    # 4c. Client library review and expiry dates, expired shared versions (Sprint 10).
    counts["library_reminders"] = library_engagement.due_reminders(db, today)

    # 4d. Contestation deadlines (Sprint 11): reminders only, nothing is decided.
    counts["contestation_reminders"] = contestations.due_reminders(db, today)

    # 4e. Disposal lists waiting for an administrator (Sprint 12), once per list.
    counts["disposal_reminders"] = disposal.reminders(db, utcnow())

    # 5. Overdue remediations.
    for rem in db.scalars(
        select(Remediation)
        .where(
            Remediation.due_date.is_not(None),
            Remediation.due_date < today,
            Remediation.lifecycle_status.not_in(list(_OVERDUE_EXEMPT)),
            Remediation.overdue_notified_on.is_(None),
        )
        .with_for_update(skip_locked=True)
    ).all():
        match = db.get(VulnerabilityMatch, rem.match_id)
        audit = db.get(Audit, match.audit_id) if match else None
        if match is not None and match.status == VulnStatus.FALSE_POSITIVE:
            continue  # rejected by an upheld contestation: nothing left to remediate
        if match is not None and fixes.followed(db, match.id) is not None:
            continue  # the client's own list reminds its owner (Sprint 16)
        if match is not None and audit is not None:
            notifications.notify(
                db,
                [
                    *notifications.org_users_with(
                        db, rem.organization_id, Permission.VULN_REMEDIATE
                    ),
                    *notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR]),
                ],
                NotificationKind.REMEDIATION_OVERDUE,
                dedupe_key=f"remediation_overdue:{rem.id}:{rem.due_date}",
                audit_id=audit.id,
                params={"reference": audit.reference, "due": str(rem.due_date)},
                link=f"/app/audits/{audit.id}/vulnerabilities/{match.id}",
            )
            counts["overdue"] += 1
        rem.overdue_notified_on = today
    db.flush()
    return counts


def today_utc() -> date:
    return utcnow().date()
