"""Notification hooks into earlier workflows (Sprint 07). They only notify: they never
change the state of a finding, a report or an approval."""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind, TeamRole
from app.core.rbac import Permission
from app.core.reports import VersionStatus
from app.models import Audit, Report, ReportVersion, VulnerabilityMatch
from app.services import notifications


def finding_confirmed(
    db: Session, audit: Audit, match: VulnerabilityMatch, actor: uuid.UUID
) -> None:
    notifications.notify(
        db,
        notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR, TeamRole.REVIEWER]),
        NotificationKind.FINDING_CONFIRMED,
        dedupe_key=f"finding_confirmed:{match.id}:{match.status.value}",
        audit_id=audit.id,
        params={"reference": audit.reference},
        link=f"/app/audits/{audit.id}/vulnerabilities/{match.id}",
        actor_id=actor,
    )


def report_status(db: Session, v: ReportVersion, actor: uuid.UUID) -> None:
    report = db.get(Report, v.report_id)
    if report is None:
        return
    audit = db.get(Audit, report.audit_id)
    if audit is None:
        return
    link = f"/app/audits/{audit.id}/reports/{report.id}"
    params = {"reference": audit.reference, "version": str(v.number)}
    if v.status == VersionStatus.REVIEWER_APPROVAL:
        notifications.notify(
            db,
            notifications.team_users(db, audit.id, [TeamRole.REVIEWER]),
            NotificationKind.APPROVAL_REQUIRED,
            dedupe_key=f"approval_required:{v.id}",
            audit_id=audit.id,
            params=params,
            link=link,
            actor_id=actor,
        )
    elif v.status == VersionStatus.PUBLISHED:
        notifications.notify(
            db,
            [
                *notifications.org_users_with(
                    db, audit.client_organization_id, Permission.AUDIT_READ
                ),
                *notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR]),
            ],
            NotificationKind.REPORT_READY,
            dedupe_key=f"report_ready:{v.id}",
            audit_id=audit.id,
            params=params,
            link=link,
            actor_id=actor,
        )
