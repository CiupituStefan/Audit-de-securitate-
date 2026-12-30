"""Remediation lifecycle (Sprint 07), on top of the Sprint 05 remediation workflow.

``remediations.status`` and the vulnerability match status keep their Sprint 05
meaning; ``lifecycle_status`` is the operational view, moved only by these rules:

* OPEN / REOPENED: set when the auditor requires a remediation (REOPENED after a failed
  retest or a lapsed risk acceptance);
* PLANNED: the client records the measure, an owner and a due date;
* IN_PROGRESS / IMPLEMENTED: the client's progress and its *declaration* that the fix
  is in place (``vuln.client_update``) — a declaration is never a verification;
* RETEST_REQUIRED: an auditor asks for the retest;
* VERIFIED: only after an auditor's retest with result FIXED and evidence
  (``vuln.retest``); the client can never reach it;
* ACCEPTED_RISK: when a risk acceptance / exception is approved under the existing
  four-eyes rule; the finding and the match are kept, nothing is deleted.

Every change is appended to ``remediation_events``.
"""

from __future__ import annotations

import uuid
from datetime import date
from typing import Any

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus, NotificationKind, TeamRole
from app.core.operations import CLIENT_LIFECYCLE_TRANSITIONS, RemediationLifecycle
from app.db.base import utcnow
from app.models import Audit, Remediation, RemediationEvent, VulnerabilityMatch
from app.services import notifications
from app.services.operations.common import client_member, err


def set_lifecycle(
    db: Session,
    rem: Remediation,
    target: RemediationLifecycle,
    actor: uuid.UUID | None,
    side: str,
    *,
    audit_id: uuid.UUID,
    note: str | None = None,
    details: dict[str, Any] | None = None,
    action: str = "status",
) -> None:
    before = rem.lifecycle_status
    rem.lifecycle_status = target
    rem.lifecycle_changed_at = utcnow()
    db.add(
        RemediationEvent(
            remediation_id=rem.id,
            audit_id=audit_id,
            action=action,
            actor_user_id=actor,
            actor_side=side,
            from_status=before.value if before else None,
            to_status=target.value,
            note=note,
            details=details or {},
        )
    )


def for_match(db: Session, match_id: uuid.UUID) -> Remediation | None:
    return db.scalar(select(Remediation).where(Remediation.match_id == match_id))


def sync(
    db: Session,
    match: VulnerabilityMatch,
    target: RemediationLifecycle,
    actor: uuid.UUID | None,
    side: str,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Hook called by the Sprint 05 workflow after its own state change."""
    rem = for_match(db, match.id)
    if rem is None:
        return
    db.flush()
    set_lifecycle(db, rem, target, actor, side, audit_id=match.audit_id, note=note, details=details)


def plan(
    db: Session,
    audit: Audit,
    rem: Remediation,
    actor: uuid.UUID,
    *,
    measure: str,
    owner_user_id: uuid.UUID | None,
    due_date: date | None,
    start: bool,
) -> Remediation:
    """Client: record the planned measure (PLANNED), or plan and start (IN_PROGRESS is
    reached through the Sprint 05 progress endpoint, which also moves the match)."""
    allowed = CLIENT_LIFECYCLE_TRANSITIONS.get(rem.lifecycle_status, frozenset())
    if RemediationLifecycle.PLANNED not in allowed:
        raise err(
            "remediation.invalid_transition",
            current=rem.lifecycle_status.value,
            target=RemediationLifecycle.PLANNED.value,
        )
    if not measure.strip():
        raise err("vuln.justification_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if owner_user_id is not None and client_member(db, rem.organization_id, owner_user_id) is None:
        raise err("remediation.invalid_owner", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if due_date is not None and due_date < date.today():
        raise err("request.due_in_past", status.HTTP_422_UNPROCESSABLE_CONTENT)
    details = {
        "owner_user_id": str(owner_user_id) if owner_user_id else None,
        "due_date": due_date.isoformat() if due_date else None,
    }
    rem.measure = measure.strip()
    rem.owner_user_id = owner_user_id
    if due_date is not None:
        rem.due_date = due_date
        rem.overdue_notified_on = None
    set_lifecycle(
        db,
        rem,
        RemediationLifecycle.PLANNED,
        actor,
        "client",
        audit_id=audit.id,
        note=rem.measure,
        details=details,
        action="plan",
    )
    db.flush()
    if audit.status == AuditStatus.COMPLETED:
        from app.services.fixes import following as fixes

        match = db.get(VulnerabilityMatch, rem.match_id)
        assert match is not None
        fixes.from_plan(db, rem, match, actor)
    return rem


def hand_over(
    db: Session, rem: Remediation, to: uuid.UUID | None, actor: uuid.UUID, *, audit_id: uuid.UUID
) -> None:
    """The assignee left (Sprint 19): the item goes to a colleague, or to nobody."""
    details = {"from": str(rem.owner_user_id), "to": str(to) if to else None}
    rem.owner_user_id = to
    db.add(
        RemediationEvent(
            remediation_id=rem.id,
            audit_id=audit_id,
            action="handover",
            actor_user_id=actor,
            actor_side="client",
            details=details,
        )
    )
    db.flush()


def request_retest(
    db: Session,
    audit: Audit,
    match: VulnerabilityMatch,
    rem: Remediation,
    actor: uuid.UUID,
    note: str | None,
) -> Remediation:
    if rem.lifecycle_status != RemediationLifecycle.IMPLEMENTED:
        raise err(
            "remediation.invalid_transition",
            current=rem.lifecycle_status.value,
            target=RemediationLifecycle.RETEST_REQUIRED.value,
        )
    rem.retest_requested_at = utcnow()
    rem.retest_requested_by_user_id = actor
    set_lifecycle(
        db,
        rem,
        RemediationLifecycle.RETEST_REQUIRED,
        actor,
        "provider",
        audit_id=audit.id,
        note=(note or "").strip() or None,
    )
    db.flush()
    notifications.notify(
        db,
        notifications.team_users(
            db, audit.id, [TeamRole.LEAD_AUDITOR, TeamRole.TECHNICAL_SPECIALIST, TeamRole.AUDITOR]
        ),
        NotificationKind.RETEST_REQUIRED,
        dedupe_key=f"retest_required:{rem.id}:{rem.retest_requested_at.isoformat()}",
        audit_id=audit.id,
        params={"reference": audit.reference},
        link=f"/app/audits/{audit.id}/vulnerabilities/{match.id}",
        actor_id=actor,
    )
    return rem


def history(db: Session, remediation_id: uuid.UUID) -> list[RemediationEvent]:
    return list(
        db.scalars(
            select(RemediationEvent)
            .where(RemediationEvent.remediation_id == remediation_id)
            .order_by(RemediationEvent.created_at, RemediationEvent.id)
        )
    )
