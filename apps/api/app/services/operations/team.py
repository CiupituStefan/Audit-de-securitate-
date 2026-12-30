"""Audit team management, Sprint 07 extension.

The Sprint 03 rules stay: one lead (set only through the audit), nobody changes their
own membership, provider members only, client users never manage the team. Added:

* responsibilities, technical domains and an assignment period per member;
* suspension / withdrawal / reinstatement with a mandatory reason; a suspended or
  withdrawn member, or one outside the period, has no team rights
  (``engagement_access.team_role_of``);
* ``audit_team_events``: every change is appended; nothing is ever rewritten.
"""

from __future__ import annotations

import uuid
from datetime import date
from typing import Any

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import TeamRole
from app.core.operations import TEAM_MEMBER_TRANSITIONS, TeamMemberStatus
from app.db.base import utcnow
from app.models import Audit, AuditTeamEvent, AuditTeamMember, Membership
from app.services.operations.common import err

# Display names used by the Sprint 07 specification.
TEAM_ROLE_LABELS: dict[TeamRole, str] = {
    TeamRole.LEAD_AUDITOR: "Lead Auditor",
    TeamRole.AUDITOR: "Auditor",
    TeamRole.TECHNICAL_SPECIALIST: "Technical Auditor",
    TeamRole.COMPLIANCE_SPECIALIST: "Compliance Auditor",
    TeamRole.REVIEWER: "Reviewer",
    TeamRole.OBSERVER: "Observer",
}


def record(
    db: Session,
    audit_id: uuid.UUID,
    member_user_id: uuid.UUID,
    action: str,
    actor: uuid.UUID | None,
    *,
    from_status: str | None = None,
    to_status: str | None = None,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditTeamEvent(
            audit_id=audit_id,
            member_user_id=member_user_id,
            action=action,
            actor_user_id=actor,
            actor_side="provider",
            from_status=from_status,
            to_status=to_status,
            note=note,
            details=details or {},
        )
    )


def _iso(value: date | None) -> str | None:
    return value.isoformat() if value else None


def update_details(
    db: Session,
    member: AuditTeamMember,
    actor: uuid.UUID,
    *,
    fields: dict[str, Any],
) -> bool:
    """Responsibilities, domains and period. Returns True when something changed."""
    changes: dict[str, Any] = {}
    for name in ("responsibilities", "domains", "starts_on", "ends_on"):
        if name not in fields:
            continue
        new = fields[name]
        if name == "domains":
            new = sorted({str(d) for d in (new or [])})
        old = getattr(member, name)
        if old != new:
            changes[name] = {
                "from": _iso(old) if isinstance(old, date) else old,
                "to": _iso(new) if isinstance(new, date) else new,
            }
            setattr(member, name, new)
    if member.starts_on and member.ends_on and member.ends_on < member.starts_on:
        raise err("validation.end_before_start", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if changes:
        record(db, member.audit_id, member.user_id, "details", actor, details=changes)
    return bool(changes)


def change_status(
    db: Session,
    member: AuditTeamMember,
    target: TeamMemberStatus,
    actor: uuid.UUID,
    reason: str,
) -> None:
    if member.role == TeamRole.LEAD_AUDITOR:
        raise err("team.lead_immutable")
    if not reason.strip():
        raise err("team.reason_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if target not in TEAM_MEMBER_TRANSITIONS[member.status]:
        raise err("team.invalid_status", current=member.status.value, target=target.value)
    before = member.status
    member.status = target
    member.status_reason = reason.strip()
    member.status_changed_at = utcnow()
    member.status_changed_by_user_id = actor
    record(
        db,
        member.audit_id,
        member.user_id,
        "status",
        actor,
        from_status=before.value,
        to_status=target.value,
        note=reason.strip(),
    )


def history(db: Session, audit_id: uuid.UUID) -> list[AuditTeamEvent]:
    return list(
        db.scalars(
            select(AuditTeamEvent)
            .where(AuditTeamEvent.audit_id == audit_id)
            .order_by(AuditTeamEvent.created_at, AuditTeamEvent.id)
        )
    )


def active_members(db: Session, audit_id: uuid.UUID) -> list[AuditTeamMember]:
    """Those who can work today; somebody who left the firm has a place, but no access."""
    today = date.today()
    rows = db.scalars(
        select(AuditTeamMember)
        .join(Audit, Audit.id == AuditTeamMember.audit_id)
        .join(
            Membership,
            (Membership.user_id == AuditTeamMember.user_id)
            & (Membership.organization_id == Audit.provider_organization_id),
        )
        .where(
            AuditTeamMember.audit_id == audit_id,
            AuditTeamMember.status == TeamMemberStatus.ACTIVE,
            Membership.is_active.is_(True),
        )
    )
    return [
        m
        for m in rows
        if (m.starts_on is None or m.starts_on <= today)
        and (m.ends_on is None or m.ends_on >= today)
    ]


def is_working_member(db: Session, audit_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """An active, in-period team member who is neither observer nor reviewer."""
    return any(
        m.user_id == user_id and m.role not in (TeamRole.OBSERVER, TeamRole.REVIEWER)
        for m in active_members(db, audit_id)
    )


def is_active_member(db: Session, audit_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    return any(m.user_id == user_id for m in active_members(db, audit_id))
