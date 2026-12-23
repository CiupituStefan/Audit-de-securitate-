"""Audit team membership rules (Sprint 03).

* The audit's lead auditor is always the team's single ``lead_auditor``; that team role
  is only ever set through ``Audit.lead_auditor_id`` (create / edit audit), never through
  the team endpoints. A replaced lead stays on the team as ``auditor``.
* Members must be active members of the provider organisation; working roles require
  an auditor-capable organisation role, ``observer`` accepts any provider member.
* Nobody adds, changes or removes their own team membership.
"""

from __future__ import annotations

import uuid

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind, TeamRole
from app.core.errors import AppError
from app.core.rbac import TEAM_WORKING_ROLES
from app.models import Audit, AuditTeamMember, Membership, User
from app.services import notifications


def members(db: Session, audit_id: uuid.UUID) -> list[AuditTeamMember]:
    return list(
        db.scalars(
            select(AuditTeamMember)
            .where(AuditTeamMember.audit_id == audit_id)
            .order_by(AuditTeamMember.created_at, AuditTeamMember.id)
        )
    )


def ensure_eligible(db: Session, audit: Audit, user_id: uuid.UUID, role: TeamRole) -> User:
    row = db.execute(
        select(User, Membership.role)
        .join(Membership, Membership.user_id == User.id)
        .where(
            User.id == user_id,
            User.is_active.is_(True),
            Membership.organization_id == audit.provider_organization_id,
            Membership.is_active.is_(True),
        )
    ).first()
    if row is None:
        raise AppError("team.invalid_member", status.HTTP_422_UNPROCESSABLE_CONTENT)
    user, org_role = row
    if role != TeamRole.OBSERVER and org_role not in TEAM_WORKING_ROLES:
        raise AppError("team.role_not_allowed", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return user


def notify_assigned(
    db: Session, audit: Audit, user: User, role: TeamRole, actor_id: uuid.UUID, operation: str
) -> None:
    """``operation`` identifies the assignment so retries never notify twice."""
    notifications.notify(
        db,
        [user],
        NotificationKind.AUDIT_ASSIGNED,
        dedupe_key=f"audit_assigned:{audit.id}:{operation}:{role.value}",
        audit_id=audit.id,
        params={"reference": audit.reference, "title": audit.title, "role": role.value},
        link=f"/app/audits/{audit.id}",
        actor_id=actor_id,
    )


def sync_lead(db: Session, audit: Audit, actor_id: uuid.UUID) -> None:
    """Make the team reflect ``audit.lead_auditor_id`` (one lead, old lead demoted).

    Sprint 07: every change is appended to the team history, and a lead who had been
    suspended or withdrawn as a member is active again (the lead always has rights)."""
    from app.core.operations import TeamMemberStatus
    from app.services.operations import team as team_ops

    rows = members(db, audit.id)
    for m in rows:
        if m.role == TeamRole.LEAD_AUDITOR and m.user_id != audit.lead_auditor_id:
            m.role = TeamRole.AUDITOR
            team_ops.record(
                db,
                audit.id,
                m.user_id,
                "role",
                actor_id,
                details={"from": TeamRole.LEAD_AUDITOR.value, "to": TeamRole.AUDITOR.value},
            )
    current = next((m for m in rows if m.user_id == audit.lead_auditor_id), None)
    if current is None:
        db.add(
            AuditTeamMember(
                audit_id=audit.id,
                user_id=audit.lead_auditor_id,
                role=TeamRole.LEAD_AUDITOR,
                added_by_user_id=actor_id,
            )
        )
        team_ops.record(
            db,
            audit.id,
            audit.lead_auditor_id,
            "add",
            actor_id,
            details={"role": TeamRole.LEAD_AUDITOR.value},
        )
    elif current.role != TeamRole.LEAD_AUDITOR or current.status != TeamMemberStatus.ACTIVE:
        team_ops.record(
            db,
            audit.id,
            current.user_id,
            "role",
            actor_id,
            from_status=current.status.value,
            to_status=TeamMemberStatus.ACTIVE.value,
            details={"from": current.role.value, "to": TeamRole.LEAD_AUDITOR.value},
        )
        current.role = TeamRole.LEAD_AUDITOR
        current.status = TeamMemberStatus.ACTIVE
        current.ends_on = None
        current.starts_on = None
    db.flush()
    lead = db.get(User, audit.lead_auditor_id)
    if lead is not None:
        notify_assigned(db, audit, lead, TeamRole.LEAD_AUDITOR, actor_id, f"lead:{lead.id}")
