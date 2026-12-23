"""Audit team: members and their engagement roles (Sprint 03, extended in Sprint 07).

Rights coming from a team role are enforced server-side in ``AuditAccess.can`` from the
explicit matrix ``TEAM_ROLE_PERMISSIONS``; the frontend only reflects them. Team changes
require ``team:manage`` (a provider-only permission: a client can never change the
auditors' team) and nobody can add, change or remove themselves.

Sprint 07: responsibilities, technical domains, assignment period, suspension /
withdrawal with a reason, and a team history that is appended to and never rewritten.
"""

from __future__ import annotations

import uuid
from datetime import date

from fastapi import APIRouter, Response, status
from sqlalchemy.exc import IntegrityError

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import WriteLimit
from app.core.audit_domain import TeamRole
from app.core.errors import AppError, not_found
from app.core.operations import TeamMemberStatus
from app.core.rbac import TEAM_ROLE_PERMISSIONS, Permission
from app.models import AuditTeamMember
from app.schemas.audits import (
    TeamEventOut,
    TeamMemberCreate,
    TeamMemberOut,
    TeamMemberStatusChange,
    TeamMemberUpdate,
    UserRef,
)
from app.services import audits as svc
from app.services import teams
from app.services.engagement_access import AuditAccess, load_audit_access
from app.services.operations import team as team_ops

router = APIRouter(prefix="/audits/{audit_id}/team", tags=["audit team"], dependencies=[WriteLimit])


def _effective(m: AuditTeamMember) -> bool:
    today = date.today()
    return (
        m.status == TeamMemberStatus.ACTIVE
        and (m.starts_on is None or m.starts_on <= today)
        and (m.ends_on is None or m.ends_on >= today)
    )


def _out(db: DB, rows: list[AuditTeamMember]) -> list[TeamMemberOut]:
    refs = svc.user_refs(db, [uid for m in rows for uid in (m.user_id, m.added_by_user_id)])
    return [
        TeamMemberOut(
            id=m.id,
            user=refs.get(m.user_id) or UserRef(id=m.user_id, full_name="", email=""),
            role=m.role,
            role_label=team_ops.TEAM_ROLE_LABELS[m.role],
            permissions=sorted(p.value for p in TEAM_ROLE_PERMISSIONS[m.role]),
            added_by=refs.get(m.added_by_user_id) if m.added_by_user_id else None,
            created_at=m.created_at,
            responsibilities=m.responsibilities,
            domains=list(m.domains or []),
            starts_on=m.starts_on,
            ends_on=m.ends_on,
            status=m.status,
            status_reason=m.status_reason,
            status_changed_at=m.status_changed_at,
            effective=_effective(m),
        )
        for m in rows
    ]


def _manage(db: DB, access: AuditAccess, ctx: Ctx, target_user_id: uuid.UUID) -> None:
    access.require(Permission.TEAM_MANAGE, db, ctx)
    svc.ensure_not_terminal(access.audit)
    if target_user_id == access.auth.user.id:
        svc.log_audit_event(
            db,
            access,
            "team.change",
            ctx,
            outcome="denied",
            target_type="user",
            target_id=target_user_id,
            details={"error": "self_change"},
        )
        db.commit()
        raise AppError("team.self_change", status.HTTP_403_FORBIDDEN)


def _member(db: DB, access: AuditAccess, member_id: uuid.UUID) -> AuditTeamMember:
    row = db.get(AuditTeamMember, member_id)
    if row is None or row.audit_id != access.audit.id:
        raise not_found()
    return row


@router.get("", response_model=list[TeamMemberOut])
def list_team(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[TeamMemberOut]:
    access = load_audit_access(db, auth, audit_id)
    return _out(db, teams.members(db, access.audit.id))


@router.get("/history", response_model=list[TeamEventOut])
def team_history(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[TeamEventOut]:
    access = load_audit_access(db, auth, audit_id)
    rows = team_ops.history(db, access.audit.id)
    refs = svc.user_refs(db, [u for e in rows for u in (e.member_user_id, e.actor_user_id)])
    return [
        TeamEventOut(
            id=e.id,
            member=refs.get(e.member_user_id)
            or UserRef(id=e.member_user_id, full_name="", email=""),
            action=e.action,
            actor=refs.get(e.actor_user_id) if e.actor_user_id else None,
            from_status=e.from_status,
            to_status=e.to_status,
            note=e.note,
            details=e.details,
            created_at=e.created_at,
        )
        for e in rows
    ]


@router.post("", response_model=list[TeamMemberOut], status_code=status.HTTP_201_CREATED)
def add_member(
    audit_id: uuid.UUID, body: TeamMemberCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> list[TeamMemberOut]:
    access = load_audit_access(db, auth, audit_id)
    _manage(db, access, ctx, body.user_id)
    audit = access.audit
    user = teams.ensure_eligible(db, audit, body.user_id, body.role)
    row = AuditTeamMember(
        audit_id=audit.id,
        user_id=user.id,
        role=body.role,
        added_by_user_id=auth.user.id,
        responsibilities=body.responsibilities,
        domains=sorted({d.value for d in body.domains or []}),
        starts_on=body.starts_on,
        ends_on=body.ends_on,
    )
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:
        raise AppError("team.already_member", status.HTTP_409_CONFLICT) from None
    team_ops.record(
        db,
        audit.id,
        user.id,
        "add",
        auth.user.id,
        details={
            "role": body.role.value,
            "domains": row.domains,
            "starts_on": body.starts_on.isoformat() if body.starts_on else None,
            "ends_on": body.ends_on.isoformat() if body.ends_on else None,
        },
    )
    svc.log_audit_event(
        db,
        access,
        "team.add",
        ctx,
        target_type="user",
        target_id=user.id,
        details={"role": body.role.value},
    )
    teams.notify_assigned(db, audit, user, body.role, auth.user.id, str(row.id))
    db.commit()
    return _out(db, teams.members(db, audit.id))


@router.patch("/{member_id}", response_model=list[TeamMemberOut])
def change_role(
    audit_id: uuid.UUID,
    member_id: uuid.UUID,
    body: TeamMemberUpdate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> list[TeamMemberOut]:
    access = load_audit_access(db, auth, audit_id)
    row = _member(db, access, member_id)
    _manage(db, access, ctx, row.user_id)
    changed = False
    if body.role is not None:
        if row.role == TeamRole.LEAD_AUDITOR:
            # The lead changes only by changing the audit's lead auditor.
            raise AppError("team.lead_immutable", status.HTTP_409_CONFLICT)
        teams.ensure_eligible(db, access.audit, row.user_id, body.role)
        if row.role != body.role:
            old = row.role
            row.role = body.role
            team_ops.record(
                db,
                access.audit.id,
                row.user_id,
                "role",
                auth.user.id,
                details={"from": old.value, "to": body.role.value},
            )
            svc.log_audit_event(
                db,
                access,
                "team.change_role",
                ctx,
                target_type="user",
                target_id=row.user_id,
                details={"from": old.value, "to": body.role.value},
            )
            db.flush()
            teams.notify_assigned(db, access.audit, row.user, body.role, auth.user.id, str(row.id))
            changed = True
    fields = body.model_dump(
        include={"responsibilities", "domains", "starts_on", "ends_on"}, exclude_unset=True
    )
    if "domains" in fields:
        fields["domains"] = [d.value for d in body.domains or []]
    if fields and team_ops.update_details(db, row, auth.user.id, fields=fields):
        svc.log_audit_event(
            db,
            access,
            "team.change_assignment",
            ctx,
            target_type="user",
            target_id=row.user_id,
            details={"fields": sorted(fields)},
        )
        changed = True
    if changed:
        db.commit()
    return _out(db, teams.members(db, access.audit.id))


@router.post("/{member_id}/status", response_model=list[TeamMemberOut])
def change_status(
    audit_id: uuid.UUID,
    member_id: uuid.UUID,
    body: TeamMemberStatusChange,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> list[TeamMemberOut]:
    """Suspend, withdraw or reinstate a member. Rights stop at once; history is kept."""
    access = load_audit_access(db, auth, audit_id)
    row = _member(db, access, member_id)
    _manage(db, access, ctx, row.user_id)
    before = row.status
    team_ops.change_status(db, row, body.status, auth.user.id, body.reason)
    svc.log_audit_event(
        db,
        access,
        "team.change_status",
        ctx,
        target_type="user",
        target_id=row.user_id,
        details={"from": before.value, "to": body.status.value},
    )
    db.commit()
    return _out(db, teams.members(db, access.audit.id))


@router.delete("/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    audit_id: uuid.UUID, member_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> Response:
    access = load_audit_access(db, auth, audit_id)
    row = _member(db, access, member_id)
    _manage(db, access, ctx, row.user_id)
    if row.role == TeamRole.LEAD_AUDITOR:
        raise AppError("team.lead_immutable", status.HTTP_409_CONFLICT)
    # The membership row goes, its history does not (audit_team_events is append-only).
    team_ops.record(
        db,
        access.audit.id,
        row.user_id,
        "remove",
        auth.user.id,
        details={"role": row.role.value, "status": row.status.value},
    )
    svc.log_audit_event(
        db,
        access,
        "team.remove",
        ctx,
        target_type="user",
        target_id=row.user_id,
        details={"role": row.role.value},
    )
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
