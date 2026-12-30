"""Audit engagement business rules (Sprint 02)."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import (
    AUDIT_TRANSITIONS,
    OPEN_SCOPE_STATUSES,
    TERMINAL_STATUSES,
    AuditStatus,
)
from app.core.context import RequestContext
from app.core.errors import AppError
from app.core.rbac import Permission, Role
from app.db.base import utcnow
from app.models import Audit, AuditAuthorization, AuditScopeVersion, Membership, User
from app.schemas.audits import OrgRef, UserRef
from app.services import contestations, testing_gate
from app.services.audit import Outcome, record_event
from app.services.engagement_access import AuditAccess
from app.services.fixes import following as fixes
from app.services.risks import following

# Provider roles that can lead or be responsible for an audit.
AUDITOR_ROLES: frozenset[Role] = frozenset({Role.ORG_ADMIN, Role.LEAD_AUDITOR, Role.AUDITOR})


def user_refs(db: Session, ids: Iterable[uuid.UUID | None]) -> dict[uuid.UUID, UserRef]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    rows = db.scalars(select(User).where(User.id.in_(wanted)))
    return {u.id: UserRef(id=u.id, full_name=u.full_name, email=u.email) for u in rows}


def org_ref(org: Any) -> OrgRef:
    return OrgRef(id=org.id, name=org.name)


def ensure_provider_auditor(db: Session, provider_org_id: uuid.UUID, user_id: uuid.UUID) -> None:
    """The user must be an active auditor-role member of the provider organisation."""
    role = db.scalar(
        select(Membership.role)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.organization_id == provider_org_id,
            Membership.user_id == user_id,
            Membership.is_active.is_(True),
            User.is_active.is_(True),
        )
    )
    if role not in AUDITOR_ROLES:
        raise AppError("audit.invalid_auditor", status.HTTP_422_UNPROCESSABLE_CONTENT)


def next_reference(db: Session, provider_org_id: uuid.UUID) -> str:
    year = utcnow().year
    prefix = f"AUD-{year}-"
    count = db.scalar(
        select(func.count())
        .select_from(Audit)
        .where(
            Audit.provider_organization_id == provider_org_id, Audit.reference.like(f"{prefix}%")
        )
    )
    return f"{prefix}{(count or 0) + 1:04d}"


def ensure_not_terminal(audit: Audit) -> None:
    if audit.status in TERMINAL_STATUSES:
        raise AppError("audit.closed", status.HTTP_409_CONFLICT)


def open_scope(db: Session, audit_id: uuid.UUID) -> AuditScopeVersion | None:
    return db.scalar(
        select(AuditScopeVersion).where(
            AuditScopeVersion.audit_id == audit_id,
            AuditScopeVersion.status.in_(OPEN_SCOPE_STATUSES),
        )
    )


def transition_blockers(db: Session, audit: Audit, target: AuditStatus) -> list[str]:
    """Business preconditions for a (structurally legal) status change."""
    blockers: list[str] = []
    if target == AuditStatus.PENDING_APPROVAL:
        has_scope = db.scalar(
            select(func.count())
            .select_from(AuditScopeVersion)
            .where(AuditScopeVersion.audit_id == audit.id)
        )
        if not has_scope:
            blockers.append("audit.precondition.scope_missing")
    if target in (AuditStatus.APPROVED, AuditStatus.IN_PROGRESS):
        scope = testing_gate.approved_scope(db, audit.id)
        if scope is None:
            blockers.append("audit.precondition.scope_not_approved")
        if testing_gate.active_authorization(db, audit, scope) is None:
            blockers.append("audit.precondition.authorization_invalid")
    if target == AuditStatus.COMPLETED and contestations.open_count(db, audit.id):
        # Sprint 11: a completed audit is frozen, so nobody could decide it any more.
        blockers.append("audit.precondition.contestations_open")
    return blockers


def transition_permission(target: AuditStatus) -> Permission:
    """Completing an audit is the independent reviewer's decision (Sprint 03)."""
    return Permission.AUDIT_REVIEW if target == AuditStatus.COMPLETED else Permission.AUDIT_MANAGE


def allowed_transitions(db: Session, access: AuditAccess) -> list[AuditStatus]:
    audit = access.audit
    return [
        s
        for s in sorted(AUDIT_TRANSITIONS[audit.status], key=list(AuditStatus).index)
        if access.can(transition_permission(s)) and not transition_blockers(db, audit, s)
    ]


def apply_transition(
    db: Session,
    access: AuditAccess,
    target: AuditStatus,
    reason: str | None,
    ctx: RequestContext,
) -> None:
    audit = access.audit
    current = audit.status
    if target not in AUDIT_TRANSITIONS[current]:
        log_audit_event(
            db,
            access,
            "audit.status_change",
            ctx,
            outcome="denied",
            details={"from": current.value, "to": target.value, "error": "invalid"},
        )
        db.commit()
        raise AppError(
            "audit.invalid_transition",
            status.HTTP_409_CONFLICT,
            source=current.value,
            target=target.value,
        )
    if target == AuditStatus.CANCELLED and not (reason and reason.strip()):
        raise AppError("audit.cancel_reason_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if target == AuditStatus.COMPLETED:
        contestations.lock_audit(db, audit.id)  # none can be opened meanwhile
    blockers = transition_blockers(db, audit, target)
    if blockers:
        log_audit_event(
            db,
            access,
            "audit.status_change",
            ctx,
            outcome="denied",
            details={"from": current.value, "to": target.value, "blockers": blockers},
        )
        db.commit()
        raise AppError(blockers[0], status.HTTP_409_CONFLICT)
    audit.status = target
    audit.status_changed_at = utcnow()
    if target == AuditStatus.CANCELLED:
        audit.cancellation_reason = reason
    if target in TERMINAL_STATUSES:
        # Sprint 14: the client's list takes in what the audit concluded, or nothing at
        # all: the same transaction.
        following.on_audit_end(db, audit)
        fixes.on_audit_end(db, audit)  # Sprint 16: and what is still to be fixed
    log_audit_event(
        db,
        access,
        "audit.status_change",
        ctx,
        details={"from": current.value, "to": target.value, "reason": reason},
    )


def log_audit_event(
    db: Session,
    access: AuditAccess,
    action: str,
    ctx: RequestContext,
    *,
    outcome: Outcome = "success",
    target_type: str = "audit",
    target_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
    client_may_see: bool = False,
) -> None:
    """Record an event in the engagement history (``details.audit_id``).
    ``client_may_see``: for the kinds that depend on what the event is about."""
    record_event(
        db,
        action=action,
        outcome=outcome,
        ctx=ctx,
        actor_user_id=access.auth.user.id,
        actor_email=access.auth.user.email,
        organization_id=access.acting_organization_id,
        target_type=target_type,
        target_id=target_id or access.audit.id,
        details={"audit_id": str(access.audit.id), **(details or {})},
        about=[access.audit.client_organization_id] if client_may_see else (),
    )


def authorizations_of(db: Session, audit_id: uuid.UUID) -> list[AuditAuthorization]:
    return list(
        db.scalars(
            select(AuditAuthorization)
            .where(AuditAuthorization.audit_id == audit_id)
            .order_by(AuditAuthorization.version.desc())
        )
    )
