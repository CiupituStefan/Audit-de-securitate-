"""Versioned audit scope.

Workflow: the provider drafts a version (DRAFT), edits it and submits it (SUBMITTED);
an authorized member of the *client* organisation approves or rejects it. Approving a
version supersedes the previously approved one. Approved, rejected and superseded
versions are immutable, so every change to an approved scope goes through a new,
separately approved version.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, status
from sqlalchemy import func, select

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import WriteLimit
from app.core.audit_domain import Framework, NotificationKind, ScopeStatus, TeamRole
from app.core.errors import AppError, not_found
from app.core.rbac import Permission
from app.db.base import utcnow
from app.models import AuditScopeVersion
from app.schemas.audits import ScopeDecision, ScopeFields, ScopeVersionOut
from app.services import audits as svc
from app.services import notifications
from app.services.compliance import lists
from app.services.engagement_access import AuditAccess, load_audit_access

router = APIRouter(
    prefix="/audits/{audit_id}/scope", tags=["audit scope"], dependencies=[WriteLimit]
)


def _notify(
    db: DB, access: AuditAccess, version: AuditScopeVersion, kind: NotificationKind
) -> None:
    audit = access.audit
    if kind == NotificationKind.SCOPE_SUBMITTED:
        recipients = notifications.org_users_with(
            db, audit.client_organization_id, Permission.SCOPE_APPROVE
        )
    else:
        recipients = notifications.team_users(
            db, audit.id, [TeamRole.LEAD_AUDITOR, TeamRole.AUDITOR, TeamRole.COMPLIANCE_SPECIALIST]
        )
    notifications.notify(
        db,
        recipients,
        kind,
        dedupe_key=f"{kind.value}:{version.id}",
        audit_id=audit.id,
        params={"reference": audit.reference, "version": version.version},
        link=f"/app/audits/{audit.id}/scope",
        actor_id=access.auth.user.id,
    )


SCOPE_CONTENT_FIELDS = (
    "objectives",
    "systems",
    "infrastructure",
    "locations",
    "networks",
    "domains",
    "cloud_services",
    "exclusions",
    "limitations",
    "methodology",
    "frameworks",
)


def _out(db: DB, versions: list[AuditScopeVersion]) -> list[ScopeVersionOut]:
    refs = svc.user_refs(
        db,
        [
            uid
            for v in versions
            for uid in (v.created_by_user_id, v.submitted_by_user_id, v.decided_by_user_id)
        ],
    )
    return [
        ScopeVersionOut(
            id=v.id,
            version=v.version,
            status=v.status,
            **{f: getattr(v, f) for f in SCOPE_CONTENT_FIELDS},
            change_summary=v.change_summary,
            created_by=refs.get(v.created_by_user_id) if v.created_by_user_id else None,
            submitted_by=refs.get(v.submitted_by_user_id) if v.submitted_by_user_id else None,
            submitted_at=v.submitted_at,
            decided_by=refs.get(v.decided_by_user_id) if v.decided_by_user_id else None,
            decided_at=v.decided_at,
            decision_note=v.decision_note,
            created_at=v.created_at,
            updated_at=v.updated_at,
        )
        for v in versions
    ]


def _get_version(db: DB, access: AuditAccess, version_id: uuid.UUID) -> AuditScopeVersion:
    v = db.scalar(
        select(AuditScopeVersion).where(
            AuditScopeVersion.id == version_id, AuditScopeVersion.audit_id == access.audit.id
        )
    )
    if v is None:
        raise not_found()
    return v


def _known_frameworks(db: DB, access: AuditAccess, body: ScopeFields, before: list[str]) -> None:
    """A framework the platform does not know needs a list this audit may use."""
    new = set(body.frameworks or []) - set(before) - set(Framework)
    if new and new - {f.key for f in lists.for_scope(db, access.audit) if f.lists}:
        raise AppError("scope.unknown_framework", status.HTTP_422_UNPROCESSABLE_CONTENT)


def _apply_fields(version: AuditScopeVersion, body: ScopeFields) -> list[str]:
    changed: list[str] = []
    for key, value in body.model_dump(exclude_unset=True).items():
        if (
            key
            in (
                "systems",
                "infrastructure",
                "locations",
                "networks",
                "domains",
                "cloud_services",
                "exclusions",
                "frameworks",
            )
            and value is None
        ):
            value = []
        if getattr(version, key) != value:
            setattr(version, key, value)
            changed.append(key)
    return changed


@router.get("/versions", response_model=list[ScopeVersionOut])
def list_versions(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[ScopeVersionOut]:
    access = load_audit_access(db, auth, audit_id)
    versions = list(
        db.scalars(
            select(AuditScopeVersion)
            .where(AuditScopeVersion.audit_id == access.audit.id)
            .order_by(AuditScopeVersion.version.desc())
        )
    )
    return _out(db, versions)


@router.post("/versions", response_model=ScopeVersionOut, status_code=status.HTTP_201_CREATED)
def create_version(
    audit_id: uuid.UUID, body: ScopeFields, auth: CurrentAuth, db: DB, ctx: Ctx
) -> ScopeVersionOut:
    """Start a new draft. Unspecified fields are copied from the latest version."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.SCOPE_MANAGE, db, ctx)
    svc.ensure_not_terminal(access.audit)
    if svc.open_scope(db, access.audit.id) is not None:
        raise AppError("scope.open_version_exists", status.HTTP_409_CONFLICT)
    latest = db.scalar(
        select(AuditScopeVersion)
        .where(AuditScopeVersion.audit_id == access.audit.id)
        .order_by(AuditScopeVersion.version.desc())
        .limit(1)
    )
    number = (
        db.scalar(
            select(func.max(AuditScopeVersion.version)).where(
                AuditScopeVersion.audit_id == access.audit.id
            )
        )
        or 0
    ) + 1
    version = AuditScopeVersion(
        audit_id=access.audit.id,
        version=number,
        status=ScopeStatus.DRAFT,
        created_by_user_id=auth.user.id,
        **{f: getattr(latest, f) for f in SCOPE_CONTENT_FIELDS} if latest else {},
    )
    for f in (
        "systems",
        "infrastructure",
        "locations",
        "networks",
        "domains",
        "cloud_services",
        "exclusions",
        "frameworks",
    ):
        if getattr(version, f) is None:
            setattr(version, f, [])
    _known_frameworks(db, access, body, version.frameworks)
    _apply_fields(version, body)
    db.add(version)
    db.flush()
    svc.log_audit_event(
        db,
        access,
        "scope.version_create",
        ctx,
        target_type="scope_version",
        target_id=version.id,
        details={"version": number, "based_on": latest.version if latest else None},
    )
    db.commit()
    return _out(db, [version])[0]


@router.patch("/versions/{version_id}", response_model=ScopeVersionOut)
def update_version(
    audit_id: uuid.UUID,
    version_id: uuid.UUID,
    body: ScopeFields,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ScopeVersionOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.SCOPE_MANAGE, db, ctx)
    svc.ensure_not_terminal(access.audit)
    version = _get_version(db, access, version_id)
    if version.status != ScopeStatus.DRAFT:
        raise AppError("scope.not_editable", status.HTTP_409_CONFLICT)
    _known_frameworks(db, access, body, version.frameworks)
    changed = _apply_fields(version, body)
    if changed:
        svc.log_audit_event(
            db,
            access,
            "scope.update",
            ctx,
            target_type="scope_version",
            target_id=version.id,
            details={"version": version.version, "fields": changed},
        )
        db.commit()
        db.refresh(version)
    return _out(db, [version])[0]


@router.post("/versions/{version_id}/submit", response_model=ScopeVersionOut)
def submit_version(
    audit_id: uuid.UUID, version_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> ScopeVersionOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.SCOPE_MANAGE, db, ctx)
    svc.ensure_not_terminal(access.audit)
    version = _get_version(db, access, version_id)
    if version.status != ScopeStatus.DRAFT:
        raise AppError("scope.not_editable", status.HTTP_409_CONFLICT)
    if not (version.objectives and version.objectives.strip()):
        raise AppError("scope.objectives_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if not (
        version.systems
        or version.infrastructure
        or version.networks
        or version.domains
        or version.cloud_services
    ):
        raise AppError("scope.targets_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    version.status = ScopeStatus.SUBMITTED
    version.submitted_by_user_id = auth.user.id
    version.submitted_at = utcnow()
    svc.log_audit_event(
        db,
        access,
        "scope.submit",
        ctx,
        target_type="scope_version",
        target_id=version.id,
        details={"version": version.version},
    )
    _notify(db, access, version, NotificationKind.SCOPE_SUBMITTED)
    db.commit()
    return _out(db, [version])[0]


def _decide(
    audit_id: uuid.UUID,
    version_id: uuid.UUID,
    body: ScopeDecision,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    approve: bool,
) -> ScopeVersionOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.SCOPE_APPROVE, db, ctx)
    svc.ensure_not_terminal(access.audit)
    version = _get_version(db, access, version_id)
    if version.status != ScopeStatus.SUBMITTED:
        raise AppError("scope.not_submitted", status.HTTP_409_CONFLICT)
    # Four-eyes principle: nobody approves a version they drafted or submitted.
    if auth.user.id in (version.created_by_user_id, version.submitted_by_user_id):
        svc.log_audit_event(
            db,
            access,
            "scope.approve" if approve else "scope.reject",
            ctx,
            outcome="denied",
            target_type="scope_version",
            target_id=version.id,
            details={"version": version.version, "error": "self_approval"},
        )
        db.commit()
        raise AppError("approval.self_approval", status.HTTP_403_FORBIDDEN)
    if not approve and not (body.note and body.note.strip()):
        raise AppError("scope.reject_reason_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    now = utcnow()
    superseded: int | None = None
    if approve:
        previous = db.scalar(
            select(AuditScopeVersion).where(
                AuditScopeVersion.audit_id == access.audit.id,
                AuditScopeVersion.status == ScopeStatus.APPROVED,
            )
        )
        if previous is not None:
            previous.status = ScopeStatus.SUPERSEDED
            superseded = previous.version
            db.flush()
    version.status = ScopeStatus.APPROVED if approve else ScopeStatus.REJECTED
    version.decided_by_user_id = auth.user.id
    version.decided_at = now
    version.decision_note = body.note
    svc.log_audit_event(
        db,
        access,
        "scope.approve" if approve else "scope.reject",
        ctx,
        target_type="scope_version",
        target_id=version.id,
        details={"version": version.version, "note": body.note, "superseded": superseded},
    )
    _notify(
        db,
        access,
        version,
        NotificationKind.SCOPE_APPROVED if approve else NotificationKind.SCOPE_REJECTED,
    )
    db.commit()
    return _out(db, [version])[0]


@router.post("/versions/{version_id}/approve", response_model=ScopeVersionOut)
def approve_version(
    audit_id: uuid.UUID,
    version_id: uuid.UUID,
    body: ScopeDecision,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ScopeVersionOut:
    return _decide(audit_id, version_id, body, auth, db, ctx, approve=True)


@router.post("/versions/{version_id}/reject", response_model=ScopeVersionOut)
def reject_version(
    audit_id: uuid.UUID,
    version_id: uuid.UUID,
    body: ScopeDecision,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ScopeVersionOut:
    return _decide(audit_id, version_id, body, auth, db, ctx, approve=False)
