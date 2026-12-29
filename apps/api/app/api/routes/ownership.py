"""Proof of asset control for a client organisation (Sprint 03).

Reads are open to whoever can read the client's inventory (client members, linked
providers, platform admins). Changes are client-side only (``ownership:manage`` /
``ownership:confirm``); confirming an IP attestation requires a different person than
the submitter. No active scanning of any kind is performed.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, status
from sqlalchemy import select

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.listing import cap
from app.api.ratelimit import SensitiveLimit, WriteLimit
from app.core.audit_domain import (
    AttestationStatus,
    DocumentScanStatus,
    DomainVerificationStatus,
)
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.core.rbac import Permission
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditAuthorization,
    AuthorizationDocument,
    DomainVerification,
    DomainVerificationCheck,
    IpRangeAttestation,
)
from app.schemas.ownership import (
    AttestationCreate,
    AttestationDecision,
    AttestationOut,
    DocumentChoice,
    DomainChallengeCreate,
    DomainCheckOut,
    DomainVerificationOut,
)
from app.services import audits as audit_svc
from app.services import ownership
from app.services.audit import record_event
from app.services.engagement_access import InventoryAccess, load_inventory_access

router = APIRouter(
    prefix="/organizations/{org_id}/ownership", tags=["ownership"], dependencies=[WriteLimit]
)


def _log(
    db: DB,
    access: InventoryAccess,
    ctx: Ctx,
    action: str,
    target_type: str,
    target_id: uuid.UUID,
    details: dict[str, object],
    outcome: str = "success",
) -> None:
    record_event(
        db,
        action=action,
        outcome=outcome,  # type: ignore[arg-type]
        ctx=ctx,
        actor_user_id=access.auth.user.id,
        actor_email=access.auth.user.email,
        organization_id=access.organization.id,
        target_type=target_type,
        target_id=target_id,
        details=details,
    )


# ---------------------------------------------------------------------------
# Domains
# ---------------------------------------------------------------------------


def domains_out(db: DB, rows: list[DomainVerification]) -> list[DomainVerificationOut]:
    checks: dict[uuid.UUID, list[DomainVerificationCheck]] = {r.id: [] for r in rows}
    if rows:
        for c in db.scalars(
            select(DomainVerificationCheck)
            .where(DomainVerificationCheck.verification_id.in_(list(checks)))
            .order_by(DomainVerificationCheck.checked_at.desc())
        ):
            checks[c.verification_id].append(c)
    refs = audit_svc.user_refs(
        db,
        [r.created_by_user_id for r in rows]
        + [c.checked_by_user_id for cs in checks.values() for c in cs],
    )
    now = utcnow()
    return [
        DomainVerificationOut(
            id=r.id,
            domain=r.domain,
            status=ownership.effective_domain_status(r, now),
            record_name=ownership.challenge_name(r.domain),
            record_value=r.token,
            expires_at=r.expires_at,
            verified_at=r.verified_at,
            valid_until=r.valid_until,
            last_checked_at=r.last_checked_at,
            created_by=refs.get(r.created_by_user_id) if r.created_by_user_id else None,
            created_at=r.created_at,
            checks=[
                DomainCheckOut(
                    id=c.id,
                    checked_at=c.checked_at,
                    checked_by=refs.get(c.checked_by_user_id) if c.checked_by_user_id else None,
                    outcome=c.outcome,
                    query_name=c.query_name,
                    resolver=c.resolver,
                    evidence=c.evidence,
                )
                for c in checks[r.id]
            ],
        )
        for r in rows
    ]


def organization_domains(db: DB, org_id: uuid.UUID) -> list[DomainVerification]:
    return list(
        db.scalars(
            select(DomainVerification)
            .where(DomainVerification.organization_id == org_id)
            .order_by(DomainVerification.created_at.desc())
        )
    )


def organization_domain(
    db: DB, org_id: uuid.UUID, verification_id: uuid.UUID
) -> DomainVerification:
    v = db.get(DomainVerification, verification_id)
    if v is None or v.organization_id != org_id:
        raise not_found()
    return v


def new_challenge(db: DB, org_id: uuid.UUID, domain: str, user_id: uuid.UUID) -> DomainVerification:
    """A new challenge replaces any pending one for the same domain."""
    for old in db.scalars(
        select(DomainVerification).where(
            DomainVerification.organization_id == org_id,
            DomainVerification.domain == domain,
            DomainVerification.status == DomainVerificationStatus.PENDING,
        )
    ):
        old.status = DomainVerificationStatus.REVOKED
    return ownership.create_challenge(db, org_id, domain, user_id)


@router.get("/domains", response_model=list[DomainVerificationOut])
def list_domains(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[DomainVerificationOut]:
    access = load_inventory_access(db, auth, org_id)
    return domains_out(db, organization_domains(db, access.organization.id))


@router.post("/domains", response_model=DomainVerificationOut, status_code=status.HTTP_201_CREATED)
def create_domain_challenge(
    org_id: uuid.UUID, body: DomainChallengeCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> DomainVerificationOut:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.OWNERSHIP_MANAGE, db, ctx)
    v = new_challenge(db, access.organization.id, body.domain, auth.user.id)
    _log(
        db,
        access,
        ctx,
        "ownership.domain_challenge",
        "domain_verification",
        v.id,
        {"domain": v.domain, "expires_at": v.expires_at.isoformat()},
    )
    db.commit()
    return domains_out(db, [v])[0]


@router.post(
    "/domains/{verification_id}/check",
    response_model=DomainVerificationOut,
    dependencies=[SensitiveLimit],
)
def check_domain(
    org_id: uuid.UUID, verification_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> DomainVerificationOut:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.OWNERSHIP_MANAGE, db, ctx)
    v = organization_domain(db, access.organization.id, verification_id)
    if v.status not in (DomainVerificationStatus.PENDING,):
        raise AppError("ownership.challenge_not_pending", status.HTTP_409_CONFLICT)
    check = ownership.check_challenge(db, v, auth.user.id)
    _log(
        db,
        access,
        ctx,
        "ownership.domain_check",
        "domain_verification",
        v.id,
        {"domain": v.domain, "result": check.outcome.value, "resolver": check.resolver},
        outcome="success" if check.outcome.value == "verified" else "failure",
    )
    db.commit()
    return domains_out(db, [v])[0]


@router.post("/domains/{verification_id}/revoke", response_model=DomainVerificationOut)
def revoke_domain(
    org_id: uuid.UUID, verification_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> DomainVerificationOut:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.OWNERSHIP_MANAGE, db, ctx)
    v = organization_domain(db, access.organization.id, verification_id)
    if v.status == DomainVerificationStatus.REVOKED:
        raise AppError("ownership.already_revoked", status.HTTP_409_CONFLICT)
    v.status = DomainVerificationStatus.REVOKED
    _log(
        db,
        access,
        ctx,
        "ownership.domain_revoke",
        "domain_verification",
        v.id,
        {"domain": v.domain},
    )
    db.commit()
    return domains_out(db, [v])[0]


# ---------------------------------------------------------------------------
# IP range attestations
# ---------------------------------------------------------------------------


def _att_out(db: DB, rows: list[IpRangeAttestation]) -> list[AttestationOut]:
    refs = audit_svc.user_refs(
        db, [u for a in rows for u in (a.submitted_by_user_id, a.decided_by_user_id)]
    )
    docs = (
        {
            d.id: d.filename
            for d in db.scalars(
                select(AuthorizationDocument).where(
                    AuthorizationDocument.id.in_([a.document_id for a in rows])
                )
            )
        }
        if rows
        else {}
    )
    now = utcnow()
    return [
        AttestationOut(
            id=a.id,
            cidr=a.cidr,
            status=ownership.effective_attestation_status(a, now),
            raw_status=a.status,
            document_id=a.document_id,
            document_filename=docs.get(a.document_id),
            authorized_person_name=a.authorized_person_name,
            authorized_person_title=a.authorized_person_title,
            statement=a.statement,
            submitted_by=refs.get(a.submitted_by_user_id) if a.submitted_by_user_id else None,
            decided_by=refs.get(a.decided_by_user_id) if a.decided_by_user_id else None,
            decided_at=a.decided_at,
            decision_note=a.decision_note,
            valid_until=a.valid_until,
            created_at=a.created_at,
        )
        for a in rows
    ]


def _attestation(db: DB, access: InventoryAccess, attestation_id: uuid.UUID) -> IpRangeAttestation:
    a = db.get(IpRangeAttestation, attestation_id)
    if a is None or a.organization_id != access.organization.id:
        raise not_found()
    return a


@router.get("/documents", response_model=list[DocumentChoice])
def evidence_documents(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[DocumentChoice]:
    """Scanned (clean) documents of this client that can back an attestation."""
    access = load_inventory_access(db, auth, org_id)
    rows = db.execute(
        select(AuthorizationDocument, AuditAuthorization.version, Audit.reference)
        .join(AuditAuthorization, AuditAuthorization.id == AuthorizationDocument.authorization_id)
        .join(Audit, Audit.id == AuditAuthorization.audit_id)
        .where(
            AuditAuthorization.client_organization_id == access.organization.id,
            AuthorizationDocument.scan_status == DocumentScanStatus.CLEAN,
            AuthorizationDocument.purged_at.is_(None),
        )
        .order_by(AuthorizationDocument.uploaded_at.desc())
        .limit(cap(200))
    ).all()
    return [
        DocumentChoice(
            id=d.id,
            filename=d.filename,
            audit_reference=ref,
            authorization_version=version,
            uploaded_at=d.uploaded_at,
        )
        for d, version, ref in rows
    ]


@router.get("/ip-ranges", response_model=list[AttestationOut])
def list_attestations(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[AttestationOut]:
    access = load_inventory_access(db, auth, org_id)
    rows = list(
        db.scalars(
            select(IpRangeAttestation)
            .where(IpRangeAttestation.organization_id == access.organization.id)
            .order_by(IpRangeAttestation.created_at.desc())
        )
    )
    return _att_out(db, rows)


@router.post("/ip-ranges", response_model=AttestationOut, status_code=status.HTTP_201_CREATED)
def create_attestation(
    org_id: uuid.UUID, body: AttestationCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AttestationOut:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.OWNERSHIP_MANAGE, db, ctx)
    doc = db.scalar(
        select(AuthorizationDocument)
        .join(AuditAuthorization, AuditAuthorization.id == AuthorizationDocument.authorization_id)
        .where(
            AuthorizationDocument.id == body.document_id,
            AuditAuthorization.client_organization_id == access.organization.id,
        )
    )
    # The evidence must be this client's own document, and it must have passed the
    # antivirus scan. Foreign document ids are indistinguishable from unknown ones.
    if doc is None or doc.scan_status != DocumentScanStatus.CLEAN or doc.purged_at is not None:
        raise AppError("ownership.document_invalid", status.HTTP_422_UNPROCESSABLE_CONTENT)
    a = IpRangeAttestation(
        organization_id=access.organization.id,
        cidr=body.cidr,
        document_id=doc.id,
        authorized_person_name=body.authorized_person_name,
        authorized_person_title=body.authorized_person_title,
        statement=body.statement,
        status=AttestationStatus.PENDING,
        submitted_by_user_id=auth.user.id,
    )
    db.add(a)
    db.flush()
    _log(
        db,
        access,
        ctx,
        "ownership.ip_attestation_submit",
        "ip_attestation",
        a.id,
        {"cidr": a.cidr, "document_id": str(doc.id), "authorized_person": a.authorized_person_name},
    )
    db.commit()
    return _att_out(db, [a])[0]


def _decide(
    org_id: uuid.UUID,
    attestation_id: uuid.UUID,
    body: AttestationDecision,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    confirm: bool,
) -> AttestationOut:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.OWNERSHIP_CONFIRM, db, ctx)
    a = _attestation(db, access, attestation_id)
    if a.status != AttestationStatus.PENDING:
        raise AppError("ownership.attestation_not_pending", status.HTTP_409_CONFLICT)
    action = "ownership.ip_attestation_confirm" if confirm else "ownership.ip_attestation_reject"
    if a.submitted_by_user_id == auth.user.id:
        _log(db, access, ctx, action, "ip_attestation", a.id, {"error": "self_approval"}, "denied")
        db.commit()
        raise AppError("approval.self_approval", status.HTTP_403_FORBIDDEN)
    if not confirm and not (body.note and body.note.strip()):
        raise AppError("ownership.reject_reason_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    now = utcnow()
    a.status = AttestationStatus.CONFIRMED if confirm else AttestationStatus.REJECTED
    a.decided_by_user_id = auth.user.id
    a.decided_at = now
    a.decision_note = body.note
    if confirm:
        from datetime import timedelta

        a.valid_until = now + timedelta(days=get_settings().ip_attestation_validity_days)
    _log(db, access, ctx, action, "ip_attestation", a.id, {"cidr": a.cidr, "note": body.note})
    db.commit()
    return _att_out(db, [a])[0]


@router.post("/ip-ranges/{attestation_id}/confirm", response_model=AttestationOut)
def confirm_attestation(
    org_id: uuid.UUID,
    attestation_id: uuid.UUID,
    body: AttestationDecision,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AttestationOut:
    return _decide(org_id, attestation_id, body, auth, db, ctx, confirm=True)


@router.post("/ip-ranges/{attestation_id}/reject", response_model=AttestationOut)
def reject_attestation(
    org_id: uuid.UUID,
    attestation_id: uuid.UUID,
    body: AttestationDecision,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AttestationOut:
    return _decide(org_id, attestation_id, body, auth, db, ctx, confirm=False)


@router.post("/ip-ranges/{attestation_id}/revoke", response_model=AttestationOut)
def revoke_attestation(
    org_id: uuid.UUID, attestation_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AttestationOut:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.OWNERSHIP_MANAGE, db, ctx)
    a = _attestation(db, access, attestation_id)
    if a.status in (AttestationStatus.REVOKED, AttestationStatus.REJECTED):
        raise AppError("ownership.already_revoked", status.HTTP_409_CONFLICT)
    a.status = AttestationStatus.REVOKED
    _log(
        db, access, ctx, "ownership.ip_attestation_revoke", "ip_attestation", a.id, {"cidr": a.cidr}
    )
    db.commit()
    return _att_out(db, [a])[0]
