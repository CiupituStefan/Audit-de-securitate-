"""Audit-scoped vulnerability workflow (Sprint 05).

All tenant data is reached through the audit (``load_audit_access``): unrelated users
get 404, every object is re-checked against the audit and the client organisation, and
the client side only ever sees matches an auditor confirmed (``CLIENT_VISIBLE``).

* provider auditors (``finding:review``, team-gated): correlate, decide, assess,
  require remediation, retest, close, link findings;
* client (``vuln:remediate``): remediation progress, evidence documents, exception
  requests; client administrators (``vuln:exception_approve``) approve exceptions —
  never their own request (four-eyes, also enforced by a database constraint).
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated, Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, File, Form, Query, Response, UploadFile, status
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.listing import cap
from app.api.ratelimit import DownloadLimit, UploadLimit, WriteLimit
from app.core.audit_domain import DocumentScanStatus
from app.core.contestations import TargetKind
from app.core.errors import AppError, not_found
from app.core.rbac import Permission
from app.core.retention import disposed_at
from app.core.vuln import (
    CLIENT_VISIBLE,
    MATCH_RULE_VERSION,
    REVIEW_QUEUE,
    ExceptionKind,
    ExceptionStatus,
    MatchClass,
    RemediationStatus,
    RiskLevel,
    VulnStatus,
)
from app.db.base import utcnow
from app.models import Asset, Audit, TechnicalFinding
from app.models.vulnerability import (
    CvssContextAssessment,
    Remediation,
    RiskAssessment,
    Vulnerability,
    VulnerabilityCvssMetric,
    VulnerabilityDocument,
    VulnerabilityException,
    VulnerabilityMatch,
    VulnerabilityMatchEvent,
    VulnerabilityRetest,
    match_findings,
)
from app.schemas.audits import Page
from app.schemas.vulnerabilities import (
    AssessmentOut,
    ControlVerificationIn,
    CorrelationResult,
    CvssContextIn,
    CvssContextOut,
    DashboardOut,
    Decision,
    DocumentOut,
    EventOut,
    ExceptionCreate,
    ExceptionDecision,
    ExceptionOut,
    FindingLink,
    LinkedFindingOut,
    MatchDetail,
    MatchSummary,
    NoteIn,
    OptionalNote,
    RemediationCreate,
    RemediationOut,
    RemediationProgress,
    RetestCreate,
    RetestOut,
    RiskPreviewOut,
    VulnerabilitySummary,
)
from app.services import contestations
from app.services.audit import record_event
from app.services.engagement_access import (
    AuditAccess,
    active_role_in,
    load_audit_access,
    load_inventory_access,
)
from app.services.storage import StorageAccessDeniedError, StorageError, get_document_store
from app.services.uploads import read_validated_upload
from app.services.vuln import cvss_context
from app.services.vuln import documents as vdocs
from app.services.vuln import workflow as wf

router = APIRouter(
    prefix="/audits/{audit_id}/vulnerabilities", tags=["vulnerabilities"], dependencies=[WriteLimit]
)
org_router = APIRouter(prefix="/organizations/{org_id}", tags=["vulnerabilities"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _client_only(access: AuditAccess) -> bool:
    """True when the caller sees the audit only as the client (or platform read-only):
    restricted to auditor-confirmed matches."""
    return access.provider_role is None


def _side(access: AuditAccess) -> str:
    return "provider" if access.provider_role is not None else "client"


def _log(
    db: Session,
    access: AuditAccess,
    ctx: Ctx,
    action: str,
    target_type: str,
    target_id: uuid.UUID,
    details: dict[str, Any] | None = None,
    outcome: Any = "success",
    client_may_see: bool = False,
) -> None:
    record_event(
        db,
        action=action,
        outcome=outcome,
        ctx=ctx,
        actor_user_id=access.auth.user.id,
        actor_email=access.auth.user.email,
        organization_id=access.acting_organization_id,
        target_type=target_type,
        target_id=target_id,
        details={"audit_id": str(access.audit.id), **(details or {})},
        about=[access.audit.client_organization_id] if client_may_see else (),
    )


def _match(db: Session, access: AuditAccess, match_id: uuid.UUID) -> VulnerabilityMatch:
    match = db.scalar(
        select(VulnerabilityMatch).where(
            VulnerabilityMatch.id == match_id,
            VulnerabilityMatch.audit_id == access.audit.id,
            VulnerabilityMatch.organization_id == access.audit.client_organization_id,
        )
    )
    if match is None or (_client_only(access) and match.status not in CLIENT_VISIBLE):
        raise not_found()
    return match


def _require_any(access: AuditAccess, db: Session, ctx: Ctx, *perms: Permission) -> None:
    if not any(access.can(p) for p in perms):
        access.require(perms[0], db, ctx)


def _latest_assessments(db: Session, match_ids: list[uuid.UUID]) -> dict[uuid.UUID, RiskAssessment]:
    if not match_ids:
        return {}
    sub = (
        select(RiskAssessment.match_id, func.max(RiskAssessment.created_at).label("at"))
        .where(RiskAssessment.match_id.in_(match_ids))
        .group_by(RiskAssessment.match_id)
        .subquery()
    )
    rows = db.scalars(
        select(RiskAssessment).join(
            sub,
            (RiskAssessment.match_id == sub.c.match_id) & (RiskAssessment.created_at == sub.c.at),
        )
    ).all()
    return {r.match_id: r for r in rows}


def _open_exceptions(db: Session, match_ids: list[uuid.UUID]) -> dict[uuid.UUID, ExceptionStatus]:
    if not match_ids:
        return {}
    rows = db.execute(
        select(VulnerabilityException.match_id, VulnerabilityException.status).where(
            VulnerabilityException.match_id.in_(match_ids),
            VulnerabilityException.status.in_([ExceptionStatus.PENDING, ExceptionStatus.ACTIVE]),
        )
    ).all()
    return {m: s for m, s in rows}


def _summaries(
    db: Session, access: AuditAccess, matches: list[VulnerabilityMatch]
) -> list[MatchSummary]:
    states = contestations.item_states(db, access, TargetKind.VULNERABILITY, matches)
    ids = [m.id for m in matches]
    assessments = _latest_assessments(db, ids)
    exceptions = _open_exceptions(db, ids)
    names = (
        dict(
            db.execute(
                select(Asset.id, Asset.name).where(Asset.id.in_({m.asset_id for m in matches}))
            ).all()
        )
        if matches
        else {}
    )
    out = []
    for m in matches:
        a = assessments.get(m.id)
        v = m.vulnerability
        out.append(
            MatchSummary(
                id=m.id,
                audit_id=m.audit_id,
                asset_id=m.asset_id,
                asset_name=names.get(m.asset_id, ""),
                software_id=m.software_id,
                cve_id=v.cve_id,
                vulnerability_id=v.id,
                match_class=m.match_class,
                status=m.status,
                product=m.product,
                version=m.version,
                version_source=m.version_source,
                method=m.method,
                confidence=m.confidence,
                rule_version=m.rule_version,
                needs_review=m.needs_review,
                needs_review_reason=m.needs_review_reason,
                matched_at=m.matched_at,
                cvss_base_score=v.cvss_base_score,
                cvss_version=v.cvss_version,
                epss_score=v.epss_score,
                kev_listed=v.kev_listed,
                risk_level=a.level if a else None,
                risk_score=a.score if a else None,
                exception_status=exceptions.get(m.id),
                contestation_id=states[m.id].open_id,
                contestation_label=states[m.id].open_label,
                can_contest=states[m.id].can_contest,
            )
        )
    return out


def _filtered(
    access: AuditAccess,
    status_: list[VulnStatus] | None,
    match_class: MatchClass | None,
    asset_id: uuid.UUID | None,
    kev: bool | None,
    needs_review: bool | None,
    q: str | None,
) -> Select[Any]:
    stmt = (
        select(VulnerabilityMatch)
        .join(Vulnerability, Vulnerability.id == VulnerabilityMatch.vulnerability_id)
        .where(
            VulnerabilityMatch.audit_id == access.audit.id,
            VulnerabilityMatch.organization_id == access.audit.client_organization_id,
        )
    )
    if _client_only(access):
        stmt = stmt.where(VulnerabilityMatch.status.in_(list(CLIENT_VISIBLE)))
    if status_:
        stmt = stmt.where(VulnerabilityMatch.status.in_(status_))
    if match_class is not None:
        stmt = stmt.where(VulnerabilityMatch.match_class == match_class)
    if asset_id is not None:
        stmt = stmt.where(VulnerabilityMatch.asset_id == asset_id)
    if kev is not None:
        stmt = stmt.where(Vulnerability.kev_listed.is_(kev))
    if needs_review is not None:
        stmt = stmt.where(VulnerabilityMatch.needs_review.is_(needs_review))
    if q and q.strip():
        pattern = f"%{q.strip().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            Vulnerability.cve_id.ilike(pattern, escape="\\")
            | VulnerabilityMatch.product.ilike(pattern, escape="\\")
        )
    return stmt


SORTS: dict[str, Any] = {
    "cvss": Vulnerability.cvss_base_score.desc().nulls_last(),
    "epss": Vulnerability.epss_score.desc().nulls_last(),
    "matched": VulnerabilityMatch.matched_at.desc(),
    "cve": Vulnerability.cve_id.asc(),
}


def _page(
    db: Session, access: AuditAccess, stmt: Select[Any], sort: str, page: int, page_size: int
) -> Page[MatchSummary]:
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(SORTS[sort], VulnerabilityMatch.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return Page[MatchSummary](
        items=_summaries(db, access, rows), total=total, page=page, page_size=page_size
    )


# ---------------------------------------------------------------------------
# Correlation, listing, details
# ---------------------------------------------------------------------------


@router.post("/correlate", response_model=CorrelationResult)
def correlate(audit_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx) -> CorrelationResult:
    """Passive correlation of the declared/verified software inventory with the CVE
    data. No scan, no network access to the client's systems."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    counts = wf.correlate_audit(db, access.audit, auth.user.id)
    _log(
        db,
        access,
        ctx,
        "vuln.correlate",
        "audit",
        access.audit.id,
        {**counts, "rule_version": MATCH_RULE_VERSION},
    )
    db.commit()
    return CorrelationResult(**counts, rule_version=MATCH_RULE_VERSION)


@router.get("", response_model=Page[MatchSummary])
def list_matches(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    status_: Annotated[list[VulnStatus] | None, Query(alias="status")] = None,
    match_class: MatchClass | None = None,
    asset_id: uuid.UUID | None = None,
    kev: bool | None = None,
    needs_review: bool | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    sort: Literal["cvss", "epss", "matched", "cve"] = "cvss",
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 25,
) -> Page[MatchSummary]:
    access = load_audit_access(db, auth, audit_id)
    stmt = _filtered(access, status_, match_class, asset_id, kev, needs_review, q)
    return _page(db, access, stmt, sort, page, page_size)


@router.get("/queue", response_model=Page[MatchSummary])
def review_queue(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 25,
) -> Page[MatchSummary]:
    """Undecided proposals and matches flagged for review (provider side)."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    stmt = _filtered(access, None, None, None, None, None, None).where(
        VulnerabilityMatch.status.in_(list(REVIEW_QUEUE))
        | VulnerabilityMatch.needs_review.is_(True)
    )
    return _page(db, access, stmt, "cvss", page, page_size)


def _finding_out(f: TechnicalFinding, method: str | None = None) -> LinkedFindingOut:
    return LinkedFindingOut(
        id=f.id,
        title=f.external_title or f.rule_id,
        status=f.status.value,
        severity=f.severity.value,
        cve=f.cve,
        method=method,
    )


def _detail(db: Session, access: AuditAccess, match: VulnerabilityMatch) -> MatchDetail:
    summary = _summaries(db, access, [match])[0]
    events = db.scalars(
        select(VulnerabilityMatchEvent)
        .where(VulnerabilityMatchEvent.match_id == match.id)
        .order_by(VulnerabilityMatchEvent.at)
    ).all()
    assessments = db.scalars(
        select(RiskAssessment)
        .where(RiskAssessment.match_id == match.id)
        .order_by(RiskAssessment.created_at.desc())
    ).all()
    rem = db.scalar(select(Remediation).where(Remediation.match_id == match.id))
    retests = db.scalars(
        select(VulnerabilityRetest)
        .where(VulnerabilityRetest.match_id == match.id)
        .order_by(VulnerabilityRetest.performed_at)
    ).all()
    exceptions = db.scalars(
        select(VulnerabilityException)
        .where(VulnerabilityException.match_id == match.id)
        .order_by(VulnerabilityException.created_at.desc())
    ).all()
    docs = db.scalars(
        select(VulnerabilityDocument)
        .where(VulnerabilityDocument.match_id == match.id)
        .order_by(VulnerabilityDocument.uploaded_at)
    ).all()
    linked = db.execute(
        select(TechnicalFinding, match_findings.c.method)
        .join(match_findings, match_findings.c.finding_id == TechnicalFinding.id)
        .where(match_findings.c.match_id == match.id)
    ).all()
    client_only = _client_only(access)
    findings = [
        _finding_out(f, m)
        for f, m in linked
        if not client_only or f.status.value in ("CONFIRMED", "REMEDIATION_IN_PROGRESS", "RESOLVED")
    ]
    linked_ids = {f.id for f, _ in linked}
    suggested = (
        []
        if client_only
        else [
            _finding_out(f)
            for f in wf.suggested_findings(db, access.audit, match)
            if f.id not in linked_ids
        ]
    )
    perms = {
        "review": access.can(Permission.FINDING_REVIEW),
        "remediate": access.can(Permission.VULN_REMEDIATE),
        "approve_exception": access.can(Permission.VULN_EXCEPTION_APPROVE),
    }
    return MatchDetail(
        **summary.model_dump(),
        evidence=match.evidence,
        decision_note=match.decision_note,
        decided_at=match.decided_at,
        vulnerability=VulnerabilitySummary.model_validate(match.vulnerability),
        events=[EventOut.model_validate(e) for e in events],
        assessments=[AssessmentOut.model_validate(a) for a in assessments],
        remediation=RemediationOut.model_validate(rem) if rem else None,
        retests=[RetestOut.model_validate(r) for r in retests],
        exceptions=[ExceptionOut.model_validate(e) for e in exceptions],
        documents=[
            DocumentOut(
                id=d.id,
                filename=d.filename,
                content_type=d.content_type,
                size_bytes=d.size_bytes,
                sha256=d.sha256,
                description=d.description,
                uploaded_side=d.uploaded_side,
                uploaded_at=d.uploaded_at,
                scan_status=d.scan_status.value,
                disposed_at=disposed_at(d),
            )
            for d in docs
        ],
        findings=findings,
        suggested_findings=suggested,
        permissions=perms,
    )


# Static paths before /{match_id}.
@router.get("/exceptions", response_model=list[ExceptionOut])
def list_exceptions(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    status_: Annotated[ExceptionStatus | None, Query(alias="status")] = None,
) -> list[ExceptionOut]:
    access = load_audit_access(db, auth, audit_id)
    stmt = (
        select(VulnerabilityException, Vulnerability.cve_id, Asset.name)
        .join(VulnerabilityMatch, VulnerabilityMatch.id == VulnerabilityException.match_id)
        .join(Vulnerability, Vulnerability.id == VulnerabilityMatch.vulnerability_id)
        .join(Asset, Asset.id == VulnerabilityMatch.asset_id)
        .where(
            VulnerabilityMatch.audit_id == access.audit.id,
            VulnerabilityException.organization_id == access.audit.client_organization_id,
        )
    )
    if _client_only(access):
        stmt = stmt.where(VulnerabilityMatch.status.in_(list(CLIENT_VISIBLE)))
    if status_ is not None:
        stmt = stmt.where(VulnerabilityException.status == status_)
    rows = db.execute(stmt.order_by(VulnerabilityException.created_at.desc()).limit(cap(500))).all()
    out = []
    for exc, cve, name in rows:
        item = ExceptionOut.model_validate(exc)
        item.cve_id, item.asset_name = cve, name
        out.append(item)
    return out


def _exception(
    db: Session, access: AuditAccess, exc_id: uuid.UUID
) -> tuple[VulnerabilityException, VulnerabilityMatch]:
    exc = db.scalar(
        select(VulnerabilityException).where(
            VulnerabilityException.id == exc_id,
            VulnerabilityException.organization_id == access.audit.client_organization_id,
        )
    )
    if exc is None:
        raise not_found()
    return exc, _match(db, access, exc.match_id)


@router.post("/exceptions/{exc_id}/decision", response_model=ExceptionOut)
def decide_exception(
    audit_id: uuid.UUID,
    exc_id: uuid.UUID,
    body: ExceptionDecision,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VulnerabilityException:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.VULN_EXCEPTION_APPROVE, db, ctx)
    exc, match = _exception(db, access, exc_id)
    try:
        wf.decide_exception(db, access.audit, exc, match, auth.user.id, body.approve, body.note)
    except AppError as err:
        if err.code == "vuln.exception_self_approval":
            _log(
                db,
                access,
                ctx,
                "vuln.exception_decision",
                "vulnerability_exception",
                exc.id,
                {"reason": "self_approval"},
                outcome="denied",
            )
            db.commit()
        raise
    _log(
        db,
        access,
        ctx,
        "vuln.exception_decision",
        "vulnerability_exception",
        exc.id,
        {"approved": body.approve, "match_id": str(match.id)},
    )
    db.commit()
    db.refresh(exc)
    return exc


@router.post("/exceptions/{exc_id}/revoke", response_model=ExceptionOut)
def revoke_exception(
    audit_id: uuid.UUID, exc_id: uuid.UUID, body: NoteIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> VulnerabilityException:
    access = load_audit_access(db, auth, audit_id)
    _require_any(access, db, ctx, Permission.VULN_EXCEPTION_APPROVE, Permission.FINDING_REVIEW)
    exc, match = _exception(db, access, exc_id)
    wf.revoke_exception(db, exc, match, auth.user.id, _side(access), body.note)
    _log(
        db,
        access,
        ctx,
        "vuln.exception_revoke",
        "vulnerability_exception",
        exc.id,
        {"match_id": str(match.id)},
    )
    db.commit()
    db.refresh(exc)
    return exc


@router.post("/exceptions/{exc_id}/control-verification", response_model=ExceptionOut)
def verify_control(
    audit_id: uuid.UUID,
    exc_id: uuid.UUID,
    body: ControlVerificationIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VulnerabilityException:
    """Sprint 05.1: an auditor records that a compensating control was verified (how, in
    the note). Only then does risk model v2 reduce the risk for it. The person who asked
    for the exception cannot verify its control."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    if access.provider_role is None:
        raise AppError("vuln.provider_only", status.HTTP_403_FORBIDDEN)
    exc, match = _exception(db, access, exc_id)
    wf.require_open(access.audit, report_stage=True)
    if (
        exc.kind != ExceptionKind.COMPENSATING_CONTROL
        or not (exc.compensating_controls or "").strip()
    ):
        raise AppError("vuln.control_not_documented", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if exc.status not in (ExceptionStatus.PENDING, ExceptionStatus.ACTIVE):
        raise AppError(
            "vuln.invalid_transition",
            status.HTTP_409_CONFLICT,
            current=exc.status.value,
            target="verified",
        )
    if exc.requested_by_user_id == auth.user.id:
        raise AppError("vuln.exception_self_approval", status.HTTP_403_FORBIDDEN)
    exc.control_verified_by_user_id = auth.user.id
    exc.control_verified_at = utcnow()
    exc.control_verification_note = body.note.strip()
    match.needs_review = True
    match.needs_review_reason = "control_verified"
    wf._event(
        db,
        match,
        "control_verified",
        actor=auth.user.id,
        side="provider",
        note=body.note.strip(),
        details={"exception_id": str(exc.id)},
    )
    _log(
        db,
        access,
        ctx,
        "vuln.control_verified",
        "vulnerability_exception",
        exc.id,
        {"match_id": str(match.id)},
    )
    db.commit()
    db.refresh(exc)
    return exc


@router.get("/dashboard", response_model=DashboardOut)
def audit_dashboard(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> DashboardOut:
    access = load_audit_access(db, auth, audit_id)
    return build_dashboard(
        db,
        [access.audit],
        access.audit.client_organization_id,
        client_only=_client_only(access),
        scope="audit",
    )


@router.get("/{match_id}", response_model=MatchDetail)
def get_match(audit_id: uuid.UUID, match_id: uuid.UUID, auth: CurrentAuth, db: DB) -> MatchDetail:
    access = load_audit_access(db, auth, audit_id)
    return _detail(db, access, _match(db, access, match_id))


# ---------------------------------------------------------------------------
# Auditor actions
# ---------------------------------------------------------------------------


@router.post("/{match_id}/decision", response_model=MatchDetail)
def decision(
    audit_id: uuid.UUID, match_id: uuid.UUID, body: Decision, auth: CurrentAuth, db: DB, ctx: Ctx
) -> MatchDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    match = _match(db, access, match_id)
    previous = match.status
    wf.decide(db, access.audit, match, body.status, body.note, auth.user.id)
    _log(
        db,
        access,
        ctx,
        "vuln.decision",
        "vulnerability_match",
        match.id,
        {"from": previous.value, "to": body.status.value, "cve": match.vulnerability.cve_id},
    )
    db.commit()
    return _detail(db, access, match)


@router.post("/{match_id}/acknowledge", response_model=MatchDetail)
def acknowledge(
    audit_id: uuid.UUID, match_id: uuid.UUID, body: NoteIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> MatchDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    match = _match(db, access, match_id)
    wf.acknowledge_review(db, match, body.note, auth.user.id)
    _log(db, access, ctx, "vuln.review_acknowledged", "vulnerability_match", match.id)
    db.commit()
    return _detail(db, access, match)


@router.post("/{match_id}/findings", response_model=MatchDetail)
def link_finding(
    audit_id: uuid.UUID, match_id: uuid.UUID, body: FindingLink, auth: CurrentAuth, db: DB, ctx: Ctx
) -> MatchDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    match = _match(db, access, match_id)
    finding = db.get(TechnicalFinding, body.finding_id)
    if finding is None or finding.audit_id != access.audit.id:
        raise not_found()
    wf.link_finding(db, access.audit, match, finding, auth.user.id, body.note)
    _log(
        db,
        access,
        ctx,
        "vuln.finding_linked",
        "vulnerability_match",
        match.id,
        {"finding_id": str(finding.id)},
    )
    db.commit()
    return _detail(db, access, match)


def _cvss_out(row: CvssContextAssessment) -> CvssContextOut:
    return CvssContextOut.model_validate(row)


@router.get("/{match_id}/cvss-context", response_model=list[CvssContextOut])
def list_cvss_context(
    audit_id: uuid.UUID, match_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[CvssContextOut]:
    """Internally calculated CVSS v3.1 temporal / environmental scores (never NVD's)."""
    access = load_audit_access(db, auth, audit_id)
    match = _match(db, access, match_id)
    rows = db.scalars(
        select(CvssContextAssessment)
        .where(
            CvssContextAssessment.match_id == match.id,
            CvssContextAssessment.organization_id == match.organization_id,
        )
        .order_by(CvssContextAssessment.created_at.desc())
    )
    return [_cvss_out(r) for r in rows]


@router.post(
    "/{match_id}/cvss-context",
    response_model=CvssContextOut,
    status_code=status.HTTP_201_CREATED,
)
def create_cvss_context(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    body: CvssContextIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> CvssContextOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    match = _match(db, access, match_id)
    wf.require_open(access.audit, report_stage=True)
    vuln = match.vulnerability
    if not vuln.cvss_vector or not vuln.cvss_version:
        raise AppError("vuln.cvss_context_unavailable", status.HTTP_422_UNPROCESSABLE_CONTENT)
    metric = db.scalar(
        select(VulnerabilityCvssMetric)
        .where(
            VulnerabilityCvssMetric.vulnerability_id == vuln.id,
            VulnerabilityCvssMetric.vector == vuln.cvss_vector,
        )
        .limit(1)
    )
    try:
        result = cvss_context.calculate(vuln.cvss_version, vuln.cvss_vector, body.metrics)
    except cvss_context.ContextError as err:
        raise AppError(
            "vuln.invalid_cvss_vector",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            reason=err.code,
        ) from None
    row = CvssContextAssessment(
        organization_id=match.organization_id,
        match_id=match.id,
        metric_id=metric.id if metric else None,
        cvss_version=result.cvss_version,
        base_vector=result.base_vector,
        base_score_published=vuln.cvss_base_score,
        base_score_computed=result.base_score_computed,
        supplemental_metrics=result.supplemental_metrics,
        full_vector=result.full_vector,
        temporal_score=result.temporal_score,
        environmental_score=result.environmental_score,
        calculator=result.calculator,
        justification=body.justification.strip(),
        created_by_user_id=auth.user.id,
    )
    db.add(row)
    db.flush()
    _log(
        db,
        access,
        ctx,
        "vuln.cvss_context",
        "cvss_context_assessment",
        row.id,
        {"match_id": str(match.id), "full_vector": result.full_vector},
    )
    db.commit()
    db.refresh(row)
    return _cvss_out(row)


@router.get("/{match_id}/risk-preview", response_model=RiskPreviewOut)
def risk_preview(
    audit_id: uuid.UUID, match_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> RiskPreviewOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    match = _match(db, access, match_id)
    inputs, result, model = wf.preview(db, match)
    return RiskPreviewOut(
        engine_version=result.engine_version,
        risk_model_version=model.version,
        inputs=inputs.as_dict(),
        missing=result.missing,
        factors=result.factors,
        score=result.score,
        provisional_score=result.provisional_score,
        level=result.level,
        confidence=result.confidence,
        justification=result.justification,
        priority=result.priority,
        suggested_due_date=result.suggested_due_date,
    )


@router.post(
    "/{match_id}/assessments", response_model=AssessmentOut, status_code=status.HTTP_201_CREATED
)
def create_assessment(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    body: OptionalNote,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RiskAssessment:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    match = _match(db, access, match_id)
    row = wf.assess(db, access.audit, match, auth.user.id, body.note)
    _log(
        db,
        access,
        ctx,
        "vuln.assessment",
        "risk_assessment",
        row.id,
        {
            "match_id": str(match.id),
            "level": row.level.value,
            "score": str(row.score) if row.score is not None else None,
            "engine": row.engine_version,
        },
    )
    db.commit()
    db.refresh(row)
    return row


@router.post(
    "/{match_id}/remediation", response_model=RemediationOut, status_code=status.HTTP_201_CREATED
)
def create_remediation(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    body: RemediationCreate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Remediation:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    match = _match(db, access, match_id)
    rem = wf.require_remediation(
        db,
        access.audit,
        match,
        auth.user.id,
        recommendation=body.recommendation,
        priority=body.priority,
        due_date=body.due_date,
        owner_name=body.owner_name,
        owner_email=str(body.owner_email) if body.owner_email else None,
        justification=body.justification,
    )
    _log(
        db,
        access,
        ctx,
        "vuln.remediation_required",
        "remediation",
        rem.id,
        {"match_id": str(match.id), "priority": rem.priority.value},
    )
    db.commit()
    db.refresh(rem)
    return rem


@router.post("/{match_id}/retests", response_model=RetestOut, status_code=status.HTTP_201_CREATED)
def create_retest(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    body: RetestCreate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VulnerabilityRetest:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    match = _match(db, access, match_id)
    row = wf.retest(
        db,
        access.audit,
        match,
        auth.user.id,
        result=body.result,
        method=body.method,
        note=body.note,
        technical_evidence_id=body.technical_evidence_id,
        document_ids=body.document_ids,
    )
    _log(
        db,
        access,
        ctx,
        "vuln.retest",
        "vulnerability_retest",
        row.id,
        {"match_id": str(match.id), "result": row.result.value},
    )
    db.commit()
    db.refresh(row)
    return row


@router.post("/{match_id}/close", response_model=MatchDetail)
def close(
    audit_id: uuid.UUID, match_id: uuid.UUID, body: NoteIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> MatchDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_REVIEW, db, ctx)
    match = _match(db, access, match_id)
    wf.close(db, access.audit, match, auth.user.id, body.note)
    _log(db, access, ctx, "vuln.close", "vulnerability_match", match.id)
    db.commit()
    return _detail(db, access, match)


# ---------------------------------------------------------------------------
# Client actions & shared
# ---------------------------------------------------------------------------


@router.post("/{match_id}/remediation/progress", response_model=RemediationOut)
def remediation_progress(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    body: RemediationProgress,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Remediation:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.VULN_REMEDIATE, db, ctx)
    match = _match(db, access, match_id)
    rem = wf.client_update(
        db,
        access.audit,
        match,
        auth.user.id,
        new_status=RemediationStatus(body.status),
        note=body.note,
        declared_fixed_at=body.declared_fixed_at,
    )
    _log(
        db,
        access,
        ctx,
        "vuln.remediation_progress",
        "remediation",
        rem.id,
        {"match_id": str(match.id), "status": rem.status.value},
    )
    db.commit()
    db.refresh(rem)
    return rem


@router.post("/{match_id}/comments", response_model=EventOut, status_code=status.HTTP_201_CREATED)
def add_comment(
    audit_id: uuid.UUID, match_id: uuid.UUID, body: NoteIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> VulnerabilityMatchEvent:
    access = load_audit_access(db, auth, audit_id)
    _require_any(access, db, ctx, Permission.FINDING_REVIEW, Permission.VULN_REMEDIATE)
    match = _match(db, access, match_id)
    ev = wf.comment(db, match, auth.user.id, _side(access), body.note)
    db.flush()
    _log(db, access, ctx, "vuln.comment", "vulnerability_match", match.id)
    db.commit()
    db.refresh(ev)
    return ev


@router.post(
    "/{match_id}/exceptions", response_model=ExceptionOut, status_code=status.HTTP_201_CREATED
)
def request_exception(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    body: ExceptionCreate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VulnerabilityException:
    access = load_audit_access(db, auth, audit_id)
    _require_any(access, db, ctx, Permission.FINDING_REVIEW, Permission.VULN_REMEDIATE)
    match = _match(db, access, match_id)
    exc = wf.request_exception(
        db,
        access.audit,
        match,
        auth.user.id,
        _side(access),
        kind=body.kind,
        reason=body.reason,
        compensating_controls=body.compensating_controls,
        responsible_name=body.responsible_name,
        responsible_email=str(body.responsible_email) if body.responsible_email else None,
        starts_on=body.starts_on,
        expires_on=body.expires_on,
        review_every_days=body.review_every_days,
    )
    _log(
        db,
        access,
        ctx,
        "vuln.exception_request",
        "vulnerability_exception",
        exc.id,
        {
            "match_id": str(match.id),
            "kind": exc.kind.value,
            "expires_on": exc.expires_on.isoformat(),
        },
    )
    db.commit()
    db.refresh(exc)
    return exc


@router.post(
    "/{match_id}/documents",
    response_model=DocumentOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
async def upload_document(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    file: UploadFile = File(...),
    description: Annotated[str | None, Form(max_length=2000)] = None,
) -> DocumentOut:
    access = load_audit_access(db, auth, audit_id)
    _require_any(access, db, ctx, Permission.FINDING_REVIEW, Permission.VULN_REMEDIATE)
    match = _match(db, access, match_id)
    wf.require_open(access.audit)
    upload = await read_validated_upload(file)
    doc = vdocs.store_in_quarantine(db, match, upload, auth.user.id, _side(access), description)
    _log(
        db,
        access,
        ctx,
        "vuln.document_upload",
        "vulnerability_document",
        doc.id,
        {
            "match_id": str(match.id),
            "filename": upload.filename,
            "sha256": upload.sha256,
            "size_bytes": upload.size,
        },
    )
    db.commit()
    vdocs.schedule_scan(db, doc.id, ctx)
    db.commit()
    db.refresh(doc)
    return DocumentOut(
        id=doc.id,
        filename=doc.filename,
        content_type=doc.content_type,
        size_bytes=doc.size_bytes,
        sha256=doc.sha256,
        description=doc.description,
        uploaded_side=doc.uploaded_side,
        uploaded_at=doc.uploaded_at,
        scan_status=doc.scan_status.value,
    )


@router.get("/{match_id}/documents/{document_id}/download", dependencies=[DownloadLimit])
def download_document(
    audit_id: uuid.UUID,
    match_id: uuid.UUID,
    document_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Response:
    access = load_audit_access(db, auth, audit_id)
    match = _match(db, access, match_id)
    doc = db.scalar(
        select(VulnerabilityDocument).where(
            VulnerabilityDocument.id == document_id,
            VulnerabilityDocument.match_id == match.id,
            VulnerabilityDocument.organization_id == match.organization_id,
        )
    )
    if doc is None:
        raise not_found()
    if doc.scan_status == DocumentScanStatus.INFECTED:
        raise AppError("document.infected", status.HTTP_410_GONE)
    if doc.purged_at is not None:
        raise AppError("document.disposed", status.HTTP_410_GONE)
    if doc.scan_status != DocumentScanStatus.CLEAN:
        _log(
            db,
            access,
            ctx,
            "vuln.document_download",
            "vulnerability_document",
            doc.id,
            {"scan_status": doc.scan_status.value},
            outcome="denied",
            client_may_see=match.status in CLIENT_VISIBLE,
        )
        db.commit()
        raise AppError("document.scan_pending", status.HTTP_409_CONFLICT)
    try:
        data = get_document_store().get(doc.organization_id, doc.storage_key, sha256=doc.sha256)
    except (StorageAccessDeniedError, StorageError) as exc:
        _log(
            db,
            access,
            ctx,
            "document.integrity_failure",
            "vulnerability_document",
            doc.id,
            {"error": type(exc).__name__},
            outcome="failure",
        )
        db.commit()
        raise AppError("document.unavailable", status.HTTP_409_CONFLICT) from None
    _log(
        db,
        access,
        ctx,
        "vuln.document_download",
        "vulnerability_document",
        doc.id,
        client_may_see=match.status in CLIENT_VISIBLE,
    )
    db.commit()
    return Response(
        content=data,
        media_type=doc.content_type,
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(doc.filename)}",
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Cache-Control": "no-store",
        },
    )


# ---------------------------------------------------------------------------
# Dashboards (never mix organisations)
# ---------------------------------------------------------------------------


def build_dashboard(
    db: Session,
    audits: list[Audit],
    org_id: uuid.UUID,
    *,
    client_only: bool,
    scope: Literal["audit", "organization"],
) -> DashboardOut:
    from app.api.routes.vuln_intel import feed_statuses

    assert all(a.client_organization_id == org_id for a in audits)
    audit_ids = [a.id for a in audits]
    base = select(VulnerabilityMatch).where(
        VulnerabilityMatch.organization_id == org_id,
        VulnerabilityMatch.audit_id.in_(audit_ids),
    )
    if client_only:
        base = base.where(VulnerabilityMatch.status.in_(list(CLIENT_VISIBLE)))
    matches = list(db.scalars(base))
    by_status: dict[str, int] = {}
    for m in matches:
        by_status[m.status.value] = by_status.get(m.status.value, 0) + 1
    latest = _latest_assessments(db, [m.id for m in matches])
    confirmed = [m for m in matches if m.status in CLIENT_VISIBLE and m.status != VulnStatus.CLOSED]
    by_level: dict[str, int] = {}
    unassessed = 0
    for m in confirmed:
        a = latest.get(m.id)
        if a is None:
            unassessed += 1
            continue
        by_level[a.level.value] = by_level.get(a.level.value, 0) + 1
    today = utcnow().date()
    ids = [m.id for m in matches]
    overdue = (
        db.scalar(
            select(func.count())
            .select_from(Remediation)
            .where(
                Remediation.match_id.in_(ids),
                Remediation.due_date < today,
                Remediation.status.in_(
                    [
                        RemediationStatus.OPEN,
                        RemediationStatus.IN_PROGRESS,
                        RemediationStatus.NOT_FIXED,
                    ]
                ),
            )
        )
        or 0
    )
    active_exc = list(
        db.scalars(
            select(VulnerabilityException).where(
                VulnerabilityException.match_id.in_(ids),
                VulnerabilityException.status == ExceptionStatus.ACTIVE,
            )
        )
    )
    feeds = feed_statuses(db)
    reasons: list[str] = []
    for f in feeds:
        if f.freshness != "fresh":
            reasons.append(f"feed_{f.source.value}_{f.freshness}")
    if unassessed:
        reasons.append("unassessed_confirmed_matches")
    if any(a.level in (RiskLevel.UNKNOWN, RiskLevel.INSUFFICIENT_DATA) for a in latest.values()):
        reasons.append("risk_unknown_or_insufficient_data")
    if not client_only and any(m.status in REVIEW_QUEUE for m in matches):
        reasons.append("undecided_matches")
    return DashboardOut(
        scope=scope,
        organization_id=org_id,
        audits=len(audits),
        total_matches=len(matches),
        by_status=by_status,
        by_risk_level=by_level,
        kev_confirmed=sum(1 for m in confirmed if m.vulnerability.kev_listed),
        review_queue=0 if client_only else sum(1 for m in matches if m.status in REVIEW_QUEUE),
        needs_review=0 if client_only else sum(1 for m in matches if m.needs_review),
        unassessed_confirmed=unassessed,
        overdue_remediations=overdue,
        active_exceptions=len(active_exc),
        expiring_exceptions_30d=sum(
            1 for e in active_exc if e.expires_on <= today + timedelta(days=30)
        ),
        feeds=feeds,
        complete=not reasons,
        incomplete_reasons=reasons,
    )


@org_router.get("/vulnerability-dashboard", response_model=DashboardOut)
def org_dashboard(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> DashboardOut:
    """One client organisation only. A provider member sees only the audits of their own
    provider organisation(s); a client member sees all audits of their organisation,
    restricted to confirmed matches."""
    access = load_inventory_access(db, auth, org_id)
    client_member = access.own_role is not None
    stmt = select(Audit).where(Audit.client_organization_id == org_id)
    provider_ids: list[uuid.UUID] = []
    if not client_member:
        provider_ids = [
            m.organization_id
            for m in auth.memberships
            if active_role_in(auth, m.organization_id) is not None
        ]
        if not provider_ids and not auth.user.is_platform_admin:
            raise not_found()
        if provider_ids:
            stmt = stmt.where(Audit.provider_organization_id.in_(provider_ids))
    audits = list(db.scalars(stmt))
    # Platform administrators without a membership get the client's (confirmed-only) view.
    return build_dashboard(
        db, audits, org_id, client_only=client_member or not provider_ids, scope="organization"
    )
