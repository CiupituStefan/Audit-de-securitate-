"""Audit reports and compliance assessments (Sprint 06).

Every request goes through ``load_audit_access`` (unrelated users get 404) and the
permission is checked on every access, so a revoked team membership or provider/client
link takes effect immediately. Every object is re-checked against the audit and its
client organisation.

* provider (``report:manage``, team-gated): create reports, generate versions, edit the
  text of a draft, record item decisions, submit, complete the auditor review, request
  the signature, publish;
* independent reviewer (``audit:review``: a reviewer of the team, never the lead
  auditor) approves or returns the version; the four-eyes rule is enforced by the
  workflow service and by a database constraint;
* client and platform administrators: PUBLISHED versions only, read-only.

Artifacts are served with ``Content-Disposition: attachment``, ``Cache-Control:
no-store`` and a sandbox CSP. There are no public or permanent URLs: every download is
an authenticated API request. Audit-log entries never contain report content.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import DownloadLimit, WriteLimit
from app.core.errors import AppError, not_found
from app.core.rbac import Permission
from app.core.reports import (
    DASHBOARD_BUCKETS,
    FINAL_STATUSES,
    ComplianceStatus,
    VersionStatus,
)
from app.db.base import utcnow
from app.models import (
    Audit,
    ComplianceAssessment,
    Report,
    ReportItemDecision,
    ReportSignature,
    ReportVersion,
    ReportVersionEvent,
    TechnicalEvidence,
    TechnicalFinding,
    User,
)
from app.models.vulnerability import VulnerabilityMatch
from app.schemas.reports import (
    AssessmentIn,
    AssessmentOut,
    DashboardOut,
    DecisionIn,
    DecisionOut,
    EventOut,
    ReportCreate,
    ReportOut,
    ReviewItem,
    SignatureOut,
    SignatureProviderOut,
    TransitionIn,
    UserRefOut,
    VerifyOut,
    VersionCreate,
    VersionDetail,
    VersionEdit,
    VersionSummary,
)
from app.services.audit import record_event
from app.services.engagement_access import AuditAccess, active_role_in, load_audit_access
from app.services.reports import signature as sig
from app.services.reports import snapshot as snap
from app.services.reports import templates as tpl
from app.services.reports import workflow as wf
from app.services.storage import StorageAccessDeniedError, StorageError, get_document_store

router = APIRouter(prefix="/audits/{audit_id}", tags=["reports"], dependencies=[WriteLimit])
global_router = APIRouter(tags=["reports"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _provider(access: AuditAccess) -> bool:
    """Provider members see work in progress; everyone else only published versions."""
    return access.provider_role is not None


def _log(
    db: Session,
    access: AuditAccess,
    ctx: Ctx,
    action: str,
    target_type: str,
    target_id: uuid.UUID,
    details: dict[str, Any] | None = None,
    outcome: Any = "success",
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
    )


def _report(db: Session, access: AuditAccess, report_id: uuid.UUID) -> Report:
    report = db.scalar(
        select(Report).where(
            Report.id == report_id,
            Report.audit_id == access.audit.id,
            Report.organization_id == access.audit.client_organization_id,
        )
    )
    if report is None:
        raise not_found()
    if not _provider(access) and _published_latest(db, report) is None:
        raise not_found()
    return report


def _version(
    db: Session, access: AuditAccess, report: Report, version_id: uuid.UUID
) -> ReportVersion:
    v = db.scalar(
        select(ReportVersion).where(
            ReportVersion.id == version_id,
            ReportVersion.report_id == report.id,
            ReportVersion.organization_id == report.organization_id,
        )
    )
    if v is None or (not _provider(access) and v.status != VersionStatus.PUBLISHED):
        raise not_found()
    return v


def _locked(db: Session, v: ReportVersion) -> ReportVersion:
    """Re-read the version under a row lock: concurrent transitions are serialised."""
    db.refresh(v, with_for_update=True)
    return v


def _published_latest(db: Session, report: Report) -> ReportVersion | None:
    return db.scalars(
        select(ReportVersion)
        .where(
            ReportVersion.report_id == report.id,
            ReportVersion.status == VersionStatus.PUBLISHED,
        )
        .order_by(ReportVersion.number.desc())
        .limit(1)
    ).first()


def _names(db: Session, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return dict(db.execute(select(User.id, User.full_name).where(User.id.in_(wanted))).all())


def _ref(names: dict[uuid.UUID, str], uid: uuid.UUID | None) -> UserRefOut | None:
    if uid is None:
        return None
    return UserRefOut(id=uid, full_name=names.get(uid, ""))


def _summary(v: ReportVersion, names: dict[uuid.UUID, str]) -> VersionSummary:
    return VersionSummary(
        id=v.id,
        report_id=v.report_id,
        number=v.number,
        status=v.status,
        language=v.language,
        template_key=v.template_key,
        template_version=v.template_version,
        risk_model_version=v.risk_model_version,
        snapshot_sha256=v.snapshot_sha256,
        generated_at=v.generated_at,
        generated_by=_ref(names, v.generated_by_user_id),
        previous_version_id=v.previous_version_id,
        reason=v.reason,
        approved_by=_ref(names, v.approved_by_user_id),
        approved_at=v.approved_at,
        published_at=v.published_at,
        artifact_pdf_sha256=v.artifact_pdf_sha256,
        artifact_html_sha256=v.artifact_html_sha256,
        artifact_pdf_size=v.artifact_pdf_size,
    )


def _version_names(v: ReportVersion) -> set[uuid.UUID | None]:
    return {
        v.generated_by_user_id,
        v.approved_by_user_id,
        v.submitted_by_user_id,
        v.auditor_reviewed_by_user_id,
    }


def _allowed_actions(db: Session, access: AuditAccess, v: ReportVersion) -> list[str]:
    actions: list[str] = []
    manage = access.can(Permission.REPORT_MANAGE)
    review = access.can(Permission.AUDIT_REVIEW)
    s = v.status
    if manage and s == VersionStatus.DRAFT:
        actions += ["edit", "decide", "submit"]
    if manage and s == VersionStatus.AUDITOR_REVIEW:
        actions += ["decide", "complete_review", "return"]
    if review and s == VersionStatus.REVIEWER_APPROVAL:
        if wf.four_eyes_conflict(db, v, access.auth.user.id) is None:
            actions.append("approve")
        actions.append("return")
    if manage and s in (VersionStatus.APPROVED, VersionStatus.SIGNATURE_FAILED):
        actions.append("sign")
    if manage and s == VersionStatus.SIGNED:
        actions.append("publish")
    return actions


def _detail(db: Session, access: AuditAccess, report: Report, v: ReportVersion) -> VersionDetail:
    provider = _provider(access)
    events = (
        list(
            db.scalars(
                select(ReportVersionEvent)
                .where(ReportVersionEvent.version_id == v.id)
                .order_by(ReportVersionEvent.at, ReportVersionEvent.id)
            )
        )
        if provider
        else []
    )
    decisions = (
        list(
            db.scalars(
                select(ReportItemDecision)
                .where(ReportItemDecision.version_id == v.id)
                .order_by(ReportItemDecision.decided_at, ReportItemDecision.id)
            )
        )
        if provider
        else []
    )
    signatures = list(
        db.scalars(
            select(ReportSignature)
            .where(ReportSignature.version_id == v.id)
            .order_by(ReportSignature.requested_at, ReportSignature.id)
        )
    )
    names = _names(
        db,
        _version_names(v)
        | {e.actor_user_id for e in events}
        | {d.decided_by_user_id for d in decisions},
    )
    template = tpl.TEMPLATES[(v.template_key, v.template_version)]
    undecided = (
        len(wf.undecided_items(wf.snapshot_of(v), wf.current_decisions(db, v))) if provider else 0
    )
    base = _summary(v, names).model_dump()
    return VersionDetail(
        **base,
        sections=list(v.sections),
        available_sections=template.section_keys(),
        mandatory_sections=sorted(template.mandatory),
        dataset=v.dataset,
        executive_summary=v.executive_summary if provider else None,
        auditor_conclusion=v.auditor_conclusion if provider else None,
        recommendations=v.recommendations if provider else None,
        limitations_note=v.limitations_note if provider else None,
        submitted_by=_ref(names, v.submitted_by_user_id) if provider else None,
        auditor_reviewed_by=_ref(names, v.auditor_reviewed_by_user_id),
        undecided_items=undecided,
        allowed_actions=_allowed_actions(db, access, v) if provider else [],
        events=[
            EventOut(
                id=e.id,
                kind=e.kind,
                from_status=e.from_status,
                to_status=e.to_status,
                actor=_ref(names, e.actor_user_id),
                note=e.note,
                details=e.details,
                at=e.at,
            )
            for e in events
        ],
        decisions=[
            DecisionOut(
                id=d.id,
                item_type=d.item_type,
                item_id=d.item_id,
                decision=d.decision,
                justification=d.justification,
                source_status=d.source_status,
                decided_by=_ref(names, d.decided_by_user_id),
                decided_at=d.decided_at,
            )
            for d in decisions
        ],
        signatures=[_signature_out(s) for s in signatures],
    )


def _signature_out(s: ReportSignature) -> SignatureOut:
    return SignatureOut(
        id=s.id,
        provider=s.provider,
        provider_version=s.provider_version,
        status=s.status,
        artifact_sha256=s.artifact_sha256,
        signature_algorithm=s.signature_algorithm,
        certificate=s.certificate,
        qualified=s.qualified,
        legal_effect=s.legal_effect,
        error_code=s.error_code,
        requested_at=s.requested_at,
        completed_at=s.completed_at,
    )


def _report_out(db: Session, access: AuditAccess, report: Report) -> ReportOut:
    if _provider(access):
        latest = wf.latest_version(db, report)
        count = len(
            db.scalars(select(ReportVersion.id).where(ReportVersion.report_id == report.id)).all()
        )
    else:
        latest = _published_latest(db, report)
        count = len(
            db.scalars(
                select(ReportVersion.id).where(
                    ReportVersion.report_id == report.id,
                    ReportVersion.status == VersionStatus.PUBLISHED,
                )
            ).all()
        )
    ids: set[uuid.UUID | None] = {report.created_by_user_id}
    if latest is not None:
        ids |= _version_names(latest)
    names = _names(db, ids)
    template = tpl.TEMPLATES[tpl.CURRENT_TEMPLATE[report.kind]]
    return ReportOut(
        id=report.id,
        audit_id=report.audit_id,
        kind=report.kind,
        created_at=report.created_at,
        created_by=_ref(names, report.created_by_user_id),
        latest=_summary(latest, names) if latest else None,
        versions=count,
        available_sections=template.section_keys(),
        mandatory_sections=sorted(template.mandatory),
    )


# ---------------------------------------------------------------------------
# Reports and versions
# ---------------------------------------------------------------------------


@router.get("/reports", response_model=list[ReportOut])
def list_reports(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[ReportOut]:
    access = load_audit_access(db, auth, audit_id)
    reports = db.scalars(
        select(Report)
        .where(
            Report.audit_id == access.audit.id,
            Report.organization_id == access.audit.client_organization_id,
        )
        .order_by(Report.created_at, Report.id)
    ).all()
    out = []
    for r in reports:
        if not _provider(access) and _published_latest(db, r) is None:
            continue
        out.append(_report_out(db, access, r))
    return out


@router.post("/reports", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_report(
    audit_id: uuid.UUID, body: ReportCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> ReportOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REPORT_MANAGE, db, ctx)
    report = wf.create_report(db, access.audit, body.kind, auth.user)
    _log(db, access, ctx, "report.create", "report", report.id, {"kind": body.kind.value})
    db.commit()
    return _report_out(db, access, report)


@router.get("/reports/{report_id}", response_model=ReportOut)
def get_report(audit_id: uuid.UUID, report_id: uuid.UUID, auth: CurrentAuth, db: DB) -> ReportOut:
    access = load_audit_access(db, auth, audit_id)
    return _report_out(db, access, _report(db, access, report_id))


@router.get("/reports/{report_id}/versions", response_model=list[VersionSummary])
def list_versions(
    audit_id: uuid.UUID, report_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[VersionSummary]:
    access = load_audit_access(db, auth, audit_id)
    report = _report(db, access, report_id)
    stmt = select(ReportVersion).where(ReportVersion.report_id == report.id)
    if not _provider(access):
        stmt = stmt.where(ReportVersion.status == VersionStatus.PUBLISHED)
    versions = list(db.scalars(stmt.order_by(ReportVersion.number.desc())))
    names = _names(db, set().union(*(_version_names(v) for v in versions)) if versions else set())
    return [_summary(v, names) for v in versions]


@router.post(
    "/reports/{report_id}/versions",
    response_model=VersionDetail,
    status_code=status.HTTP_201_CREATED,
)
def generate_version(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    body: VersionCreate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VersionDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REPORT_MANAGE, db, ctx)
    report = _report(db, access, report_id)
    v = wf.generate_version(
        db,
        access.audit,
        report,
        auth.user,
        language=body.language,
        sections=body.sections,
        reason=body.reason,
    )
    _log(
        db,
        access,
        ctx,
        "report.version_generate",
        "report_version",
        v.id,
        {"report_id": str(report.id), "number": v.number, "snapshot_sha256": v.snapshot_sha256},
    )
    db.commit()
    return _detail(db, access, report, v)


@router.get("/reports/{report_id}/versions/{version_id}", response_model=VersionDetail)
def get_version(
    audit_id: uuid.UUID, report_id: uuid.UUID, version_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> VersionDetail:
    access = load_audit_access(db, auth, audit_id)
    report = _report(db, access, report_id)
    return _detail(db, access, report, _version(db, access, report, version_id))


@router.patch("/reports/{report_id}/versions/{version_id}", response_model=VersionDetail)
def edit_version(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    body: VersionEdit,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VersionDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REPORT_MANAGE, db, ctx)
    report = _report(db, access, report_id)
    v = _locked(db, _version(db, access, report, version_id))
    changes = body.model_dump(exclude_unset=True)
    wf.edit_version(db, v, auth.user, changes)
    _log(
        db, access, ctx, "report.version_edit", "report_version", v.id, {"fields": sorted(changes)}
    )
    db.commit()
    return _detail(db, access, report, v)


@router.get("/reports/{report_id}/versions/{version_id}/items", response_model=list[ReviewItem])
def review_items(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    item_type: Literal["finding", "vulnerability", "evidence"] | None = None,
) -> list[ReviewItem]:
    """Items of the snapshot with their source status and the auditor's decision."""
    access = load_audit_access(db, auth, audit_id)
    if not _provider(access):
        raise not_found()
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    data = wf.snapshot_of(v)
    decisions = wf.current_decisions(db, v)
    out = []
    for kind, key in wf.ITEM_TYPES.items():
        if item_type and kind != item_type:
            continue
        for i in data[key]:
            if kind == "finding":
                label = str(i["title"] or i["rule_id"])
                detail = {
                    "asset": i["asset"],
                    "severity": i["severity"],
                    "confidence": i["confidence"],
                    "target": i["target"],
                }
            elif kind == "vulnerability":
                label = f"{i['cve']} — {i['asset']}"
                detail = {
                    "product": i["product"],
                    "version": i["version"],
                    "match_class": i["match_class"],
                    "version_source": i["version_source"],
                }
            else:
                label = f"{i['check_type']} — {i['target']}"
                detail = {
                    "asset": i["asset"],
                    "source": i["source"],
                    "sha256": i.get("sha256"),
                    "collected_at": i["collected_at"],
                    "scanner": i["scanner"],
                    "scanner_version": i["scanner_version"],
                }
            out.append(
                ReviewItem(
                    item_type=kind,
                    id=i["id"],
                    label=label,
                    status=str(i["status"] if "status" in i else i["validation"]),
                    category=i["category"],
                    detail=detail,
                    decision=decisions.get((kind, i["id"])),
                )
            )
    return out


@router.post(
    "/reports/{report_id}/versions/{version_id}/decisions",
    response_model=VersionDetail,
    status_code=status.HTTP_201_CREATED,
)
def decide(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    body: DecisionIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VersionDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REPORT_MANAGE, db, ctx)
    report = _report(db, access, report_id)
    v = _locked(db, _version(db, access, report, version_id))
    row = wf.decide(
        db,
        v,
        auth.user,
        item_type=body.item_type,
        item_id=body.item_id,
        decision=body.decision,
        justification=body.justification,
    )
    _log(
        db,
        access,
        ctx,
        "report.item_decision",
        "report_version",
        v.id,
        {"item_type": row.item_type, "item_id": str(row.item_id), "decision": row.decision.value},
    )
    db.commit()
    return _detail(db, access, report, v)


@router.post("/reports/{report_id}/versions/{version_id}/transition", response_model=VersionDetail)
def transition(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    body: TransitionIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VersionDetail:
    access = load_audit_access(db, auth, audit_id)
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    before = v.status
    if body.action == "approve" or (
        body.action == "return" and v.status == VersionStatus.REVIEWER_APPROVAL
    ):
        access.require(Permission.AUDIT_REVIEW, db, ctx)
    else:
        access.require(Permission.REPORT_MANAGE, db, ctx)
    v = _locked(db, v)
    if body.action == "submit":
        wf.submit(db, v, auth.user)
    elif body.action == "complete_review":
        wf.complete_auditor_review(db, v, auth.user, body.note)
    elif body.action == "return":
        if not body.note or len(body.note.strip()) < 10:
            raise AppError("report.note_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
        wf.return_to_draft(db, v, auth.user, body.note)
    elif body.action == "approve":
        try:
            wf.approve(db, access.audit, report, v, auth.user, body.note)
        except AppError as exc:
            if exc.code == "report.four_eyes":
                db.rollback()
                _log(
                    db,
                    access,
                    ctx,
                    "report.approve",
                    "report_version",
                    version_id,
                    {"reason": "four_eyes"},
                    outcome="denied",
                )
                db.commit()
            raise
    else:
        wf.publish(db, v, auth.user)
    _log(
        db,
        access,
        ctx,
        f"report.{body.action}",
        "report_version",
        v.id,
        {"from": before.value, "to": v.status.value},
    )
    db.commit()
    return _detail(db, access, report, v)


@router.post("/reports/{report_id}/versions/{version_id}/signature", response_model=VersionDetail)
def request_signature(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VersionDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REPORT_MANAGE, db, ctx)
    report = _report(db, access, report_id)
    v = _locked(db, _version(db, access, report, version_id))
    row = wf.request_signature(db, v, auth.user)
    _log(
        db,
        access,
        ctx,
        "report.signature",
        "report_version",
        v.id,
        {"provider": row.provider, "status": row.status.value, "qualified": row.qualified},
        outcome="success" if row.status.value == "SIGNED" else "failure",
    )
    db.commit()
    return _detail(db, access, report, v)


@router.get("/reports/{report_id}/versions/{version_id}/verify", response_model=VerifyOut)
def verify(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VerifyOut:
    access = load_audit_access(db, auth, audit_id)
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    result = wf.verify(db, report, v)
    ok = all(x is not False for x in result.values())
    _log(
        db,
        access,
        ctx,
        "report.verify",
        "report_version",
        v.id,
        {k: val for k, val in result.items()},
        outcome="success" if ok else "failure",
    )
    db.commit()
    return VerifyOut(**result)


def _download(content: bytes, media_type: str, filename: str, sha256: str | None) -> Response:
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
    if sha256:
        headers["X-Content-SHA256"] = sha256
    return Response(content=content, media_type=media_type, headers=headers)


@router.get("/reports/{report_id}/versions/{version_id}/render", dependencies=[DownloadLimit])
def render(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    fmt: Annotated[Literal["html", "pdf"], Query(alias="format")] = "pdf",
) -> Response:
    """Final versions: the stored artifact (hash-checked). Other versions: rendered on
    demand with the DRAFT marking, for provider members only."""
    access = load_audit_access(db, auth, audit_id)
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    media = "application/pdf" if fmt == "pdf" else "text/html; charset=utf-8"
    filename = f"report-{report.kind.value}-v{v.number}-{v.language.value}.{fmt}"
    if v.status in FINAL_STATUSES:
        key = v.artifact_pdf_key if fmt == "pdf" else v.artifact_html_key
        digest = v.artifact_pdf_sha256 if fmt == "pdf" else v.artifact_html_sha256
        assert key is not None and digest is not None
        try:
            data = get_document_store().get(v.organization_id, key, sha256=digest)
        except (StorageAccessDeniedError, StorageError) as exc:
            _log(
                db,
                access,
                ctx,
                "report.integrity_failure",
                "report_version",
                v.id,
                {"error": type(exc).__name__, "format": fmt},
                outcome="failure",
            )
            db.commit()
            raise AppError("report.artifact_unavailable", status.HTTP_409_CONFLICT) from None
        _log(
            db,
            access,
            ctx,
            "report.download",
            "report_version",
            v.id,
            {"format": fmt, "final": True},
        )
        db.commit()
        return _download(data, media, filename, digest)
    if not _provider(access):
        raise not_found()
    data = wf.render_draft(db, report, v, fmt)
    _log(
        db, access, ctx, "report.download", "report_version", v.id, {"format": fmt, "final": False}
    )
    db.commit()
    return _download(data, media, f"DRAFT-{filename}", None)


@router.get("/reports/{report_id}/versions/{version_id}/snapshot", dependencies=[DownloadLimit])
def download_snapshot(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Response:
    """The canonical data snapshot, exactly as hashed (provider members only)."""
    access = load_audit_access(db, auth, audit_id)
    if not _provider(access):
        raise not_found()
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    _log(db, access, ctx, "report.snapshot_download", "report_version", v.id)
    db.commit()
    return _download(
        v.snapshot.encode("utf-8"),
        "application/json",
        f"report-{report.kind.value}-v{v.number}-snapshot.json",
        v.snapshot_sha256,
    )


# ---------------------------------------------------------------------------
# Compliance assessments
# ---------------------------------------------------------------------------


def _catalog_framework(framework: str) -> dict[str, Any]:
    fw = next((f for f in snap.load_catalog()["frameworks"] if f["key"] == framework), None)
    if fw is None:
        raise AppError("compliance.unknown_framework", status.HTTP_422_UNPROCESSABLE_CONTENT)
    result: dict[str, Any] = fw
    return result


def _check_refs(db: Session, audit: Audit, refs: list[Any]) -> list[dict[str, str]]:
    """Referenced evidence / findings / matches must belong to this audit."""
    models: dict[str, Any] = {
        "evidence": TechnicalEvidence,
        "finding": TechnicalFinding,
        "vulnerability": VulnerabilityMatch,
    }
    out = []
    for ref in refs:
        model = models.get(ref.type)
        if model is None:
            raise AppError("compliance.invalid_reference", status.HTTP_422_UNPROCESSABLE_CONTENT)
        found = db.scalar(
            select(model.id).where(
                model.id == ref.id,
                model.audit_id == audit.id,
                model.organization_id == audit.client_organization_id,
            )
        )
        if found is None:
            raise AppError("compliance.invalid_reference", status.HTTP_422_UNPROCESSABLE_CONTENT)
        out.append({"type": ref.type, "id": str(ref.id)})
    return out


def _assessment_out(a: ComplianceAssessment, names: dict[uuid.UUID, str]) -> AssessmentOut:
    return AssessmentOut(
        id=a.id,
        catalog_version=a.catalog_version,
        framework=a.framework,
        framework_version=a.framework_version,
        control_id=a.control_id,
        applicable=a.applicable,
        status=a.status,
        justification=a.justification,
        recommendation=a.recommendation,
        evidence_refs=a.evidence_refs,
        finding_refs=a.finding_refs,
        assessed_by=_ref(names, a.assessed_by_user_id),
        assessed_at=a.assessed_at,
    )


@router.get("/compliance/assessments", response_model=list[AssessmentOut])
def list_assessments(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[AssessmentOut]:
    """Full history (append-only). The client sees assessments only through published
    reports."""
    access = load_audit_access(db, auth, audit_id)
    if not _provider(access):
        raise not_found()
    rows = list(
        db.scalars(
            select(ComplianceAssessment)
            .where(
                ComplianceAssessment.audit_id == access.audit.id,
                ComplianceAssessment.organization_id == access.audit.client_organization_id,
            )
            .order_by(ComplianceAssessment.assessed_at.desc(), ComplianceAssessment.id)
        )
    )
    names = _names(db, {r.assessed_by_user_id for r in rows})
    return [_assessment_out(r, names) for r in rows]


@router.post(
    "/compliance/assessments",
    response_model=AssessmentOut,
    status_code=status.HTTP_201_CREATED,
)
def assess_control(
    audit_id: uuid.UUID, body: AssessmentIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AssessmentOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.COMPLIANCE_ASSESS, db, ctx)
    if access.audit.status.value in ("COMPLETED", "CANCELLED"):
        raise AppError("compliance.audit_closed", status.HTTP_409_CONFLICT)
    fw = _catalog_framework(body.framework)
    if not any(c["id"] == body.control_id for c in fw["controls"]):
        raise AppError("compliance.unknown_control", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if (body.status == ComplianceStatus.NOT_APPLICABLE) == body.applicable:
        raise AppError("compliance.applicability_mismatch", status.HTTP_422_UNPROCESSABLE_CONTENT)
    row = ComplianceAssessment(
        audit_id=access.audit.id,
        organization_id=access.audit.client_organization_id,
        catalog_version=snap.load_catalog()["version"],
        framework=fw["key"],
        framework_version=fw["version"],
        control_id=body.control_id,
        applicable=body.applicable,
        status=body.status,
        justification=body.justification,
        recommendation=body.recommendation,
        evidence_refs=_check_refs(db, access.audit, body.evidence_refs),
        finding_refs=_check_refs(db, access.audit, body.finding_refs),
        assessed_by_user_id=auth.user.id,
        assessed_at=utcnow(),
    )
    db.add(row)
    db.flush()
    _log(
        db,
        access,
        ctx,
        "compliance.assess",
        "compliance_assessment",
        row.id,
        {"framework": row.framework, "control_id": row.control_id, "status": row.status.value},
    )
    db.commit()
    return _assessment_out(row, _names(db, {row.assessed_by_user_id}))


# ---------------------------------------------------------------------------
# Global: catalog, dashboard, signature provider status
# ---------------------------------------------------------------------------


@global_router.get("/compliance/catalog")
def compliance_catalog(auth: CurrentAuth) -> dict[str, Any]:
    _ = auth
    return snap.load_catalog()


@global_router.get("/reports/dashboard", response_model=DashboardOut)
def dashboard(auth: CurrentAuth, db: DB) -> DashboardOut:
    """Counts of the latest version of every report the caller may see. Provider members:
    reports of their provider organisations' audits (team-scoped roles: their audits);
    client members: published reports of their organisation only."""
    counts = dict.fromkeys(DASHBOARD_BUCKETS, 0)
    org_ids = [
        m.organization_id for m in auth.user.memberships if active_role_in(auth, m.organization_id)
    ]
    stmt = select(Report)
    if not auth.user.is_platform_admin:
        stmt = stmt.where(
            (Report.provider_organization_id.in_(org_ids)) | (Report.organization_id.in_(org_ids))
        )
    for report in db.scalars(stmt):
        try:
            access = load_audit_access(db, auth, report.audit_id)
        except AppError:
            continue
        if _provider(access):
            latest = wf.latest_version(db, report)
            if latest is None:
                continue
            for bucket, statuses in DASHBOARD_BUCKETS.items():
                if latest.status in statuses:
                    counts[bucket] += 1
        elif _published_latest(db, report) is not None:
            counts["published"] += 1
    return DashboardOut(**counts, signature=SignatureProviderOut(**sig.provider_status()))
