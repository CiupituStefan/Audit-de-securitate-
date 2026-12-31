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

from fastapi import APIRouter, File, Query, Request, Response, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import DownloadLimit, Limit, UploadLimit, WriteLimit, enforce
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.core.rbac import Permission
from app.core.reports import (
    DASHBOARD_BUCKETS,
    FINAL_STATUSES,
    ComplianceStatus,
    SignatureStatus,
    VersionStatus,
)
from app.models import (
    Audit,
    ComplianceAssessment,
    Report,
    ReportItemDecision,
    ReportRenderJob,
    ReportSignature,
    ReportSignatureEvent,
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
    RenderJobIn,
    RenderJobOut,
    ReportCreate,
    ReportOut,
    ReviewItem,
    SignatureOut,
    SignatureProviderOut,
    SignatureRequestIn,
    TransitionIn,
    UserRefOut,
    VerifyOut,
    VersionCreate,
    VersionDetail,
    VersionEdit,
    VersionSummary,
)
from app.services.audit import record_event
from app.services.compliance import assessments
from app.services.compliance.sources import Observation
from app.services.engagement_access import AuditAccess, active_role_in, load_audit_access
from app.services.reports import jobs
from app.services.reports import signature as sig
from app.services.reports import snapshot as snap
from app.services.reports import templates as tpl
from app.services.reports import workflow as wf
from app.services.storage import StorageAccessDeniedError, StorageError, get_document_store
from app.services.uploads import validated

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
        artifact_profile=v.artifact_profile,
        artifact_validation=v.artifact_validation,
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
    if manage and s == VersionStatus.SIGNATURE_PENDING:
        row = _pending(db, v)
        if row is not None and wf.signed_copy(db, row) is None:
            actions.append("cancel_signature")
            if (
                row.provider == sig.OwnCertificateProvider.name
                and row.requested_by_user_id == access.auth.user.id
            ):
                actions.append("upload_signed")
    if manage and s == VersionStatus.SIGNED:
        actions.append("publish")
    return actions


def _pending(db: Session, v: ReportVersion) -> ReportSignature | None:
    return db.scalar(
        select(ReportSignature).where(
            ReportSignature.version_id == v.id,
            ReportSignature.status == SignatureStatus.PENDING,
        )
    )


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
        render_jobs=[
            _job_out(j)
            for j in db.scalars(
                select(ReportRenderJob)
                .where(ReportRenderJob.version_id == v.id)
                .order_by(ReportRenderJob.requested_at.desc())
                .limit(10)
            )
        ]
        if provider
        else [],
    )


def _job_out(j: ReportRenderJob) -> RenderJobOut:
    return RenderJobOut(
        id=j.id,
        version_id=j.version_id,
        kind=j.kind,
        output_format=j.output_format,
        status=j.status.value,
        attempts=j.attempts,
        max_attempts=j.max_attempts,
        error_code=j.error_code,
        requested_at=j.requested_at,
        started_at=j.started_at,
        finished_at=j.finished_at,
        cancel_requested_at=j.cancel_requested_at,
        result_pdf_sha256=j.result_pdf_sha256,
        result_html_sha256=j.result_html_sha256,
        artifact_profile=j.artifact_profile,
        pdfa_validation=j.pdfa_validation,
        expires_at=j.expires_at,
        purged_at=j.purged_at,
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
        policy=s.policy,
        provider_status=s.provider_status,
        validation=s.validation,
        validated_at=s.validated_at,
        signed_document_sha256=s.signed_document_sha256,
        stage=s.stage,
        confirmed_document_sha256=s.confirmed_document_sha256,
        signer_profile_id=s.signer_profile_id,
        signing_policy=s.signing_policy,
        independent_validation=s.independent_validation,
        independent_validated_at=s.independent_validated_at,
        cancelled_by_user_id=s.cancelled_by_user_id,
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
    wf.lock_report(db, report.id)
    v = _locked(db, v)
    job: ReportRenderJob | None = None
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
            job = jobs.request_approval(
                db, access.audit, report, v, auth.user, body.note, body.idempotency_key
            )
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
        "report.approval_requested" if job else f"report.{body.action}",
        "report_version",
        v.id,
        {"from": before.value, "to": v.status.value, **({"job_id": str(job.id)} if job else {})},
    )
    db.commit()
    if job is not None and jobs.created_now(job):
        jobs.dispatch(job.id, db)
        db.refresh(v)
    return _detail(db, access, report, v)


@router.post("/reports/{report_id}/versions/{version_id}/signature", response_model=VersionDetail)
def request_signature(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    body: SignatureRequestIn,
) -> VersionDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REPORT_MANAGE, db, ctx)
    report = _report(db, access, report_id)
    wf.lock_report(db, report.id)
    v = _locked(db, _version(db, access, report, version_id))
    try:
        row = wf.request_signature(
            db, v, auth.user, body.idempotency_key, document_sha256=body.document_sha256
        )
    except AppError as exc:
        if exc.code in ("report.signer_policy", "report.signer_profile_required"):
            db.rollback()
            _log(
                db,
                access,
                ctx,
                "report.signature",
                "report_version",
                version_id,
                {"reason": exc.code},
                outcome="denied",
            )
            db.commit()
        raise
    db.commit()
    if row.status.value == "PENDING" and row.external_ref is None:
        row = wf.initiate_signature(db, row)
        db.commit()
    db.refresh(v)
    _log(
        db,
        access,
        ctx,
        "report.signature",
        "report_version",
        v.id,
        {"provider": row.provider, "status": row.status.value, "qualified": row.qualified},
        outcome="failure" if row.status.value == "FAILED" else "success",
    )
    db.commit()
    return _detail(db, access, report, v)


@router.post(
    "/reports/{report_id}/versions/{version_id}/signature/cancel", response_model=VersionDetail
)
def cancel_signature(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> VersionDetail:
    """Withdraw a pending signature request (Sprint 06.2). Audited."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REPORT_MANAGE, db, ctx)
    report = _report(db, access, report_id)
    wf.lock_report(db, report.id)
    v = _locked(db, _version(db, access, report, version_id))
    row = _pending(db, v)
    if row is None:
        raise AppError("report.signature_not_pending", status.HTTP_409_CONFLICT)
    row = wf.cancel_signature(db, row, auth.user)
    _log(
        db,
        access,
        ctx,
        "report.signature_cancel",
        "report_version",
        v.id,
        {"signature_id": str(row.id), "stage": row.stage},
    )
    db.commit()
    db.refresh(v)
    return _detail(db, access, report, v)


@router.post(
    "/reports/{report_id}/versions/{version_id}/signature/signed-copy",
    response_model=VersionDetail,
    dependencies=[UploadLimit],
)
def upload_signed_copy(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    file: Annotated[UploadFile, File()],
) -> VersionDetail:
    """The approved PDF, signed by the person who asked to sign it, on their own computer
    with their own qualified certificate. A file that is not that is refused at once; the
    certificate is then checked by a worker."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.REPORT_MANAGE, db, ctx)
    report = _report(db, access, report_id)
    wf.lock_report(db, report.id)
    v = _locked(db, _version(db, access, report, version_id))
    row = _pending(db, v)
    if row is None or row.provider != sig.OwnCertificateProvider.name:
        raise AppError("report.signature_not_pending", status.HTTP_409_CONFLICT)
    assert v.artifact_pdf_key is not None
    approved = get_document_store().get(
        v.organization_id, v.artifact_pdf_key, sha256=row.artifact_sha256
    )
    upload = validated(
        file.filename, file.file.read(get_settings().upload_max_bytes + 1), known=approved
    )
    try:
        wf.add_signed_copy(db, v, row, auth.user, upload.data)
    except AppError as exc:
        db.rollback()
        _log(
            db,
            access,
            ctx,
            "report.signed_copy",
            "report_version",
            version_id,
            {"reason": exc.code},
            outcome="denied" if exc.status_code == status.HTTP_403_FORBIDDEN else "failure",
        )
        db.commit()
        raise
    _log(
        db,
        access,
        ctx,
        "report.signed_copy",
        "report_version",
        v.id,
        {"sha256": upload.sha256},
    )
    db.commit()
    wf.dispatch_signed_copy(db, row.id)
    db.refresh(v)
    return _detail(db, access, report, v)


@router.get("/reports/{report_id}/versions/{version_id}/signed-copy", dependencies=[DownloadLimit])
def download_signed_copy(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Response:
    """The report with its signature inside: what the client keeps and can check anywhere."""
    access = load_audit_access(db, auth, audit_id)
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    row = wf.signed_row(db, v)
    if row is None or row.signed_document_key is None or row.signature_algorithm != "PAdES":
        raise not_found()
    try:
        data = get_document_store().get(
            v.organization_id, row.signed_document_key, sha256=row.signed_document_sha256
        )
    except (StorageAccessDeniedError, StorageError) as exc:
        _log(
            db,
            access,
            ctx,
            "report.integrity_failure",
            "report_version",
            v.id,
            {"error": type(exc).__name__, "format": "signed"},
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
        {"format": "signed", "final": True},
    )
    db.commit()
    filename = f"report-{report.kind.value}-v{v.number}-{v.language.value}-signed.pdf"
    return _download(data, "application/pdf", filename, row.signed_document_sha256)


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
    # Sprint 06.1: drafts are rendered by render jobs (POST .../render-jobs).
    raise not_found()


def _job(db: Session, report: Report, v: ReportVersion, job_id: uuid.UUID) -> ReportRenderJob:
    job = db.scalar(
        select(ReportRenderJob).where(
            ReportRenderJob.id == job_id,
            ReportRenderJob.version_id == v.id,
            ReportRenderJob.report_id == report.id,
            ReportRenderJob.organization_id == report.organization_id,
        )
    )
    if job is None:
        raise not_found()
    return job


@router.post(
    "/reports/{report_id}/versions/{version_id}/render-jobs",
    response_model=RenderJobOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def create_render_job(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    body: RenderJobIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RenderJobOut:
    """Queue a DRAFT-marked rendering (provider members with report:manage)."""
    access = load_audit_access(db, auth, audit_id)
    if not _provider(access):
        raise not_found()
    access.require(Permission.REPORT_MANAGE, db, ctx)
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    job = jobs.request_draft(db, report, v, auth.user, body.format, body.idempotency_key)
    _log(
        db,
        access,
        ctx,
        "report.render_requested",
        "report_render_job",
        job.id,
        {"version_id": str(v.id), "kind": job.kind, "format": job.output_format},
    )
    db.commit()
    if jobs.created_now(job):
        jobs.dispatch(job.id, db)
        db.refresh(job)
    return _job_out(job)


@router.get(
    "/reports/{report_id}/versions/{version_id}/render-jobs/{job_id}",
    response_model=RenderJobOut,
)
def get_render_job(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    job_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
) -> RenderJobOut:
    access = load_audit_access(db, auth, audit_id)
    if not _provider(access):
        raise not_found()
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    return _job_out(_job(db, report, v, job_id))


@router.post(
    "/reports/{report_id}/versions/{version_id}/render-jobs/{job_id}/cancel",
    response_model=RenderJobOut,
)
def cancel_render_job(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    job_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> RenderJobOut:
    """The requester, or any provider member with report:manage, may cancel."""
    access = load_audit_access(db, auth, audit_id)
    if not _provider(access):
        raise not_found()
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    job = _job(db, report, v, job_id)
    if job.requested_by_user_id != auth.user.id:
        access.require(Permission.REPORT_MANAGE, db, ctx)
    jobs.cancel(db, job, auth.user)
    _log(db, access, ctx, "report.render_cancel", "report_render_job", job.id)
    db.commit()
    return _job_out(job)


@router.get(
    "/reports/{report_id}/versions/{version_id}/render-jobs/{job_id}/download",
    dependencies=[DownloadLimit],
)
def download_render_job(
    audit_id: uuid.UUID,
    report_id: uuid.UUID,
    version_id: uuid.UUID,
    job_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    fmt: Annotated[Literal["html", "pdf"], Query(alias="format")] = "pdf",
) -> Response:
    """Output of a completed draft job (hash-checked). Final artifacts are downloaded
    from the version (``/render``), never from the job."""
    access = load_audit_access(db, auth, audit_id)
    if not _provider(access):
        raise not_found()
    report = _report(db, access, report_id)
    v = _version(db, access, report, version_id)
    job = _job(db, report, v, job_id)
    if job.kind != "draft":
        raise not_found()
    try:
        data, digest = jobs.result(job, fmt)
    except (StorageAccessDeniedError, StorageError) as exc:
        _log(
            db,
            access,
            ctx,
            "report.integrity_failure",
            "report_render_job",
            job.id,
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
        "report_render_job",
        job.id,
        {"format": fmt, "final": False, "version_id": str(v.id)},
    )
    db.commit()
    media = "application/pdf" if fmt == "pdf" else "text/html; charset=utf-8"
    filename = f"DRAFT-report-{report.kind.value}-v{v.number}-{v.language.value}.{fmt}"
    return _download(data, media, filename, digest)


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
        catalog_id=a.catalog_id,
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
    """The auditor's conclusion on one control. "Compliant" and "partially compliant" need
    a source, "partially compliant" and "not compliant" a recommendation (Sprint 17)."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.COMPLIANCE_ASSESS, db, ctx)
    if (body.status == ComplianceStatus.NOT_APPLICABLE) == body.applicable:
        raise AppError("compliance.applicability_mismatch", status.HTTP_422_UNPROCESSABLE_CONTENT)
    cited = _check_refs(db, access.audit, body.evidence_refs)
    row = assessments.assess(
        db,
        access.audit,
        auth.user.id,
        framework=body.framework,
        list_id=body.list_id,
        control_ids=[body.control_id],
        entry=assessments.Entry(
            body.status,
            body.justification,
            body.recommendation,
            evidence_ids=[r.id for r in body.evidence_refs if r.type == "evidence"],
            document_ids=body.document_share_ids,
            answer_ids=body.answer_ids,
            observations=[
                Observation(o.method, o.observed_on, o.who, o.text) for o in body.observations
            ],
            evidence_refs=cited,
            finding_refs=_check_refs(db, access.audit, body.finding_refs),
        ),
        seen={body.control_id: body.previous_id}
        if "previous_id" in body.model_fields_set
        else None,
    )[0]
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
        m.organization_id for m in auth.memberships if active_role_in(auth, m.organization_id)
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


# ---------------------------------------------------------------------------
# Signature provider callbacks (Sprint 06.1, R24)
# ---------------------------------------------------------------------------


@global_router.post(
    "/reports/signature-callbacks/{provider_name}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def signature_callback(provider_name: str, request: Request, db: DB, ctx: Ctx) -> Response:
    """Called by the signature provider. No user session: the request is authenticated
    by the provider adapter (HMAC over timestamp and body, bounded skew). The event id
    is stored once (a replay is refused). The body only says "look again": the status
    and the signed document are fetched from the provider, never taken from here."""
    # Machine-to-machine budget, per client IP and per provider (no user session).
    enforce(Limit.AGENT, db, ctx, subject=f"signature-provider:{provider_name[:40]}")
    body = await request.body()
    if len(body) > 64 * 1024:
        raise AppError("report.callback_rejected", status.HTTP_413_CONTENT_TOO_LARGE)
    headers = dict(request.headers)
    # pyHanko's validation runs its own event loop: process outside this one.
    return await run_in_threadpool(_handle_callback, provider_name, headers, body, db)


def _handle_callback(
    provider_name: str, headers: dict[str, str], body: bytes, db: Session
) -> Response:
    try:
        provider = sig.get_provider()
    except sig.SignatureUnavailableError:
        raise not_found() from None
    if provider.name != provider_name:
        raise not_found()
    try:
        event = provider.parse_callback(headers, body)
    except sig.CallbackRejectedError as exc:
        record_event(
            db,
            action="report.signature_callback",
            outcome="denied",
            target_type="signature_provider",
            target_id=provider_name,
            details={"reason": str(exc)},
            commit=True,
        )
        raise AppError("report.callback_rejected", status.HTTP_401_UNAUTHORIZED) from None
    row = db.scalar(
        select(ReportSignature).where(
            ReportSignature.provider == provider.name,
            ReportSignature.external_ref == event.external_ref,
        )
    )
    if row is None:
        raise not_found()
    replay = db.scalar(
        select(ReportSignatureEvent.id).where(
            ReportSignatureEvent.provider == provider.name,
            ReportSignatureEvent.provider_event_id == event.event_id,
        )
    )
    if replay is not None:
        raise AppError("report.callback_replayed", status.HTTP_409_CONFLICT)
    wf.lock_report(db, db.get(ReportVersion, row.version_id).report_id)  # type: ignore[union-attr]
    try:
        wf.refresh_signature(db, row, event_id=event.event_id)
        db.flush()
    except (sig.ProviderUnavailableError, sig.ProviderAuthError, OSError) as exc:
        # The provider announced a change but cannot be asked about it now: recorded,
        # the maintenance task polls again; the provider retries the callback.
        db.rollback()
        wf.poll_signature(db, db.get(ReportSignature, row.id))  # type: ignore[arg-type]
        db.commit()
        raise AppError(
            "report.signature_provider_unavailable", status.HTTP_503_SERVICE_UNAVAILABLE
        ) from exc
    except IntegrityError:
        db.rollback()
        raise AppError("report.callback_replayed", status.HTTP_409_CONFLICT) from None
    record_event(
        db,
        action="report.signature_callback",
        outcome="success",
        organization_id=wf.firm_of(db, row.version_id),
        target_type="report_signature",
        target_id=row.id,
        details={"state": event.state, "status": row.status.value},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
