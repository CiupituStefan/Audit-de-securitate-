"""Report workflow (Sprint 06): versions, human review, approval, signature, publication.

DRAFT -> AUDITOR_REVIEW -> REVIEWER_APPROVAL -> APPROVED -> SIGNATURE_PENDING -> SIGNED
-> PUBLISHED. Permission checks (who may call what) are done by the API routes; this
module enforces the state machine, the four-eyes rule and the content rules. The same
rules are enforced again by the database (migration 0008), so a direct SQL statement
cannot skip them either.

* A version is generated from a snapshot of the audit data taken at that moment. The
  snapshot is never rebuilt: later CVE / EPSS / risk-model updates do not change an
  existing version. A new version is needed to take them into account.
* Generating a new version replaces the latest one: a version still in work becomes
  SUPERSEDED, an approved but unsigned one INVALIDATED; signed and published versions
  are never modified (the new version is a correction, with a mandatory reason).
* The approver must be a different person from the author, from everyone who edited
  the text, from the auditor who submitted it for approval and from every auditor who
  recorded an item decision.
* The final HTML and PDF are rendered once, on approval, and stored; their SHA-256 is
  fixed in the version. Drafts are rendered on demand, marked DRAFT, never stored.
"""

from __future__ import annotations

import contextlib
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import status
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import AppError
from app.core.reports import (
    BLOCKING_STATUSES,
    EDITABLE_STATUSES,
    FINAL_STATUSES,
    GENERATION_AUDIT_STATUSES,
    INVALIDATE_ON_REPLACE,
    KEPT_ON_REPLACE,
    MAX_TEXT,
    SNAPSHOT_SCHEMA,
    VERSION_TRANSITIONS,
    ItemDecision,
    ReportKind,
    ReportLanguage,
    SignatureStatus,
    VersionStatus,
)
from app.db.base import utcnow
from app.models import (
    Audit,
    Report,
    ReportItemDecision,
    ReportSignature,
    ReportSignatureEvent,
    ReportSignerProfile,
    ReportSigningPolicy,
    ReportVersion,
    ReportVersionEvent,
    User,
)
from app.services.antivirus import ScanStatus, get_scanner
from app.services.audit import record_event
from app.services.reports import independent as independent_validator
from app.services.reports import pdfa
from app.services.reports import render as rnd
from app.services.reports import signature as sig
from app.services.reports import snapshot as snap
from app.services.reports import templates as tpl
from app.services.storage import get_document_store, new_key

TEXT_FIELDS = ("executive_summary", "auditor_conclusion", "recommendations", "limitations_note")
ITEM_TYPES = {"finding": "findings", "vulnerability": "vulnerabilities", "evidence": "evidence"}


logger = logging.getLogger("cyberaudit.reports.signature")


def _err(code: str, http: int = status.HTTP_409_CONFLICT, **params: object) -> AppError:
    return AppError(code, http, None, **{k: str(v) for k, v in params.items()})


def lock_report(db: Session, report_id: uuid.UUID) -> None:
    """Serialise state changes of one report (released at commit / rollback)."""
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"),
        {"k": f"report:{report_id}"},
    )


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _event(
    db: Session,
    v: ReportVersion,
    kind: str,
    actor: uuid.UUID,
    *,
    from_status: VersionStatus | None = None,
    to_status: VersionStatus | None = None,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        ReportVersionEvent(
            version_id=v.id,
            organization_id=v.organization_id,
            kind=kind,
            from_status=from_status.value if from_status else None,
            to_status=to_status.value if to_status else None,
            actor_user_id=actor,
            note=note,
            details=details or {},
        )
    )


def _set_status(
    db: Session, v: ReportVersion, to: VersionStatus, actor: uuid.UUID, **kw: Any
) -> None:
    if to not in VERSION_TRANSITIONS[v.status]:
        raise _err("report.invalid_transition", current=v.status.value, target=to.value)
    before = v.status
    v.status = to
    v.status_changed_at = utcnow()
    _event(db, v, "status", actor, from_status=before, to_status=to, **kw)
    if to in (VersionStatus.REVIEWER_APPROVAL, VersionStatus.PUBLISHED):
        # Sprint 07: "approval required" / "report ready" notifications (notify only).
        from app.services.operations import hooks

        db.flush()
        hooks.report_status(db, v, actor)


set_status = _set_status


# --- reports and versions ---------------------------------------------------------------


def create_report(db: Session, audit: Audit, kind: ReportKind, actor: User) -> Report:
    report = Report(
        audit_id=audit.id,
        organization_id=audit.client_organization_id,
        provider_organization_id=audit.provider_organization_id,
        kind=kind,
        created_by_user_id=actor.id,
    )
    db.add(report)
    db.flush()
    return report


def latest_version(db: Session, report: Report) -> ReportVersion | None:
    return db.scalars(
        select(ReportVersion)
        .where(ReportVersion.report_id == report.id)
        .order_by(ReportVersion.number.desc())
        .limit(1)
    ).first()


def generate_version(
    db: Session,
    audit: Audit,
    report: Report,
    actor: User,
    *,
    language: ReportLanguage,
    sections: list[str] | None,
    reason: str | None,
) -> ReportVersion:
    if audit.status.value not in GENERATION_AUDIT_STATUSES:
        raise _err("report.audit_not_ready", status=audit.status.value)
    key, ver = tpl.CURRENT_TEMPLATE[report.kind]
    template = tpl.TEMPLATES[(key, ver)]
    try:
        chosen = tpl.resolve_sections(template, sections)
    except ValueError:
        raise _err("report.unknown_section", status.HTTP_422_UNPROCESSABLE_CONTENT) from None

    # Serialise generation per report: concurrent requests wait here, then see the
    # version created by the first one (UNIQUE(report_id, number) is the backstop).
    # A transaction-scoped advisory lock, because ``reports`` is append-only and the
    # runtime role has no UPDATE privilege on it (row locks need UPDATE).
    lock_report(db, report.id)
    previous = latest_version(db, report)
    if previous is not None:
        if previous.status in BLOCKING_STATUSES:
            raise _err("report.signature_in_progress")
        if previous.status in (VersionStatus.SIGNED, VersionStatus.PUBLISHED) and not reason:
            raise _err("report.correction_reason_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
        if previous.status not in KEPT_ON_REPLACE:
            target = (
                VersionStatus.INVALIDATED
                if previous.status in INVALIDATE_ON_REPLACE
                else VersionStatus.SUPERSEDED
            )
            _set_status(db, previous, target, actor.id, note="replaced by a new version")

    now = utcnow()
    data = snap.build_snapshot(db, audit, as_of=now)
    text = snap.canonical(data)
    v = ReportVersion(
        id=uuid.uuid4(),
        report_id=report.id,
        organization_id=report.organization_id,
        audit_id=audit.id,
        number=(previous.number + 1) if previous else 1,
        previous_version_id=previous.id if previous else None,
        reason=reason,
        template_key=template.key,
        template_version=template.version,
        language=language,
        sections=chosen,
        risk_model_version=(data.get("risk_model") or {}).get("version"),
        snapshot_schema=SNAPSHOT_SCHEMA,
        snapshot=text,
        snapshot_sha256=snap.sha256_text(text),
        dataset=snap.dataset_summary(data),
        generated_at=now,
        generated_by_user_id=actor.id,
        status=VersionStatus.DRAFT,
        status_changed_at=now,
        editor_user_ids=[],
    )
    if previous is not None:
        # The human text carries over as a starting point; whoever wrote it stays an
        # editor of the new version (and therefore cannot approve it).
        for f in TEXT_FIELDS:
            setattr(v, f, getattr(previous, f))
        if any(getattr(previous, f) for f in TEXT_FIELDS):
            v.editor_user_ids = list(previous.editor_user_ids)
    db.add(v)
    try:
        db.flush()
    except IntegrityError:
        raise _err("report.concurrent_generation") from None
    _event(
        db,
        v,
        "generated",
        actor.id,
        to_status=VersionStatus.DRAFT,
        note=reason,
        details={"snapshot_sha256": v.snapshot_sha256, "sections": chosen},
    )
    return v


def edit_version(
    db: Session, v: ReportVersion, actor: User, changes: dict[str, str | None]
) -> ReportVersion:
    if v.status not in EDITABLE_STATUSES:
        raise _err("report.not_editable", status=v.status.value)
    changed = []
    for f, value in changes.items():
        if f not in TEXT_FIELDS:
            continue
        if value is not None and len(value) > MAX_TEXT:
            raise _err("report.text_too_long", status.HTTP_422_UNPROCESSABLE_CONTENT)
        if getattr(v, f) != value:
            setattr(v, f, value)
            changed.append(f)
    if changed:
        if actor.id not in v.editor_user_ids:
            v.editor_user_ids = [*v.editor_user_ids, actor.id]
        # Field names only: report text never goes into history details or logs.
        _event(db, v, "edited", actor.id, details={"fields": changed})
    return v


# --- auditor decisions on items -----------------------------------------------------------


def snapshot_of(v: ReportVersion) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(v.snapshot)
    return data


def find_item(data: dict[str, Any], item_type: str, item_id: str) -> dict[str, Any] | None:
    key = ITEM_TYPES.get(item_type)
    if key is None:
        return None
    return next((i for i in data[key] if i["id"] == item_id), None)


def current_decisions(db: Session, v: ReportVersion) -> tpl.Decisions:
    """The latest decision per item (decisions are append-only; history is kept)."""
    rows = db.scalars(
        select(ReportItemDecision)
        .where(ReportItemDecision.version_id == v.id)
        .order_by(ReportItemDecision.decided_at, ReportItemDecision.id)
    ).all()
    names = _names(db, {r.decided_by_user_id for r in rows})
    out: tpl.Decisions = {}
    for r in rows:
        out[(r.item_type, str(r.item_id))] = {
            "decision": r.decision.value,
            "justification": r.justification,
            "source_status": r.source_status,
            "by": names.get(r.decided_by_user_id),
            "at": _iso(r.decided_at),
        }
    return out


def undecided_items(data: dict[str, Any], decisions: tpl.Decisions) -> list[tuple[str, str]]:
    """Unconfirmed items (DETECTED / NEEDS_REVIEW / POTENTIAL_MATCH / VERSION_AMBIGUOUS /
    unreviewed evidence, ...) that the auditor has not ruled on yet."""
    missing = []
    for item_type, key in ITEM_TYPES.items():
        for item in data[key]:
            if item["category"] == "unconfirmed" and (item_type, item["id"]) not in decisions:
                missing.append((item_type, item["id"]))
    return missing


def decide(
    db: Session,
    v: ReportVersion,
    actor: User,
    *,
    item_type: str,
    item_id: uuid.UUID,
    decision: ItemDecision,
    justification: str,
) -> ReportItemDecision:
    if v.status not in (VersionStatus.DRAFT, VersionStatus.AUDITOR_REVIEW):
        raise _err("report.decisions_closed", status=v.status.value)
    item = find_item(snapshot_of(v), item_type, str(item_id))
    if item is None:
        raise _err("report.item_not_in_snapshot", status.HTTP_404_NOT_FOUND)
    source_status = str(item["validation"] if item_type == "evidence" else item["status"])
    if decision == ItemDecision.CONFIRM and item["category"] != "confirmed":
        # DETECTED never becomes CONFIRMED here: confirmation is the source workflow's
        # (finding review, vulnerability decision, evidence review), then a new version.
        raise _err("report.confirm_requires_source_confirmation", source_status=source_status)
    row = ReportItemDecision(
        version_id=v.id,
        organization_id=v.organization_id,
        item_type=item_type,
        item_id=item_id,
        decision=decision,
        justification=justification,
        source_status=source_status,
        decided_by_user_id=actor.id,
    )
    db.add(row)
    db.flush()
    _event(
        db,
        v,
        "decision",
        actor.id,
        details={"item_type": item_type, "item_id": str(item_id), "decision": decision.value},
    )
    return row


# --- rendering ----------------------------------------------------------------------------


def _names(db: Session, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return dict(db.execute(select(User.id, User.full_name).where(User.id.in_(wanted))).all())


def version_meta(
    db: Session,
    report: Report,
    v: ReportVersion,
    *,
    final: bool,
    approver_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    approver_id = approver_id or v.approved_by_user_id
    names = _names(db, {v.generated_by_user_id, v.auditor_reviewed_by_user_id, approver_id})
    return {
        "report_id": str(report.id),
        "number": v.number,
        "version_id": str(v.id),
        "previous_version_id": str(v.previous_version_id) if v.previous_version_id else None,
        "reason": v.reason,
        # The final artifact is fixed at approval; later states (signed, published) are
        # recorded on the version, not written into the document.
        "status": "FINAL" if final else v.status.value,
        "template_key": v.template_key,
        "template_version": v.template_version,
        "risk_model_version": v.risk_model_version,
        "generated_at": _iso(v.generated_at),
        "snapshot_sha256": v.snapshot_sha256,
        "author": names.get(v.generated_by_user_id),
        "auditor_reviewer": names.get(v.auditor_reviewed_by_user_id)
        if v.auditor_reviewed_by_user_id
        else None,
        "approver": names.get(approver_id) if approver_id else None,
    }


def build_document(
    db: Session,
    report: Report,
    v: ReportVersion,
    *,
    final: bool,
    approver_id: uuid.UUID | None = None,
) -> tpl.Document:
    template = tpl.TEMPLATES[(v.template_key, v.template_version)]
    ctx = tpl.Context(
        snapshot=snapshot_of(v),
        meta=version_meta(db, report, v, final=final, approver_id=approver_id),
        texts={f: getattr(v, f) for f in TEXT_FIELDS},
        decisions=current_decisions(db, v),
        lang=v.language.value,
        final=final,
    )
    return tpl.build(template, ctx, list(v.sections))


@dataclass(frozen=True)
class Artifacts:
    html: bytes
    pdf: bytes


def render_document(doc: tpl.Document, profile: str | None, created: datetime | None) -> Artifacts:
    """HTML + PDF of a document. ``profile=None``: the Sprint 06 pipeline (plain PDF),
    kept for versions approved before Sprint 06.1; ``pdfa.PROFILE``: PDF/A-2b."""
    html = rnd.render_html(doc)
    if profile is None:
        return Artifacts(html=html, pdf=rnd.render_pdf(doc))
    if profile != pdfa.PROFILE or created is None:
        raise ValueError(f"unknown artifact profile {profile!r}")
    pdf = pdfa.to_pdfa(
        rnd.render_pdf(doc, profile), title=rnd.PDF_TITLE, lang=doc.lang, created=created
    )
    return Artifacts(html=html, pdf=pdf)


def render_final(db: Session, report: Report, v: ReportVersion) -> Artifacts:
    """Re-render the final artifacts of an approved version, with its own profile."""
    doc = build_document(db, report, v, final=True)
    return render_document(doc, v.artifact_profile, v.approved_at)


# --- transitions ---------------------------------------------------------------------------


def submit(db: Session, v: ReportVersion, actor: User) -> None:
    """DRAFT -> AUDITOR_REVIEW."""
    if v.status != VersionStatus.DRAFT:
        raise _err("report.invalid_transition", current=v.status.value, target="AUDITOR_REVIEW")
    v.submitted_by_user_id = actor.id
    _set_status(db, v, VersionStatus.AUDITOR_REVIEW, actor.id)


def complete_auditor_review(db: Session, v: ReportVersion, actor: User, note: str | None) -> None:
    """AUDITOR_REVIEW -> REVIEWER_APPROVAL: every unconfirmed item has a decision."""
    if v.status != VersionStatus.AUDITOR_REVIEW:
        raise _err("report.invalid_transition", current=v.status.value, target="REVIEWER_APPROVAL")
    missing = undecided_items(snapshot_of(v), current_decisions(db, v))
    if missing:
        raise _err("report.undecided_items", count=len(missing))
    v.auditor_reviewed_by_user_id = actor.id
    _set_status(db, v, VersionStatus.REVIEWER_APPROVAL, actor.id, note=note)


def return_to_draft(db: Session, v: ReportVersion, actor: User, note: str) -> None:
    """AUDITOR_REVIEW / REVIEWER_APPROVAL -> DRAFT (changes requested)."""
    if v.status not in (VersionStatus.AUDITOR_REVIEW, VersionStatus.REVIEWER_APPROVAL):
        raise _err("report.invalid_transition", current=v.status.value, target="DRAFT")
    v.submitted_by_user_id = None
    v.auditor_reviewed_by_user_id = None
    _set_status(db, v, VersionStatus.DRAFT, actor.id, note=note)


def four_eyes_conflict(db: Session, v: ReportVersion, approver: uuid.UUID) -> str | None:
    if approver == v.generated_by_user_id:
        return "author"
    if approver in v.editor_user_ids:
        return "editor"
    if approver in (v.submitted_by_user_id, v.auditor_reviewed_by_user_id):
        return "auditor_review"
    decided = db.scalar(
        select(func.count())
        .select_from(ReportItemDecision)
        .where(
            ReportItemDecision.version_id == v.id,
            ReportItemDecision.decided_by_user_id == approver,
        )
    )
    if decided:
        return "item_decisions"
    return None


def _sig_event(
    db: Session,
    row: ReportSignature,
    kind: str,
    *,
    actor: uuid.UUID | None = None,
    provider_event_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        ReportSignatureEvent(
            signature_id=row.id,
            organization_id=row.organization_id,
            provider=row.provider,
            kind=kind,
            provider_event_id=provider_event_id,
            actor_user_id=actor,
            details=details or {},
        )
    )


# Sprint 06.2: signing stages, in order. A stage never moves back (database guard).
STAGE_RANK = {"REQUESTED": 0, "PROVIDER_AUTHORIZATION": 1, "SIGNATURE_PROCESSING": 2}
PROVIDER_STAGE = {
    "PENDING": "PROVIDER_AUTHORIZATION",
    "AUTHORIZATION": "PROVIDER_AUTHORIZATION",
    "PROCESSING": "SIGNATURE_PROCESSING",
}
DEFAULT_POLICY = {"signer_rule": "ANY_REPORT_MANAGER", "require_signer_profile": False}


def _advance(row: ReportSignature, provider_state: str) -> None:
    stage = PROVIDER_STAGE.get(provider_state)
    if stage and STAGE_RANK[stage] > STAGE_RANK.get(row.stage, 0):
        row.stage = stage


def signing_policy(db: Session, provider_org_id: uuid.UUID) -> dict[str, Any]:
    row = db.get(ReportSigningPolicy, provider_org_id)
    if row is None:
        return dict(DEFAULT_POLICY, source="default")
    return {
        "signer_rule": row.signer_rule,
        "require_signer_profile": row.require_signer_profile,
        "source": "organization",
    }


def active_signer_profile(
    db: Session, provider_org_id: uuid.UUID, user_id: uuid.UUID, provider: str
) -> ReportSignerProfile | None:
    return db.scalar(
        select(ReportSignerProfile).where(
            ReportSignerProfile.organization_id == provider_org_id,
            ReportSignerProfile.user_id == user_id,
            ReportSignerProfile.provider == provider,
            ReportSignerProfile.revoked_at.is_(None),
        )
    )


def request_signature(
    db: Session,
    v: ReportVersion,
    actor: User,
    idempotency_key: str | None = None,
    document_sha256: str | None = None,
) -> ReportSignature:
    """APPROVED / SIGNATURE_FAILED -> SIGNATURE_PENDING; the request is created at stage
    REQUESTED.

    The requester is the signer: they confirm the exact document (``document_sha256``
    must be the hash of the approved PDF they were shown), the organisation's signing
    policy is applied (who may sign relative to the approver) and, for every provider
    except the test-only sandbox, they need an active signer profile, whose certificate
    identifier is compared with the signed document's certificate on completion.
    Approving and signing stay two separate acts, recorded separately.

    The caller commits, then calls ``initiate_signature`` (no provider call inside the
    database transaction). One pending request per version (unique index): a second,
    concurrent request fails. A repeated idempotency key returns the same request."""
    if idempotency_key:
        existing = db.scalar(
            select(ReportSignature).where(ReportSignature.idempotency_key == idempotency_key)
        )
        if existing is not None:
            if existing.version_id != v.id or existing.requested_by_user_id != actor.id:
                raise _err("report.idempotency_key_reused", status.HTTP_422_UNPROCESSABLE_CONTENT)
            return existing
    if v.status not in (VersionStatus.APPROVED, VersionStatus.SIGNATURE_FAILED):
        raise _err("report.invalid_transition", current=v.status.value, target="SIGNATURE_PENDING")
    assert v.artifact_pdf_sha256 is not None
    if document_sha256 != v.artifact_pdf_sha256:
        raise _err("report.document_not_confirmed", status.HTTP_422_UNPROCESSABLE_CONTENT)
    try:
        provider = sig.get_provider()
    except sig.SignatureUnavailableError:
        raise _err("report.signature_unavailable") from None
    if isinstance(provider, sig.OwnCertificateProvider) and not provider.anchors().roots:
        raise _err("report.trusted_lists_missing")
    report = db.get(Report, v.report_id)
    assert report is not None
    policy = signing_policy(db, report.provider_organization_id)
    rule = policy["signer_rule"]
    if (rule == "APPROVER" and actor.id != v.approved_by_user_id) or (
        rule == "NOT_APPROVER" and actor.id == v.approved_by_user_id
    ):
        raise _err("report.signer_policy", status.HTTP_403_FORBIDDEN, rule=rule)
    profile = active_signer_profile(db, report.provider_organization_id, actor.id, provider.name)
    if profile is None and (provider.name != "sandbox" or policy["require_signer_profile"]):
        raise _err("report.signer_profile_required", provider=provider.name)
    _set_status(
        db, v, VersionStatus.SIGNATURE_PENDING, actor.id, details={"provider": provider.name}
    )
    db.flush()
    row = ReportSignature(
        version_id=v.id,
        organization_id=v.organization_id,
        provider=provider.name,
        provider_version=provider.version,
        policy=provider.policy,
        status=SignatureStatus.PENDING,
        stage="REQUESTED",
        artifact_sha256=v.artifact_pdf_sha256,
        confirmed_document_sha256=document_sha256,
        signer_profile_id=profile.id if profile else None,
        signing_policy={k: val for k, val in policy.items()},
        qualified=False,
        legal_effect=provider.legal_effect,
        requested_by_user_id=actor.id,
        idempotency_key=idempotency_key or f"sig-{uuid.uuid4().hex}",
        certificate={},
        validation={},
        independent_validation={},
        attempts=0,
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        raise _err("report.signature_in_progress") from None
    _sig_event(
        db,
        row,
        "requested",
        actor=actor.id,
        details={
            "confirmed_document_sha256": document_sha256,
            "signer_profile": str(profile.id) if profile else None,
            "signer_rule": rule,
        },
    )
    return row


def initiate_signature(db: Session, row: ReportSignature) -> ReportSignature:
    """Send the request to the provider (after the request is committed). The PDF is
    read back from storage with the hash fixed at approval, so the provider receives
    exactly the confirmed document."""
    v = db.get(ReportVersion, row.version_id)
    assert v is not None and v.artifact_pdf_key is not None
    provider = sig.get_provider()
    pdf = get_document_store().get(
        v.organization_id, v.artifact_pdf_key, sha256=row.artifact_sha256
    )
    request = sig.SigningRequest(
        signature_id=str(row.id),
        idempotency_key=row.idempotency_key or str(row.id),
        document_sha256=row.artifact_sha256,
        document=pdf,
        version_ref=str(v.id),
    )
    try:
        result = provider.initiate(request)
    except Exception as exc:
        row = _relock(db, row)
        row.attempts += 1
        _sig_event(db, row, "initiate_failed", details={"error": type(exc).__name__})
        return complete_signature(db, row, None, error_code="provider_error")
    row = _relock(db, row)
    if row.status != SignatureStatus.PENDING:
        return row
    row.attempts += 1
    row.external_ref = result.external_ref
    row.request_ref = result.external_ref
    row.provider_status = result.provider_status
    row.last_checked_at = utcnow()
    _advance(row, result.provider_status)
    _sig_event(
        db,
        row,
        "initiated",
        details={"provider_status": result.provider_status, "stage": row.stage},
    )
    db.flush()
    if result.signed_document is not None:
        return complete_signature(db, row, result.signed_document)
    return row


def _relock(db: Session, row: ReportSignature) -> ReportSignature:
    db.refresh(row, with_for_update=True)
    return row


def refresh_signature(
    db: Session, row: ReportSignature, *, event_id: str | None = None
) -> ReportSignature:
    """After an authenticated callback or a poll: ask the provider, never the callback
    content, and complete when the provider reports a final state."""
    if row.provider == sig.OwnCertificateProvider.name:
        # Nobody to ask: either the signer still has to upload, or the check was interrupted.
        return finish_signed_copy(db, row)
    provider = sig.get_provider()
    if row.provider != provider.name or row.external_ref is None:
        raise _err("report.signature_provider_changed")
    state = provider.status(row.external_ref)
    row = _relock(db, row)
    if row.status != SignatureStatus.PENDING:
        return row
    row.provider_status = state.state
    row.last_checked_at = utcnow()
    _advance(row, state.state)
    _sig_event(
        db,
        row,
        "status",
        provider_event_id=event_id,
        details={"state": state.state, "stage": row.stage},
    )
    db.flush()
    if state.state == "COMPLETED":
        assert row.external_ref is not None
        return complete_signature(db, row, provider.fetch_signed(row.external_ref))
    if state.state == "CANCELLED":
        return complete_signature(db, row, None, error_code="cancelled_at_provider", cancel=True)
    if state.state in ("FAILED", "EXPIRED"):
        return complete_signature(db, row, None, error_code=state.error_code or state.state.lower())
    return row


def firm_of(db: Session, version_id: uuid.UUID) -> uuid.UUID | None:
    """The audit firm that writes the report of this version."""
    return db.scalar(
        select(Report.provider_organization_id)
        .join(ReportVersion, ReportVersion.report_id == Report.id)
        .where(ReportVersion.id == version_id)
    )


def poll_signature(db: Session, row: ReportSignature) -> str:
    """Ask the provider about a pending request (maintenance or callback). A provider
    outage or a refused credential never fails the request: it is recorded on the
    request, audited and logged (CRITICAL for credentials), and polled again later."""
    try:
        refresh_signature(db, row)
        return "refreshed"
    except AppError:
        raise
    except Exception as exc:  # the provider's client raised: outage, auth, protocol
        auth = isinstance(exc, sig.ProviderAuthError)
        kind = "provider_auth_error" if auth else "provider_unavailable"
        row = _relock(db, row)
        if row.status != SignatureStatus.PENDING:
            return "completed"
        row.last_checked_at = utcnow()
        _sig_event(db, row, kind, details={"error": type(exc).__name__})
        record_event(
            db,
            action="report.signature_provider_error",
            outcome="failure",
            organization_id=firm_of(db, row.version_id),
            target_type="report_signature",
            target_id=row.id,
            details={"kind": kind, "error": type(exc).__name__, "provider": row.provider},
        )
        db.flush()
        (logger.critical if auth else logger.error)(
            "signature provider %s: %s for request %s (%s)",
            row.provider,
            kind,
            row.id,
            type(exc).__name__,
        )
        return kind


def signature_maintenance(db: Session, *, now: datetime | None = None) -> dict[str, int]:
    """Poll pending remote requests not checked recently; expire those older than the
    timeout (the provider is asked to cancel; the version becomes SIGNATURE_FAILED and
    can be signed again)."""
    settings = get_settings()
    now = now or utcnow()
    poll_before = now - timedelta(minutes=settings.report_signature_poll_minutes)
    expire_before = now - timedelta(hours=settings.report_signature_pending_timeout_hours)
    out = {"polled": 0, "expired": 0, "provider_errors": 0}
    rows = db.scalars(
        select(ReportSignature)
        .where(
            ReportSignature.status == SignatureStatus.PENDING,
            ReportSignature.provider != "sandbox",
        )
        .order_by(ReportSignature.requested_at)
        .limit(200)
    ).all()
    for row in rows:
        lock_report(db, db.get(ReportVersion, row.version_id).report_id)  # type: ignore[union-attr]
        if row.requested_at < expire_before:
            if row.external_ref:
                # Expired locally whatever the provider answers.
                with contextlib.suppress(Exception):
                    sig.get_provider().cancel(row.external_ref)
            complete_signature(db, row, None, error_code="expired_pending")
            out["expired"] += 1
        elif row.last_checked_at is None or row.last_checked_at < poll_before:
            result = poll_signature(db, row)
            out["polled"] += 1
            out["provider_errors"] += result.startswith("provider_")
        db.commit()
    return out


def cancel_signature(db: Session, row: ReportSignature, actor: User) -> ReportSignature:
    """Withdraw a pending request (the requester or a report manager). The provider is
    asked to cancel; whatever it answers, the request ends CANCELLED and the version
    returns to SIGNATURE_FAILED, from which a new request can be made."""
    if row.status != SignatureStatus.PENDING:
        raise _err("report.signature_not_pending")
    if signed_copy(db, row) is not None:
        raise _err("report.signed_copy_in_check")
    error = None
    if row.external_ref:
        try:
            sig.get_provider().cancel(row.external_ref)
        except Exception as exc:  # recorded; the local request is cancelled anyway
            error = type(exc).__name__
    row = _relock(db, row)
    _sig_event(db, row, "cancel_requested", actor=actor.id, details={"provider_error": error})
    db.flush()
    return complete_signature(
        db, row, None, error_code="cancelled", cancel=True, cancelled_by=actor.id
    )


# --- the signer's own certificate: the signed copy is uploaded ---------------------------------


def signed_copy(db: Session, row: ReportSignature) -> tuple[str, str] | None:
    """Where the uploaded signed copy of a pending request is stored, with its hash."""
    if row.provider != sig.OwnCertificateProvider.name:
        return None
    details = db.scalar(
        select(ReportSignatureEvent.details).where(
            ReportSignatureEvent.signature_id == row.id, ReportSignatureEvent.kind == "uploaded"
        )
    )
    return (details["key"], details["sha256"]) if details else None


def add_signed_copy(
    db: Session, v: ReportVersion, row: ReportSignature, actor: User, data: bytes
) -> None:
    """Keep what the signer uploaded. A file that cannot be the signed report is refused here
    and the request stays open; the certificate is judged afterwards by
    ``finish_signed_copy``, with the same checks as for any other provider."""
    if row.requested_by_user_id != actor.id:
        raise _err("report.signed_copy_other_person", status.HTTP_403_FORBIDDEN)
    if row.status != SignatureStatus.PENDING:
        raise _err("report.signature_not_pending")
    if signed_copy(db, row) is not None:
        raise _err("report.signed_copy_in_check")
    assert v.artifact_pdf_key is not None
    store = get_document_store()
    original = store.get(v.organization_id, v.artifact_pdf_key, sha256=row.artifact_sha256)
    reason = sig.refusal(original, data)
    if reason is not None:
        raise _err(f"report.signed_copy_{reason}", status.HTTP_422_UNPROCESSABLE_CONTENT)
    scan = get_scanner().scan(data)
    if scan.status == ScanStatus.INFECTED:
        raise _err("report.signed_copy_infected", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if scan.status != ScanStatus.CLEAN:
        raise _err("report.signed_copy_not_scanned", status.HTTP_503_SERVICE_UNAVAILABLE)
    digest = rnd.sha256_bytes(data)
    key = new_key(v.organization_id, "reports", str(v.report_id), str(v.id), "signed")
    store.put(v.organization_id, key, data)
    row.attempts += 1
    row.provider_status = "PROCESSING"
    row.last_checked_at = utcnow()
    _advance(row, "PROCESSING")
    _sig_event(db, row, "uploaded", actor=actor.id, details={"key": key, "sha256": digest})
    db.flush()


def dispatch_signed_copy(db: Session, signature_id: uuid.UUID) -> None:
    """After the upload is committed: checked by a worker (the validator can need minutes),
    or right away in development and tests. A lost message is found by the maintenance."""
    if get_settings().report_render_mode == "inline":
        row = db.get(ReportSignature, signature_id)
        assert row is not None
        finish_signed_copy(db, row)
        db.commit()
        return
    from app.worker import check_signed_copy

    check_signed_copy.apply_async(args=[str(signature_id)])


def finish_signed_copy(db: Session, row: ReportSignature) -> ReportSignature:
    """Judge the uploaded copy and end the request. Does nothing while there is none."""
    v = db.get(ReportVersion, row.version_id)
    assert v is not None
    lock_report(db, v.report_id)
    row = _relock(db, row)
    stored = signed_copy(db, row)
    if row.status != SignatureStatus.PENDING or stored is None:
        return row
    data = get_document_store().get(v.organization_id, stored[0], sha256=stored[1])
    row = complete_signature(db, row, data, stored=stored)
    if row.status == SignatureStatus.PENDING:
        return row
    record_event(
        db,
        action="report.signature",
        outcome="success" if row.status == SignatureStatus.SIGNED else "failure",
        actor_user_id=row.requested_by_user_id,
        organization_id=firm_of(db, row.version_id),
        target_type="report_version",
        target_id=row.version_id,
        details={
            "audit_id": str(v.audit_id),
            "provider": row.provider,
            "status": row.status.value,
            "qualified": row.qualified,
            "reason": row.error_code,
        },
    )
    db.flush()
    return row


def _store_independent_reports(
    v: ReportVersion, reports: dict[str, bytes]
) -> dict[str, dict[str, str]]:
    store = get_document_store()
    out: dict[str, dict[str, str]] = {}
    for name, data in reports.items():
        key = new_key(
            v.organization_id,
            "reports",
            str(v.report_id),
            str(v.id),
            "dss",
            uuid.uuid4().hex,
            name.replace(".", "_"),
        )
        store.put(v.organization_id, key, data)
        out[name] = {"key": key, "sha256": rnd.sha256_bytes(data)}
    return out


def complete_signature(
    db: Session,
    row: ReportSignature,
    signed_document: bytes | None,
    *,
    error_code: str | None = None,
    cancel: bool = False,
    cancelled_by: uuid.UUID | None = None,
    stored: tuple[str, str] | None = None,
) -> ReportSignature:
    """Validate the signed document independently, store it, complete the request and
    move the version to SIGNED or SIGNATURE_FAILED.

    A signed document is accepted only if (1) the platform's own validation passes
    (original bytes preserved, whole-file coverage, chain, revocation, timestamp),
    (2) the signing certificate's identifier matches the requester's signer profile and
    (3) for every provider except the sandbox, the independent DSS validation of
    exactly these bytes says TOTAL_PASSED. Qualified needs both validations to say so.
    ``stored``: the document is already kept under this key, with this hash. A copy signed
    with the signer's own certificate is accepted only if qualified: anything else could
    never be published, and the request would have to be repeated.
    """
    v = db.scalar(select(ReportVersion).where(ReportVersion.id == row.version_id).with_for_update())
    assert v is not None and v.artifact_pdf_key is not None
    if row.status != SignatureStatus.PENDING or v.status != VersionStatus.SIGNATURE_PENDING:
        return row
    validation: dict[str, Any] = {"result": "FAILED", "error": error_code or "no_document"}
    independent: dict[str, Any] = {}
    store = get_document_store()
    # Ended without a check (expired): the uploaded file stays named by its request.
    stored = stored or signed_copy(db, row)
    judged_at: datetime | None = None
    if signed_document is not None:
        original = store.get(v.organization_id, v.artifact_pdf_key, sha256=row.artifact_sha256)
        provider = sig.get_provider()
        try:
            validation = provider.validate(original, signed_document)
        except Exception as exc:
            validation = {"result": "FAILED", "error": f"validation_error:{type(exc).__name__}"}
        if stored is None:
            digest = rnd.sha256_bytes(signed_document)
            key = new_key(v.organization_id, "reports", str(v.report_id), str(v.id), "signed")
            store.put(v.organization_id, key, signed_document)
            store.get(v.organization_id, key, sha256=digest)
            stored = (key, digest)
        if validation.get("result") == "PASSED" and row.signer_profile_id is not None:
            profile = db.get(ReportSignerProfile, row.signer_profile_id)
            found = (validation.get("signer") or {}).get("identifier_sha256")
            if profile is None or row.provider == "sandbox":
                validation["signer_profile_match"] = "NOT_APPLICABLE"
            elif found != profile.identifier_sha256:
                validation = dict(validation, result="FAILED", error="signer_mismatch")
                validation["signer_profile_match"] = False
            else:
                validation["signer_profile_match"] = True
        if validation.get("result") == "PASSED" and row.provider != "sandbox":
            independent, reports = independent_validator.validate(signed_document)
            if (
                row.provider == sig.OwnCertificateProvider.name
                and independent.get("subindication") == "VALIDATOR_UNAVAILABLE"
            ):
                # Not the signer's fault: tried again by the maintenance until it expires.
                row.last_checked_at = utcnow()
                _sig_event(db, row, "check_postponed", details={"error": independent.get("error")})
                logger.error("signed copy %s not checked: validator unavailable", row.id)
                return row
            independent["stored_reports"] = _store_independent_reports(v, reports)
            judged_at = utcnow()
            if independent.get("indication") != "TOTAL_PASSED":
                validation = dict(
                    validation,
                    result="FAILED",
                    error=f"independent_validation:{independent.get('indication')}",
                )
            elif row.provider == sig.OwnCertificateProvider.name and not (
                validation.get("qualified") is True and independent.get("qualification") == "QESig"
            ):
                validation = dict(validation, result="FAILED", error="not_qualified")
    now = utcnow()
    if stored is not None:
        row.signed_document_key, row.signed_document_sha256 = stored
    row.independent_validated_at = judged_at
    row.completed_at = now
    row.validation = validation
    row.independent_validation = independent
    if validation.get("result") == "PASSED":
        row.validated_at = now
        row.status = SignatureStatus.SIGNED
        row.stage = "SIGNED"
        row.qualified = validation.get("qualified") is True and (
            row.provider == "sandbox" or independent.get("qualification") == "QESig"
        )
        assert signed_document is not None
        if row.provider == "sandbox":
            provider_cert = sig.get_provider()
            row.certificate = getattr(provider_cert, "certificate", {})
            row.signature_algorithm = "Ed25519"
            row.signature = str(json.loads(signed_document).get("signature"))
        else:
            row.certificate = dict(validation.get("signer") or {})
            row.signature_algorithm = "PAdES"
            # The signature itself is inside the stored signed PDF; this is its reference.
            row.signature = f"pades-sha256:{row.signed_document_sha256}"
        db.flush()
        _sig_event(
            db,
            row,
            "validated",
            details={
                "result": "PASSED",
                "qualified": row.qualified,
                "independent": independent.get("indication", "NOT_APPLICABLE"),
            },
        )
        _set_status(
            db,
            v,
            VersionStatus.SIGNED,
            row.requested_by_user_id,
            details={"signature_id": str(row.id), "qualified": row.qualified},
        )
    else:
        row.status = SignatureStatus.FAILED
        row.stage = "CANCELLED" if cancel else "FAILED"
        row.cancelled_by_user_id = cancelled_by
        row.error_code = str(validation.get("error") or error_code or "validation_failed")[:80]
        db.flush()
        _sig_event(
            db,
            row,
            "cancelled" if cancel else "validated",
            actor=cancelled_by,
            details={
                "result": "FAILED",
                "error": row.error_code,
                "independent": independent.get("indication"),
            },
        )
        _set_status(
            db,
            v,
            VersionStatus.SIGNATURE_FAILED,
            cancelled_by or row.requested_by_user_id,
            details={"error": row.error_code},
        )
    return row


def signed_row(db: Session, v: ReportVersion) -> ReportSignature | None:
    return db.scalars(
        select(ReportSignature)
        .where(ReportSignature.version_id == v.id, ReportSignature.status == SignatureStatus.SIGNED)
        .order_by(ReportSignature.requested_at.desc())
    ).first()


def revalidate(db: Session, v: ReportVersion, row: ReportSignature) -> dict[str, Any]:
    """Validate the stored signed document again (before publication, on verify)."""
    if row.signed_document_key is None or v.artifact_pdf_key is None:
        return {"result": "FAILED", "error": "no_signed_document"}
    store = get_document_store()
    try:
        original = store.get(v.organization_id, v.artifact_pdf_key, sha256=v.artifact_pdf_sha256)
        signed = store.get(
            v.organization_id, row.signed_document_key, sha256=row.signed_document_sha256
        )
        provider = sig.get_provider()
    except Exception as exc:
        return {"result": "FAILED", "error": type(exc).__name__}
    if provider.name != row.provider:
        return {"result": "FAILED", "error": "provider_unavailable"}
    return provider.validate(original, signed)


def publish(db: Session, v: ReportVersion, actor: User) -> None:
    """SIGNED -> PUBLISHED, only with the signature the publication policy requires: the
    stored signed PDF is read back (hash checked) and validated again by the platform;
    for a real provider the stored independent validation must be TOTAL_PASSED / QESig
    for exactly that document."""
    if v.status != VersionStatus.SIGNED:
        raise _err("report.invalid_transition", current=v.status.value, target="PUBLISHED")
    row = signed_row(db, v)
    if row is None:
        raise _err("report.publication_policy")
    check = revalidate(db, v, row)
    if not sig.publication_allowed(
        row.provider,
        check,
        row.qualified,
        row.independent_validation,
        row.signed_document_sha256,
    ):
        raise _err("report.publication_policy", provider=row.provider)
    v.published_by_user_id = actor.id
    v.published_at = utcnow()
    _set_status(
        db,
        v,
        VersionStatus.PUBLISHED,
        actor.id,
        details={"signature_id": str(row.id), "revalidated": check.get("result")},
    )
    _tell_the_client(db, v)


def _tell_the_client(db: Session, v: ReportVersion) -> None:
    """Sprint 17: the non-compliances of a completed audit enter the client's list of
    problems to fix with the report that shows them, in the same transaction."""
    from app.services.fixes import following

    report, audit = db.get(Report, v.report_id), db.get(Audit, v.audit_id)
    if report is not None and audit is not None and report.kind == ReportKind.COMPLIANCE:
        following.on_report_published(db, audit, v.id)


# --- verification ----------------------------------------------------------------------------


def verify(db: Session, report: Report, v: ReportVersion) -> dict[str, Any]:
    """Recompute everything that can be recomputed and compare with what is stored."""
    out: dict[str, Any] = {
        "snapshot_hash_ok": snap.sha256_text(v.snapshot) == v.snapshot_sha256,
        "final": v.status in FINAL_STATUSES,
        "artifacts_stored_ok": None,
        "reproducible": None,
        "signature_ok": None,
        "artifact_profile": v.artifact_profile,
        "pdfa_status": (v.artifact_validation or {}).get("status"),
    }
    if v.artifact_pdf_key is None or v.artifact_html_key is None:
        return out
    store = get_document_store()
    try:
        store.get(v.organization_id, v.artifact_pdf_key, sha256=v.artifact_pdf_sha256)
        store.get(v.organization_id, v.artifact_html_key, sha256=v.artifact_html_sha256)
        out["artifacts_stored_ok"] = True
    except Exception:
        out["artifacts_stored_ok"] = False
    art = render_final(db, report, v)
    out["reproducible"] = (
        rnd.sha256_bytes(art.pdf) == v.artifact_pdf_sha256
        and rnd.sha256_bytes(art.html) == v.artifact_html_sha256
    )
    row = signed_row(db, v)
    if row is not None:
        if row.signed_document_key is None:
            out["signature_ok"] = None  # Sprint 06 sandbox signature (hash only, not kept)
        else:
            out["signature_ok"] = (
                row.artifact_sha256 == v.artifact_pdf_sha256
                and revalidate(db, v, row).get("result") == "PASSED"
            )
    return out
