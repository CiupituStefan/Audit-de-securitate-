"""Asynchronous report rendering (Sprint 06.1, R29).

A render job renders one report version, from its snapshot, outside the API request:

* ``approval``: the final HTML and PDF/A of a version waiting for approval. The
  approver's request creates the job; the version stays REVIEWER_APPROVAL until the
  worker has rendered, validated (PDF/A) and stored the artifacts, verified their
  hashes by reading them back, and re-checked the workflow (version still waiting for
  approval, same snapshot, audit still in review, four-eyes still satisfied). Only then
  does it write the approval, with the approver of the request, in one transaction with
  the job's completion. The database refuses an approval without such a job.
* ``draft``: a DRAFT-marked preview (PDF or HTML), stored privately for
  ``CA_REPORT_DRAFT_TTL_MINUTES`` and then purged.

States: QUEUED -> RUNNING -> COMPLETED / FAILED / CANCELLED; RUNNING -> QUEUED is a
retry (timeout, lost worker, validator unavailable) while attempts remain.

Safeguards:

* idempotency: ``(requester, idempotency key)`` is unique; repeating a request returns
  the same job. At most one active job per version, kind and format (unique index);
* concurrency: limits on active jobs per organisation and in total, checked under an
  advisory lock (``report.render_busy`` otherwise);
* isolation: rendering runs in a child process without database access or credentials,
  with memory / CPU / file-size limits and a wall-clock timeout
  (``render_child.py``); cancellation kills it;
* a worker claims a job with ``SELECT ... FOR UPDATE`` and only if it is QUEUED, so a
  duplicated queue message cannot render twice; a lease detects lost workers;
* the worker never modifies a version that is no longer waiting for approval (the
  database guard refuses it as well), and never touches report content.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import status
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import AppError
from app.core.reports import (
    ACTIVE_RENDER_STATUSES,
    APPROVAL_AUDIT_STATUSES,
    ARTIFACT_PROFILE,
    RENDER_JOB_TRANSITIONS,
    RenderJobKind,
    RenderJobStatus,
    VersionStatus,
)
from app.db.base import utcnow
from app.models import Audit, Report, ReportRenderJob, ReportRenderJobEvent, ReportVersion, User
from app.services import contestations
from app.services.audit import record_event
from app.services.reports import pdfa
from app.services.reports import render as rnd
from app.services.reports import templates as tpl
from app.services.reports import workflow as wf
from app.services.storage import StorageError, get_document_store, new_key

logger = logging.getLogger("cyberaudit.reports.jobs")

MAX_KEY = 100


class RenderTimeoutError(Exception):
    pass


class RenderCancelledError(Exception):
    pass


class RenderFailedError(Exception):
    def __init__(self, code: str, retry: bool, validation: dict[str, Any] | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.retry = retry
        self.validation = validation


def _err(code: str, http: int = status.HTTP_409_CONFLICT, **params: object) -> AppError:
    return AppError(code, http, None, **{k: str(v) for k, v in params.items()})


def _event(
    db: Session,
    job: ReportRenderJob,
    kind: str,
    *,
    actor: uuid.UUID | None = None,
    from_status: RenderJobStatus | None = None,
    to_status: RenderJobStatus | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        ReportRenderJobEvent(
            job_id=job.id,
            organization_id=job.organization_id,
            kind=kind,
            from_status=from_status.value if from_status else None,
            to_status=to_status.value if to_status else None,
            actor_user_id=actor,
            details=details or {},
        )
    )


def _move(
    db: Session,
    job: ReportRenderJob,
    to: RenderJobStatus,
    *,
    actor: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    if to not in RENDER_JOB_TRANSITIONS[job.status]:
        raise _err("report.render_invalid_transition", current=job.status.value, target=to.value)
    before = job.status
    job.status = to
    if to in (RenderJobStatus.COMPLETED, RenderJobStatus.FAILED, RenderJobStatus.CANCELLED):
        job.finished_at = utcnow()
        job.lease_expires_at = None
    _event(db, job, "status", actor=actor, from_status=before, to_status=to, details=details)


def _lock(db: Session, name: str) -> None:
    db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": name})


def _check_key(key: str) -> str:
    key = key.strip()
    if not 8 <= len(key) <= MAX_KEY or not all(c.isalnum() or c in "-_.:" for c in key):
        raise _err("report.idempotency_key_invalid", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return key


# --- requests (API) ------------------------------------------------------------------------


def _existing(db: Session, actor: User, key: str, v: ReportVersion) -> ReportRenderJob | None:
    job = db.scalar(
        select(ReportRenderJob).where(
            ReportRenderJob.requested_by_user_id == actor.id,
            ReportRenderJob.idempotency_key == key,
        )
    )
    if job is not None and job.version_id != v.id:
        raise _err("report.idempotency_key_reused", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return job


def _enforce_limits(db: Session, organization_id: uuid.UUID) -> None:
    settings = get_settings()
    _lock(db, "report-render:limits")
    active = ReportRenderJob.status.in_(list(ACTIVE_RENDER_STATUSES))
    total = db.scalar(select(func.count()).select_from(ReportRenderJob).where(active)) or 0
    org = (
        db.scalar(
            select(func.count())
            .select_from(ReportRenderJob)
            .where(active, ReportRenderJob.organization_id == organization_id)
        )
        or 0
    )
    if org >= settings.report_render_max_active_per_org or (
        total >= settings.report_render_max_active_total
    ):
        raise _err("report.render_busy", status.HTTP_429_TOO_MANY_REQUESTS)


def _active(db: Session, v: ReportVersion, kind: str, fmt: str) -> ReportRenderJob | None:
    return db.scalar(
        select(ReportRenderJob).where(
            ReportRenderJob.version_id == v.id,
            ReportRenderJob.kind == kind,
            ReportRenderJob.output_format == fmt,
            ReportRenderJob.status.in_(list(ACTIVE_RENDER_STATUSES)),
        )
    )


def _new_job(
    db: Session,
    report: Report,
    v: ReportVersion,
    actor: User,
    *,
    kind: RenderJobKind,
    fmt: str,
    key: str,
    note: str | None,
) -> ReportRenderJob:
    settings = get_settings()
    _enforce_limits(db, v.organization_id)
    job = ReportRenderJob(
        organization_id=v.organization_id,
        report_id=report.id,
        version_id=v.id,
        snapshot_sha256=v.snapshot_sha256,
        kind=kind.value,
        output_format=fmt,
        status=RenderJobStatus.QUEUED,
        idempotency_key=key,
        note=note,
        requested_by_user_id=actor.id,
        requested_at=utcnow(),
        attempts=0,
        max_attempts=settings.report_render_max_attempts,
        timeout_seconds=settings.report_render_timeout_seconds,
    )
    db.add(job)
    db.flush()
    _event(db, job, "requested", actor=actor.id, details={"kind": job.kind, "format": fmt})
    job.created_now = True  # type: ignore[attr-defined]
    return job


def created_now(job: ReportRenderJob) -> bool:
    """Whether this request created the job (only then is it dispatched)."""
    return bool(getattr(job, "created_now", False))


def request_approval(
    db: Session,
    audit: Audit,
    report: Report,
    v: ReportVersion,
    actor: User,
    note: str | None,
    idempotency_key: str | None,
) -> ReportRenderJob:
    """REVIEWER_APPROVAL: queue the rendering of the final artifacts for this approver.

    The caller holds the report lock (``wf.lock_report``) and the version row lock."""
    key = _check_key(idempotency_key or f"approve-{v.id}-{actor.id}")
    existing = _existing(db, actor, key, v)
    if existing is not None:
        return existing
    if v.status != VersionStatus.REVIEWER_APPROVAL:
        raise _err("report.invalid_transition", current=v.status.value, target="APPROVED")
    if audit.status.value not in APPROVAL_AUDIT_STATUSES:
        raise _err("report.audit_not_in_review", status=audit.status.value)
    conflict = wf.four_eyes_conflict(db, v, actor.id)
    if conflict:
        raise _err("report.four_eyes", status.HTTP_403_FORBIDDEN, role=conflict)
    blocker = contestations.approval_blocker(db, v)
    if blocker:
        raise _err(f"report.{blocker}")
    active = _active(db, v, RenderJobKind.APPROVAL.value, "both")
    if active is not None:
        if active.requested_by_user_id == actor.id:
            return active
        raise _err("report.approval_in_progress")
    return _new_job(
        db, report, v, actor, kind=RenderJobKind.APPROVAL, fmt="both", key=key, note=note
    )


def request_draft(
    db: Session,
    report: Report,
    v: ReportVersion,
    actor: User,
    fmt: str,
    idempotency_key: str | None,
) -> ReportRenderJob:
    if fmt not in ("pdf", "html"):
        raise _err("report.render_format", status.HTTP_422_UNPROCESSABLE_CONTENT)
    key = _check_key(idempotency_key or f"draft-{uuid.uuid4().hex}")
    # Serialise requests for one report (R28): two concurrent requests would otherwise
    # both see no active job and collide on the unique index (an error, not a retry).
    wf.lock_report(db, report.id)
    db.refresh(v)  # the status as it is now, under the lock
    existing = _existing(db, actor, key, v)
    if existing is not None:
        return existing
    if v.status not in (
        VersionStatus.DRAFT,
        VersionStatus.AUDITOR_REVIEW,
        VersionStatus.REVIEWER_APPROVAL,
    ):
        raise _err("report.draft_render_not_allowed", current=v.status.value)
    active = _active(db, v, RenderJobKind.DRAFT.value, fmt)
    if active is not None:
        return active
    return _new_job(db, report, v, actor, kind=RenderJobKind.DRAFT, fmt=fmt, key=key, note=None)


def cancel(db: Session, job: ReportRenderJob, actor: User) -> None:
    """QUEUED: cancelled at once. RUNNING: marked; the worker stops before storing."""
    db.refresh(job, with_for_update=True)
    if job.status == RenderJobStatus.QUEUED:
        job.cancel_requested_at = utcnow()
        job.cancel_requested_by_user_id = actor.id
        _move(db, job, RenderJobStatus.CANCELLED, actor=actor.id)
    elif job.status == RenderJobStatus.RUNNING:
        if job.cancel_requested_at is None:
            job.cancel_requested_at = utcnow()
            job.cancel_requested_by_user_id = actor.id
            _event(db, job, "cancel_requested", actor=actor.id)
    else:
        raise _err("report.render_finished", current=job.status.value)


def dispatch(job_id: uuid.UUID, db: Session | None = None, *, countdown: int = 0) -> None:
    """After the request is committed: inline mode runs the job now (development and
    tests), worker mode queues it."""
    if get_settings().report_render_mode == "inline":
        run_job(job_id, db=db)
        return
    from app.worker import render_report_job

    render_report_job.apply_async(args=[str(job_id)], countdown=countdown)


# --- execution (worker) --------------------------------------------------------------------


@dataclass(frozen=True)
class _Plan:
    document: dict[str, Any]
    profile: str | None
    created: datetime | None
    lang: str


def _plan(db: Session, job: ReportRenderJob) -> _Plan:
    report = db.get(Report, job.report_id)
    v = db.get(ReportVersion, job.version_id)
    assert report is not None and v is not None
    if v.snapshot_sha256 != job.snapshot_sha256 or v.organization_id != job.organization_id:
        raise RenderFailedError("snapshot_mismatch", retry=False)
    if job.kind == RenderJobKind.APPROVAL.value:
        if v.status != VersionStatus.REVIEWER_APPROVAL:
            raise RenderFailedError("version_changed", retry=False)
        doc = wf.build_document(db, report, v, final=True, approver_id=job.requested_by_user_id)
        return _Plan(asdict(doc), ARTIFACT_PROFILE, job.requested_at, doc.lang)
    doc = wf.build_document(db, report, v, final=False)
    return _Plan(asdict(doc), None, None, doc.lang)


def render_isolated(
    plan: _Plan,
    *,
    timeout: int,
    cancelled: Callable[[], bool] = lambda: False,
) -> wf.Artifacts:
    """Render in a child process with resource limits (or in this process for tests)."""
    settings = get_settings()
    if settings.report_render_isolation == "in_process":
        doc = tpl.Document(**plan.document)
        return wf.render_document(doc, plan.profile, plan.created)
    with tempfile.TemporaryDirectory(prefix="ca-render-") as tmp:
        work = Path(tmp)
        payload = {
            "document": plan.document,
            "profile": plan.profile,
            "created": plan.created.isoformat() if plan.created else None,
        }
        (work / "document.json").write_text(json.dumps(payload), encoding="utf-8")
        env = {
            k: v
            for k, v in os.environ.items()
            if k in ("PATH", "LANG", "LC_ALL", "PYTHONPATH", "HOME", "TZ") or k == "CA_ENVIRONMENT"
        }
        env["CA_ENVIRONMENT"] = settings.environment
        proc = subprocess.Popen(  # noqa: S603 (fixed interpreter and module, no shell)
            [
                sys.executable,
                "-m",
                "app.services.reports.render_child",
                str(work),
                str(settings.report_render_memory_mb),
                str(settings.report_render_cpu_seconds),
            ],
            cwd=str(Path(__file__).resolve().parents[3]),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        next_check = time.monotonic() + 1.0
        try:
            while True:
                try:
                    proc.wait(timeout=0.2)
                    break
                except subprocess.TimeoutExpired:
                    pass
                now = time.monotonic()
                if now > deadline:
                    raise RenderTimeoutError
                if now > next_check:
                    next_check = now + 1.0
                    if cancelled():
                        raise RenderCancelledError
        except BaseException:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise
        if proc.returncode != 0:
            err = (proc.stderr.read() if proc.stderr else b"")[-400:].decode("utf-8", "replace")
            logger.warning("render child exited with %s: %s", proc.returncode, err)
            raise RenderFailedError(f"render_exit_{proc.returncode}", retry=True)
        # A short render can finish before the first periodic check: a cancellation
        # requested meanwhile still wins, and the output is discarded.
        if cancelled():
            raise RenderCancelledError
        return wf.Artifacts(
            html=(work / "report.html").read_bytes(), pdf=(work / "report.pdf").read_bytes()
        )


def _claim(db: Session, job_id: uuid.UUID, worker_ref: str) -> ReportRenderJob | None:
    job = db.scalar(select(ReportRenderJob).where(ReportRenderJob.id == job_id).with_for_update())
    if job is None or job.status != RenderJobStatus.QUEUED:
        db.rollback()
        return None
    if job.cancel_requested_at is not None:
        _move(db, job, RenderJobStatus.CANCELLED)
        db.commit()
        return None
    if job.attempts >= job.max_attempts:
        job.error_code = "attempts_exhausted"
        _move(db, job, RenderJobStatus.FAILED)
        db.commit()
        return None
    job.attempts += 1
    job.started_at = utcnow()
    job.lease_expires_at = job.started_at + timedelta(seconds=job.timeout_seconds + 60)
    job.worker_ref = worker_ref[:120]
    _move(db, job, RenderJobStatus.RUNNING, details={"attempt": job.attempts})
    db.commit()
    return job


def _store(job: ReportRenderJob, art: wf.Artifacts) -> dict[str, Any]:
    """Store privately under the organisation prefix and verify by reading back."""
    store = get_document_store()
    org = job.organization_id
    out: dict[str, Any] = {}
    parts = (str(job.report_id), str(job.version_id), "render", str(job.id))
    wanted = ("html", "pdf") if job.output_format == "both" else (job.output_format,)
    for fmt in wanted:
        data = art.pdf if fmt == "pdf" else art.html
        digest = rnd.sha256_bytes(data)
        key = new_key(org, "reports", *parts)
        store.put(org, key, data)
        store.get(org, key, sha256=digest)  # hash verification after generation
        out[fmt] = (key, digest, len(data))
    return out


def _discard(job: ReportRenderJob, stored: dict[str, Any]) -> None:
    store = get_document_store()
    for key, _digest, _size in stored.values():
        try:
            store.delete(job.organization_id, key, retain_until=None, now=utcnow())
        except StorageError:
            logger.warning("could not delete render output %s", key)


def _is_cancelled(job_id: uuid.UUID, db: Session | None) -> Callable[[], bool]:
    def check() -> bool:
        if db is not None:  # inline mode: same session, no concurrent canceller
            return False
        from app.db.session import get_sessionmaker

        with get_sessionmaker()() as s:
            value = s.scalar(
                select(ReportRenderJob.cancel_requested_at).where(ReportRenderJob.id == job_id)
            )
            return value is not None

    return check


def run_job(job_id: uuid.UUID, *, db: Session | None = None, worker_ref: str = "") -> str:
    """Execute one job. Returns its final (or current) status."""
    if db is not None:
        return _run(db, job_id, db_inline=True, worker_ref=worker_ref or "inline")
    from app.db.session import get_sessionmaker

    with get_sessionmaker()() as session:
        return _run(session, job_id, db_inline=False, worker_ref=worker_ref or "worker")


def _run(db: Session, job_id: uuid.UUID, *, db_inline: bool, worker_ref: str) -> str:
    job = _claim(db, job_id, worker_ref)
    if job is None:
        current = db.scalar(select(ReportRenderJob.status).where(ReportRenderJob.id == job_id))
        return current.value if current else "MISSING"
    stored: dict[str, Any] = {}
    validation: dict[str, Any] | None = None
    try:
        plan = _plan(db, job)
        db.rollback()  # end the read transaction before the long rendering
        art = render_isolated(
            plan,
            timeout=job.timeout_seconds,
            cancelled=_is_cancelled(job.id, db if db_inline else None),
        )
        if job.kind == RenderJobKind.APPROVAL.value:
            try:
                validation = pdfa.check(art.pdf)
            except pdfa.PdfaValidationError as exc:
                retry = exc.code in ("pdfa.validator_unavailable", "pdfa.validator_timeout")
                raise RenderFailedError(exc.code, retry=retry, validation=exc.result) from None
        stored = _store(job, art)
        return _finish(db, job.id, stored, validation)
    except RenderCancelledError:
        _discard(job, stored)
        return _fail(db, job.id, "cancelled", retry=False, cancelled=True)
    except RenderTimeoutError:
        _discard(job, stored)
        return _fail(db, job.id, "timeout", retry=True)
    except RenderFailedError as exc:
        _discard(job, stored)
        return _fail(db, job.id, exc.code, retry=exc.retry, validation=exc.validation)
    except Exception:
        logger.exception("render job %s failed", job_id)
        db.rollback()
        _discard(job, stored)
        return _fail(db, job.id, "render_error", retry=True)


def _fail(
    db: Session,
    job_id: uuid.UUID,
    code: str,
    *,
    retry: bool,
    cancelled: bool = False,
    validation: dict[str, Any] | None = None,
) -> str:
    db.rollback()
    job = db.scalar(select(ReportRenderJob).where(ReportRenderJob.id == job_id).with_for_update())
    assert job is not None
    if job.status != RenderJobStatus.RUNNING:
        db.rollback()
        return job.status.value
    if cancelled or job.cancel_requested_at is not None:
        job.error_code = "cancelled"
        _move(db, job, RenderJobStatus.CANCELLED)
    elif retry and job.attempts < job.max_attempts:
        job.error_code = code
        job.lease_expires_at = None
        _move(db, job, RenderJobStatus.QUEUED, details={"retry": True, "error": code})
    else:
        job.error_code = code
        if validation is not None:
            job.pdfa_validation = validation
        _move(db, job, RenderJobStatus.FAILED, details={"error": code})
        _audit(db, job, "report.render_failed", "failure", {"error": code})
    status_now: RenderJobStatus = job.status
    db.commit()
    if status_now is RenderJobStatus.QUEUED:
        backoff = min(300, 10 * 2 ** (job.attempts - 1))
        dispatch(
            job.id, db if get_settings().report_render_mode == "inline" else None, countdown=backoff
        )
        db.refresh(job)
        return job.status.value
    return status_now.value


def _audit(
    db: Session, job: ReportRenderJob, action: str, outcome: Any, details: dict[str, Any]
) -> None:
    record_event(
        db,
        action=action,
        outcome=outcome,
        actor_user_id=job.requested_by_user_id,
        # The team's work on a version that may not be published (Sprint 20).
        organization_id=wf.firm_of(db, job.version_id),
        target_type="report_render_job",
        target_id=job.id,
        details={"version_id": str(job.version_id), "kind": job.kind, **details},
    )


def _finish(
    db: Session, job_id: uuid.UUID, stored: dict[str, Any], validation: dict[str, Any] | None
) -> str:
    """Write the result, and for an approval the approval itself, in one transaction."""
    db.rollback()
    first = db.get(ReportRenderJob, job_id)
    assert first is not None
    wf.lock_report(db, first.report_id)
    job = db.scalar(select(ReportRenderJob).where(ReportRenderJob.id == job_id).with_for_update())
    assert job is not None
    if job.status != RenderJobStatus.RUNNING or job.cancel_requested_at is not None:
        db.rollback()
        _discard(job, stored)
        if job.status == RenderJobStatus.RUNNING:
            return _fail(db, job_id, "cancelled", retry=False, cancelled=True)
        return job.status.value
    pdf = stored.get("pdf")
    html = stored.get("html")
    if pdf:
        job.result_pdf_key, job.result_pdf_sha256, job.result_pdf_size = pdf
    if html:
        job.result_html_key, job.result_html_sha256, _ = html
    first_result = pdf or html
    assert first_result is not None
    job.result_sha256 = first_result[1]
    if job.kind == RenderJobKind.DRAFT.value:
        job.expires_at = utcnow() + timedelta(minutes=get_settings().report_draft_ttl_minutes)
        _move(db, job, RenderJobStatus.COMPLETED, details={"sha256": job.result_sha256})
        db.commit()
        return job.status.value
    # Approval: re-check the workflow under the version lock before writing anything.
    v = db.scalar(select(ReportVersion).where(ReportVersion.id == job.version_id).with_for_update())
    assert v is not None
    audit = db.get(Audit, v.audit_id)
    reason = None
    if v.status != VersionStatus.REVIEWER_APPROVAL:
        reason = "version_changed"
    elif v.snapshot_sha256 != job.snapshot_sha256:
        reason = "snapshot_mismatch"
    elif audit is None or audit.status.value not in APPROVAL_AUDIT_STATUSES:
        reason = "audit_not_in_review"
    elif wf.four_eyes_conflict(db, v, job.requested_by_user_id):
        reason = "four_eyes"
    else:
        # Sprint 11: a contestation may have been opened while the file was rendered.
        reason = contestations.approval_blocker(db, v)
    if reason is not None:
        db.rollback()
        _discard(job, stored)
        return _fail(db, job_id, reason, retry=False)
    job.artifact_profile = ARTIFACT_PROFILE
    job.pdfa_validation = validation
    _move(db, job, RenderJobStatus.COMPLETED, details={"sha256": job.result_sha256})
    db.flush()
    v.approved_by_user_id = job.requested_by_user_id
    v.approved_at = job.requested_at
    v.artifact_html_key, v.artifact_html_sha256 = job.result_html_key, job.result_html_sha256
    v.artifact_pdf_key, v.artifact_pdf_sha256 = job.result_pdf_key, job.result_pdf_sha256
    v.artifact_pdf_size = job.result_pdf_size
    v.artifact_profile = ARTIFACT_PROFILE
    v.artifact_validation = validation
    wf.set_status(
        db,
        v,
        VersionStatus.APPROVED,
        job.requested_by_user_id,
        note=job.note,
        details={
            "pdf_sha256": v.artifact_pdf_sha256,
            "html_sha256": v.artifact_html_sha256,
            "render_job_id": str(job.id),
            "artifact_profile": ARTIFACT_PROFILE,
            "pdfa": (validation or {}).get("status"),
        },
    )
    _audit(
        db,
        job,
        "report.approve",
        "success",
        {"pdf_sha256": v.artifact_pdf_sha256, "pdfa": (validation or {}).get("status")},
    )
    db.commit()
    return job.status.value


# --- maintenance -----------------------------------------------------------------------------


def maintenance(db: Session) -> dict[str, int]:
    """Recover lost jobs, re-queue stalled ones, purge expired drafts."""
    now = utcnow()
    requeue: list[uuid.UUID] = []
    lost = db.scalars(
        select(ReportRenderJob)
        .where(
            ReportRenderJob.status == RenderJobStatus.RUNNING,
            ReportRenderJob.lease_expires_at < now,
        )
        .with_for_update(skip_locked=True)
    ).all()
    for job in lost:
        job.error_code = "lease_expired"
        if job.attempts < job.max_attempts and job.cancel_requested_at is None:
            _move(db, job, RenderJobStatus.QUEUED, details={"retry": True, "error": "lease"})
            requeue.append(job.id)
        elif job.cancel_requested_at is not None:
            _move(db, job, RenderJobStatus.CANCELLED)
        else:
            _move(db, job, RenderJobStatus.FAILED, details={"error": "lease_expired"})
    # Queue messages can be lost (broker restart): re-dispatch old QUEUED jobs.
    stale = db.scalars(
        select(ReportRenderJob.id).where(
            ReportRenderJob.status == RenderJobStatus.QUEUED,
            ReportRenderJob.requested_at < now - timedelta(minutes=5),
        )
    ).all()
    purged = 0
    expired = db.scalars(
        select(ReportRenderJob)
        .where(
            ReportRenderJob.kind == RenderJobKind.DRAFT.value,
            ReportRenderJob.status == RenderJobStatus.COMPLETED,
            ReportRenderJob.expires_at < now,
            ReportRenderJob.purged_at.is_(None),
        )
        .with_for_update(skip_locked=True)
        .limit(500)
    ).all()
    for job in expired:
        stored = {
            f: (k, None, None)
            for f, k in (("pdf", job.result_pdf_key), ("html", job.result_html_key))
            if k
        }
        _discard(job, stored)
        job.purged_at = now
        purged += 1
    db.commit()
    if get_settings().report_render_mode == "worker":
        for job_id in {*requeue, *stale}:
            dispatch(job_id)
    return {"requeued": len(requeue), "redispatched": len(stale), "purged": purged}


def result(job: ReportRenderJob, fmt: str) -> tuple[bytes, str]:
    """Stored output of a completed job, hash-checked."""
    if job.status != RenderJobStatus.COMPLETED or job.purged_at is not None:
        raise _err("report.render_not_available", current=job.status.value)
    if job.expires_at is not None and job.expires_at < utcnow():
        raise _err("report.render_not_available", current="EXPIRED")
    key = job.result_pdf_key if fmt == "pdf" else job.result_html_key
    digest = job.result_pdf_sha256 if fmt == "pdf" else job.result_html_sha256
    if key is None or digest is None:
        raise _err("report.render_format", status.HTTP_404_NOT_FOUND)
    return get_document_store().get(job.organization_id, key, sha256=digest), digest
