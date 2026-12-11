"""Sprint 06.1 (R29): asynchronous report rendering.

Approval and drafts go through render jobs. Inline mode (the test configuration)
runs the job right after the request commits, in the request session; worker mode is
exercised with the dispatcher switched off so that jobs stay QUEUED, and with
``tests/test_report_concurrency.py`` against a committed database.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.reports import ARTIFACT_PROFILE, RenderJobStatus
from app.db.base import utcnow
from app.models import ReportRenderJob, ReportRenderJobEvent, ReportVersion
from app.services.reports import jobs, pdfa
from app.services.reports import workflow as wf
from tests.conftest import owner_role
from tests.test_reports import (  # noqa: F401
    Rep,
    act,
    approved,
    cloud,
    decide_all,
    eng,
    generate,
    new_report,
    privileged,
    rep,
    to_audit_review,
)


def awaiting(r: Rep) -> tuple[str, str]:
    """A version in REVIEWER_APPROVAL, audit in review."""
    rid = new_report(r)
    vid = generate(r, rid)["id"]
    assert act(r, r.e.lead, rid, vid, "submit").status_code == 200
    decide_all(r, rid, vid)
    assert act(r, r.e.lead, rid, vid, "complete_review").status_code == 200
    if r.e.lead.get(f"/audits/{r.audit_id}").json()["status"] != "REVIEW":
        to_audit_review(r)
    return rid, vid


def approve(r: Rep, rid: str, vid: str, key: str | None = None) -> Any:
    return r.reviewer.post(
        f"{r.base}/{rid}/versions/{vid}/transition",
        json={"action": "approve", "note": "Reviewed independently.", "idempotency_key": key},
    )


@pytest.fixture
def queued(monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:
    """Worker mode with the queue switched off: jobs stay QUEUED until run by the test."""
    sent: list[uuid.UUID] = []
    monkeypatch.setattr(get_settings(), "report_render_mode", "worker")
    monkeypatch.setattr(jobs, "dispatch", lambda job_id, db=None, countdown=0: sent.append(job_id))
    return sent


# --------------------------------------------------------------------------- approval


def test_approval_is_a_render_job(rep: Rep, db: Session) -> None:
    _rid, v = approved(rep)
    assert v["status"] == "APPROVED"
    assert v["artifact_profile"] == ARTIFACT_PROFILE
    assert v["artifact_validation"]["status"] == "NOT_EXECUTED"  # veraPDF off in this suite
    job = v["render_jobs"][0]
    assert job["kind"] == "approval" and job["status"] == "COMPLETED" and job["attempts"] == 1
    assert job["result_pdf_sha256"] == v["artifact_pdf_sha256"]
    assert job["result_html_sha256"] == v["artifact_html_sha256"]
    events = db.scalars(
        select(ReportRenderJobEvent.to_status).where(
            ReportRenderJobEvent.job_id == uuid.UUID(job["id"])
        )
    ).all()
    assert [e for e in events if e] == ["RUNNING", "COMPLETED"]
    # The approver of the version is the requester of the job.
    assert v["approved_by"]["id"] == str(rep.reviewer.user.id)


def test_approval_stays_pending_until_the_worker_finishes(
    rep: Rep, db: Session, queued: list[uuid.UUID]
) -> None:
    rid, vid = awaiting(rep)
    r = approve(rep, rid, vid, "approve-key-0001")
    assert r.status_code == 200 and r.json()["status"] == "REVIEWER_APPROVAL"
    job_id = uuid.UUID(r.json()["render_jobs"][0]["id"])
    assert queued == [job_id]
    # Same key: same job, nothing new queued.
    again = approve(rep, rid, vid, "approve-key-0001")
    assert again.json()["render_jobs"][0]["id"] == str(job_id) and len(queued) == 1
    assert jobs.run_job(job_id, db=db) == "COMPLETED"
    # A duplicated queue message does nothing.
    assert jobs.run_job(job_id, db=db) == "COMPLETED"
    detail = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()
    assert detail["status"] == "APPROVED"
    assert db.get(ReportRenderJob, job_id).attempts == 1  # type: ignore[union-attr]


def test_author_cannot_approve_and_no_job_is_created(rep: Rep, db: Session) -> None:
    rid, vid = awaiting(rep)
    r = rep.e.lead.post(f"{rep.base}/{rid}/versions/{vid}/transition", json={"action": "approve"})
    assert r.status_code == 403
    count = db.scalar(
        select(text("count(*)"))
        .select_from(ReportRenderJob)
        .where(ReportRenderJob.version_id == uuid.UUID(vid))
    )
    assert count == 0


def test_version_changed_while_rendering_is_not_approved(
    rep: Rep, db: Session, queued: list[uuid.UUID]
) -> None:
    rid, vid = awaiting(rep)
    job_id = uuid.UUID(approve(rep, rid, vid).json()["render_jobs"][0]["id"])
    r = act(rep, rep.reviewer, rid, vid, "return", "Changes requested before rendering ended.")
    assert r.status_code == 200 and r.json()["status"] == "DRAFT"
    assert jobs.run_job(job_id, db=db) == "FAILED"
    job = db.get(ReportRenderJob, job_id)
    assert job is not None and job.error_code == "version_changed"
    assert job.result_pdf_key is None
    assert rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()["status"] == "DRAFT"


def test_pdfa_failure_fails_the_job_and_keeps_the_version(
    rep: Rep, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(pdf: bytes) -> dict[str, Any]:
        raise pdfa.PdfaValidationError(
            "pdfa.not_compliant", {"status": "FAILED", "failed_rules": [{"clause": "6.2.11.4.1"}]}
        )

    monkeypatch.setattr(pdfa, "check", failing)
    rid, vid = awaiting(rep)
    r = approve(rep, rid, vid)
    assert r.status_code == 200 and r.json()["status"] == "REVIEWER_APPROVAL"
    job = r.json()["render_jobs"][0]
    assert job["status"] == "FAILED" and job["error_code"] == "pdfa.not_compliant"
    assert job["attempts"] == 1  # a non-compliant file is not retried
    assert job["pdfa_validation"]["status"] == "FAILED"
    # Nothing final was stored; a new approval request is possible.
    assert r.json()["artifact_pdf_sha256"] is None
    monkeypatch.undo()
    r = approve(rep, rid, vid, "approve-after-fix-01")
    assert r.json()["status"] == "APPROVED"


def test_transient_failure_is_retried(
    rep: Rep, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = jobs.render_isolated
    calls = {"n": 0}

    def flaky(plan: Any, **kw: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise jobs.RenderTimeoutError
        return real(plan, **kw)

    monkeypatch.setattr(jobs, "render_isolated", flaky)
    rid, vid = awaiting(rep)
    r = approve(rep, rid, vid)
    job = r.json()["render_jobs"][0]
    assert r.json()["status"] == "APPROVED" and job["attempts"] == 2


def test_attempts_are_bounded(rep: Rep, monkeypatch: pytest.MonkeyPatch) -> None:
    def always(plan: Any, **kw: Any) -> Any:
        raise jobs.RenderTimeoutError

    monkeypatch.setattr(jobs, "render_isolated", always)
    rid, vid = awaiting(rep)
    job = approve(rep, rid, vid).json()["render_jobs"][0]
    assert job["status"] == "FAILED" and job["error_code"] == "timeout"
    assert job["attempts"] == get_settings().report_render_max_attempts


# --------------------------------------------------------------------------- drafts


def test_draft_job_output_is_private_and_expires(rep: Rep, db: Session) -> None:
    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    url = f"{rep.base}/{rid}/versions/{vid}/render-jobs"
    job = rep.e.lead.post(url, json={"format": "pdf"}).json()
    assert job["status"] == "COMPLETED" and job["expires_at"]
    dl = f"{url}/{job['id']}/download?format=pdf"
    r = rep.e.lead.get(dl)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-sha256"] == job["result_pdf_sha256"]
    # Client and other-format downloads: nothing.
    assert rep.e.client_admin.get(dl).status_code == 404
    assert rep.e.lead.get(f"{url}/{job['id']}/download?format=html").status_code == 404
    # Expired: the maintenance purges it, and it can no longer be downloaded.
    later = utcnow() + timedelta(days=1)
    real = jobs.utcnow
    jobs.utcnow = lambda: later  # type: ignore[assignment]
    try:
        assert jobs.maintenance(db)["purged"] >= 1
    finally:
        jobs.utcnow = real  # type: ignore[assignment]
    assert rep.e.lead.get(dl).status_code == 409
    row = db.get(ReportRenderJob, uuid.UUID(job["id"]))
    assert row is not None and row.purged_at is not None


def test_concurrency_limit_per_organisation(
    rep: Rep, queued: list[uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "report_render_max_active_per_org", 1)
    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    url = f"{rep.base}/{rid}/versions/{vid}/render-jobs"
    first = rep.e.lead.post(url, json={"format": "pdf"})
    assert first.status_code == 202 and first.json()["status"] == "QUEUED"
    # The same version/format while active: the same job (no duplicate work).
    same = rep.e.lead.post(url, json={"format": "pdf"})
    assert same.json()["id"] == first.json()["id"]
    busy = rep.e.lead.post(url, json={"format": "html"})
    assert busy.status_code == 429 and busy.json()["error"]["code"] == "report.render_busy"


def test_cancel(rep: Rep, db: Session, queued: list[uuid.UUID]) -> None:
    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    url = f"{rep.base}/{rid}/versions/{vid}/render-jobs"
    job = rep.e.lead.post(url, json={"format": "pdf"}).json()
    r = rep.e.lead.post(f"{url}/{job['id']}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "CANCELLED"
    assert jobs.run_job(uuid.UUID(job["id"]), db=db) == "CANCELLED"
    assert rep.e.lead.post(f"{url}/{job['id']}/cancel").status_code == 409
    # Client users cannot see or cancel jobs.
    assert rep.e.client_admin.get(f"{url}/{job['id']}").status_code == 404


def test_cancel_while_running_discards_the_result(
    rep: Rep, db: Session, queued: list[uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    url = f"{rep.base}/{rid}/versions/{vid}/render-jobs"
    job_id = uuid.UUID(rep.e.lead.post(url, json={"format": "pdf"}).json()["id"])
    real = jobs.render_isolated

    def cancel_midway(plan: Any, **kw: Any) -> Any:
        out = real(plan, **kw)
        r = rep.e.lead.post(f"{url}/{job_id}/cancel")
        assert r.json()["status"] == "RUNNING" and r.json()["cancel_requested_at"]
        return out

    monkeypatch.setattr(jobs, "render_isolated", cancel_midway)
    assert jobs.run_job(job_id, db=db) == "CANCELLED"
    job = db.get(ReportRenderJob, job_id)
    assert job is not None and job.result_pdf_key is None


def test_idempotency_key_bound_to_its_version(rep: Rep) -> None:
    rid = new_report(rep)
    v1 = generate(rep, rid)["id"]
    url = f"{rep.base}/{rid}/versions/{v1}/render-jobs"
    a = rep.e.lead.post(url, json={"format": "pdf", "idempotency_key": "draft-key-00001"})
    b = rep.e.lead.post(url, json={"format": "pdf", "idempotency_key": "draft-key-00001"})
    assert a.json()["id"] == b.json()["id"]
    v2 = generate(rep, rid, reason="Second version after new findings")["id"]
    r = rep.e.lead.post(
        f"{rep.base}/{rid}/versions/{v2}/render-jobs",
        json={"format": "pdf", "idempotency_key": "draft-key-00001"},
    )
    assert r.status_code == 422
    bad = rep.e.lead.post(url, json={"format": "pdf", "idempotency_key": "x"})
    assert bad.status_code == 422


# --------------------------------------------------------------------------- isolation


def test_child_process_renders_the_same_bytes(
    rep: Rep, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _rid, v = approved(rep)
    version = db.get(ReportVersion, uuid.UUID(v["id"]))
    assert version is not None
    report = db.get(wf.Report, version.report_id)
    doc = wf.build_document(db, report, version, final=True)  # type: ignore[arg-type]
    plan = jobs._Plan(doc.__dict__, version.artifact_profile, version.approved_at, doc.lang)
    monkeypatch.setattr(get_settings(), "report_render_isolation", "subprocess")
    art = jobs.render_isolated(plan, timeout=120)
    assert wf.rnd.sha256_bytes(art.pdf) == version.artifact_pdf_sha256
    assert wf.rnd.sha256_bytes(art.html) == version.artifact_html_sha256


def test_child_process_limits_and_timeout(
    rep: Rep, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _rid, v = approved(rep)
    version = db.get(ReportVersion, uuid.UUID(v["id"]))
    assert version is not None
    report = db.get(wf.Report, version.report_id)
    doc = wf.build_document(db, report, version, final=True)  # type: ignore[arg-type]
    plan = jobs._Plan(doc.__dict__, version.artifact_profile, version.approved_at, doc.lang)
    monkeypatch.setattr(get_settings(), "report_render_isolation", "subprocess")
    with pytest.raises(jobs.RenderTimeoutError):
        jobs.render_isolated(plan, timeout=0)
    with pytest.raises(jobs.RenderCancelledError):
        jobs.render_isolated(plan, timeout=60, cancelled=lambda: True)
    # 40 MB of address space: the interpreter cannot even load the renderer.
    monkeypatch.setattr(get_settings(), "report_render_memory_mb", 40)
    with pytest.raises(jobs.RenderFailedError):
        jobs.render_isolated(plan, timeout=60)


# --------------------------------------------------------------------------- database guards


def test_db_guards_render_jobs(rep: Rep, db: Session) -> None:
    _rid, v = approved(rep)
    jid = v["render_jobs"][0]["id"]
    with owner_role(db):
        for stmt in (
            "UPDATE report_render_jobs SET status = 'QUEUED' WHERE id = :id",
            "UPDATE report_render_jobs SET result_pdf_sha256 = repeat('0', 64) WHERE id = :id",
            "UPDATE report_render_jobs SET requested_by_user_id = generated_by_user_id "
            "FROM report_versions v WHERE v.id = version_id AND report_render_jobs.id = :id",
            "DELETE FROM report_render_jobs WHERE id = :id",
            "DELETE FROM report_render_job_events WHERE job_id = :id",
        ):
            with pytest.raises(DBAPIError) as exc, db.begin_nested():
                db.execute(text(stmt), {"id": jid})
            assert "permission denied" not in str(exc.value)
    # As the runtime role, DELETE is not even granted.
    with pytest.raises(DBAPIError, match="permission denied"), db.begin_nested():
        db.execute(text("DELETE FROM report_render_jobs WHERE id = :id"), {"id": jid})


def test_db_refuses_approval_without_a_job(rep: Rep, db: Session) -> None:
    _rid, vid = awaiting(rep)
    with owner_role(db), pytest.raises(DBAPIError, match="completed render job"), db.begin_nested():
        db.execute(
            text(
                "UPDATE report_versions SET status = 'APPROVED', approved_at = now(), "
                "approved_by_user_id = :u, artifact_pdf_sha256 = repeat('a', 64), "
                "artifact_html_sha256 = repeat('b', 64), artifact_profile = 'pdfa-2b/1', "
                'artifact_validation = \'{"status": "PASSED"}\' WHERE id = :id'
            ),
            {"id": vid, "u": str(rep.reviewer.user.id)},
        )


def test_db_refuses_job_for_another_snapshot_or_state(rep: Rep, db: Session) -> None:
    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    version = db.get(ReportVersion, uuid.UUID(vid))
    assert version is not None
    base = {
        "id": str(uuid.uuid4()),
        "org": str(version.organization_id),
        "rid": str(version.report_id),
        "vid": vid,
        "u": str(rep.e.lead.user.id),
    }
    sql = (
        "INSERT INTO report_render_jobs (id, organization_id, report_id, version_id, "
        "snapshot_sha256, kind, output_format, status, idempotency_key, requested_by_user_id, "
        "requested_at, attempts, max_attempts, timeout_seconds) VALUES (:id, :org, :rid, :vid, "
        ":sha, :kind, :fmt, 'QUEUED', :key, :u, now(), 0, 3, 60)"
    )
    for sha, kind, fmt, msg in (
        ("0" * 64, "draft", "pdf", "snapshot of its own version"),
        (version.snapshot_sha256, "approval", "both", "waiting for approval"),
    ):
        params = {**base, "id": str(uuid.uuid4()), "sha": sha, "kind": kind, "fmt": fmt}
        with pytest.raises(DBAPIError, match=msg), db.begin_nested():
            db.execute(text(sql), {**params, "key": uuid.uuid4().hex})


def test_lost_worker_is_recovered(rep: Rep, db: Session, queued: list[uuid.UUID]) -> None:
    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    url = f"{rep.base}/{rid}/versions/{vid}/render-jobs"
    job_id = uuid.UUID(rep.e.lead.post(url, json={"format": "pdf"}).json()["id"])
    claimed = jobs._claim(db, job_id, "worker-that-dies")
    assert claimed is not None and claimed.status == RenderJobStatus.RUNNING
    later = utcnow() + timedelta(hours=2)
    real = jobs.utcnow
    jobs.utcnow = lambda: later  # type: ignore[assignment]
    try:
        out = jobs.maintenance(db)
    finally:
        jobs.utcnow = real  # type: ignore[assignment]
    assert out["requeued"] >= 1
    job = db.get(ReportRenderJob, job_id)
    assert job is not None and job.status == RenderJobStatus.QUEUED and job.attempts == 1
    assert job_id in queued
    assert jobs.run_job(job_id, db=db) == "COMPLETED"
