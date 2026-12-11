"""R28: report workflow under real concurrency on PostgreSQL (Sprint 06.1).

Unlike the rest of the suite (one rolled-back transaction per test), this module works
with **committed data and independent connections**: every API request gets its own
session from the connection pool, requests are sent from several threads at once (each
with its own HTTP client), and render jobs are run by separate operating-system
processes (``multiprocessing`` spawn) with the worker role. Nothing is mocked in the
database layer: locks, unique indexes and triggers are PostgreSQL's.

Run on its own, against a fresh test database (the data stays committed):

    CA_RUN_CONCURRENCY=1 pytest tests/test_report_concurrency.py

The measured numbers of the load test are written to ``CA_CONCURRENCY_REPORT`` when
set (see docs/OPERATIONS.md, "Measured limits").
"""

from __future__ import annotations

import json
import multiprocessing
import os
import signal
import statistics
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import exc as sa_exc
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import get_rate_limiter
from app.core.reports import VERSION_TRANSITIONS, VersionStatus
from app.db.session import get_engine
from app.main import create_app
from app.models.report import (
    ReportRenderJob,
    ReportSignature,
    ReportVersion,
    ReportVersionEvent,
)
from app.services.reports import jobs
from tests import concurrency_worker
from tests.conftest import TEST_ROLES, LoggedIn
from tests.test_audits import privileged  # noqa: F401
from tests.test_report_jobs import awaiting
from tests.test_reports import (  # noqa: F401
    Rep,
    act,
    approved,
    cloud,
    eng,
    generate,
    new_report,
    rep,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

WORKER_ROLE = TEST_ROLES["CA_DB_WORKER_ROLE"]
ALLOWED = {200, 201, 202, 409, 429}


# --- committed data instead of the rolled-back test transaction ------------------------------


class CommittingSession(Session):
    """The fixture helpers only flush; here a top-level flush is also committed, so that
    what they create is visible to the API's own connections."""

    _in_commit = False

    def flush(self, objects: Any = None) -> None:
        super().flush(objects)
        if self._in_commit or self.in_nested_transaction():
            return
        self._in_commit = True
        try:
            self.commit()
        except sa_exc.IllegalStateChangeError:
            pass  # flushed from inside a transaction state change: committed later
        finally:
            self._in_commit = False


@pytest.fixture
def connection() -> None:
    return None


@pytest.fixture
def db() -> Iterator[Session]:
    session = CommittingSession(bind=get_engine(), expire_on_commit=False, autoflush=False)
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def app(monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    # No session override: every request opens its own session and connection.
    settings = get_settings()
    for name in (
        "rate_limit_write_per_minute",
        "rate_limit_download_per_minute",
        "rate_limit_sensitive_per_minute",
    ):
        monkeypatch.setattr(settings, name, 100_000)
    monkeypatch.setattr(settings, "report_signature_provider", "sandbox")
    get_rate_limiter().reset()
    return create_app()


def twin(s: LoggedIn) -> LoggedIn:
    """The same logged-in user on another HTTP client (one per thread)."""
    other = TestClient(s.client.app, base_url="http://testserver", cookies=s.client.cookies)
    return LoggedIn(other, s.user, s.body)


def race(calls: list[Callable[[], Any]]) -> list[Any]:
    """Start all calls at the same instant (barrier), one thread each."""
    barrier = threading.Barrier(len(calls))
    out: list[Any] = [None] * len(calls)

    def worker(i: int) -> None:
        barrier.wait()
        try:
            out[i] = calls[i]()
        except Exception as exc:  # noqa: BLE001 (reported by the test)
            out[i] = exc

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(len(calls))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=300)
    return out


def codes(responses: list[Any]) -> Counter[int]:
    for r in responses:
        assert not isinstance(r, Exception), repr(r)
    return Counter(r.status_code for r in responses)


def fresh(db: Session) -> Session:
    db.expire_all()
    return db


def valid_history(db: Session, version_id: uuid.UUID) -> list[str]:
    events = fresh(db).scalars(
        select(ReportVersionEvent)
        .where(ReportVersionEvent.version_id == version_id)
        .order_by(ReportVersionEvent.at, ReportVersionEvent.id)
    )
    path: list[str] = []
    for e in events:
        if e.from_status and e.to_status and e.from_status != e.to_status:
            allowed = VERSION_TRANSITIONS[VersionStatus(e.from_status)]
            assert VersionStatus(e.to_status) in allowed, (e.from_status, e.to_status)
            path.append(e.to_status)
    return path


def deadlocks(db: Session) -> int:
    return int(
        fresh(db).scalar(
            text("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()")
        )
        or 0
    )


@pytest.fixture
def no_dispatch(monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:
    """Jobs stay QUEUED: separate worker processes run them."""
    queued: list[uuid.UUID] = []
    monkeypatch.setattr(jobs, "dispatch", lambda job_id, db=None, **_: queued.append(job_id))
    return queued


def spawn(target: Callable[..., Any], *args: Any) -> multiprocessing.process.BaseProcess:
    proc = multiprocessing.get_context("spawn").Process(target=target, args=args)
    proc.start()
    return proc


def run_in_processes(job_id: uuid.UUID, n: int) -> list[str]:
    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(n) as pool:
        return pool.starmap(
            concurrency_worker.run, [(str(job_id), WORKER_ROLE, 0.0, f"w{i}") for i in range(n)]
        )


# --- scenarios --------------------------------------------------------------------------------


def test_simultaneous_version_generation(rep: Rep, db: Session) -> None:
    rid = new_report(rep)
    before = deadlocks(db)
    results = race(
        [lambda s=twin(rep.e.lead): s.post(f"{rep.base}/{rid}/versions", json={}) for _ in range(8)]
    )
    c = codes(results)
    assert set(c) <= ALLOWED and c[201] >= 1, c
    numbers = sorted(
        fresh(db).scalars(
            select(ReportVersion.number).where(ReportVersion.report_id == uuid.UUID(rid))
        )
    )
    assert numbers == list(range(1, len(numbers) + 1))  # no duplicate, no gap
    assert len(numbers) == c[201]
    for r in results:
        if r.status_code == 201:  # every stored snapshot matches its recorded hash
            vid = r.json()["id"]
            verify = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/verify").json()
            assert verify["snapshot_hash_ok"] is True
    assert deadlocks(db) == before


def test_parallel_approvals_and_author(rep: Rep, db: Session) -> None:
    rid, vid = awaiting(rep)
    url = f"{rep.base}/{rid}/versions/{vid}/transition"

    def approve(s: LoggedIn, key: str) -> Any:
        return s.post(
            url, json={"action": "approve", "note": "Independent review.", "idempotency_key": key}
        )

    calls: list[Callable[[], Any]] = [
        lambda s=twin(rep.reviewer), k=f"rev-{i}-{uuid.uuid4().hex[:8]}": approve(s, k)
        for i in range(6)
    ]
    calls += [
        lambda s=twin(rep.e.lead): approve(s, f"author-{uuid.uuid4().hex[:8]}") for _ in range(2)
    ]
    results = race(calls)
    c = codes(results)
    assert set(c) <= ALLOWED | {403}, c
    author = [r.status_code for r in results[6:]]
    assert all(code in (403, 409) for code in author), author  # never the author
    v = fresh(db).get(ReportVersion, uuid.UUID(vid))
    assert v is not None and v.status == VersionStatus.APPROVED
    assert v.approved_by_user_id == rep.reviewer.user.id
    approvals = (
        fresh(db)
        .scalars(
            select(ReportRenderJob).where(
                ReportRenderJob.version_id == v.id, ReportRenderJob.kind == "approval"
            )
        )
        .all()
    )
    assert [j.status.value for j in approvals] == ["COMPLETED"]  # exactly one approval
    assert valid_history(db, v.id)[-1] == "APPROVED"
    verify = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/verify").json()
    assert verify["snapshot_hash_ok"] and verify["artifacts_stored_ok"] and verify["reproducible"]


def test_edit_concurrent_with_approval(rep: Rep, db: Session) -> None:
    rid, vid = awaiting(rep)
    base = f"{rep.base}/{rid}/versions/{vid}"
    results = race(
        [
            lambda s=twin(rep.reviewer): s.post(
                f"{base}/transition",
                json={
                    "action": "approve",
                    "note": "Independent review.",
                    "idempotency_key": "edit-race-1",
                },
            ),
            *[
                lambda s=twin(rep.e.lead), i=i: s.patch(
                    base, json={"auditor_conclusion": f"Edited {i}"}
                )
                for i in range(4)
            ],
        ]
    )
    c = codes(results)
    assert results[0].status_code == 200, results[0].text
    assert all(r.status_code == 409 for r in results[1:]), c  # no edit after submission
    v = fresh(db).get(ReportVersion, uuid.UUID(vid))
    assert v is not None and v.status == VersionStatus.APPROVED
    assert not (v.auditor_conclusion or "").startswith("Edited")
    verify = rep.e.lead.get(f"{base}/verify").json()
    assert verify["snapshot_hash_ok"] and verify["artifacts_stored_ok"] and verify["reproducible"]


def test_parallel_signature_requests_and_publication(rep: Rep, db: Session) -> None:
    rid, v = approved(rep)
    base = f"{rep.base}/{rid}/versions/{v['id']}"
    results = race(
        [
            lambda s=twin(rep.e.lead), i=i: s.post(
                f"{base}/signature",
                json={
                    "idempotency_key": f"sig-{i}-{uuid.uuid4().hex[:6]}",
                    "document_sha256": v["artifact_pdf_sha256"],
                },
            )
            for i in range(8)
        ]
    )
    c = codes(results)
    assert set(c) <= ALLOWED and c[200] >= 1, c
    sigs = (
        fresh(db)
        .scalars(select(ReportSignature).where(ReportSignature.version_id == uuid.UUID(v["id"])))
        .all()
    )
    assert [s.status.value for s in sigs] == ["SIGNED"]  # one signature for one hash
    assert sigs[0].artifact_sha256 == v["artifact_pdf_sha256"]

    published = race(
        [lambda s=twin(rep.e.lead): act(rep, s, rid, v["id"], "publish") for _ in range(8)]
    )
    pc = codes(published)
    assert pc[200] == 1 and set(pc) <= {200, 409}, pc
    path = valid_history(db, uuid.UUID(v["id"]))
    assert path.count("PUBLISHED") == 1 and path[-2:] == ["SIGNED", "PUBLISHED"]


def test_publish_never_overtakes_signing(
    rep: Rep, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Signing and publishing raced: publication only ever follows a SIGNED state."""
    rid, v = approved(rep)
    base = f"{rep.base}/{rid}/versions/{v['id']}"
    calls: list[Callable[[], Any]] = [
        lambda s=twin(rep.e.lead): act(rep, s, rid, v["id"], "publish") for _ in range(6)
    ]
    calls.insert(
        3,
        lambda s=twin(rep.e.lead): s.post(
            f"{base}/signature", json={"document_sha256": v["artifact_pdf_sha256"]}
        ),
    )
    results = race(calls)
    codes(results)
    path = valid_history(db, uuid.UUID(v["id"]))
    if "PUBLISHED" in path:
        assert path.index("PUBLISHED") == path.index("SIGNED") + 1


def test_worker_processes_race_for_one_job(
    rep: Rep, db: Session, no_dispatch: list[uuid.UUID]
) -> None:
    rid, vid = awaiting(rep)
    r = rep.reviewer.post(
        f"{rep.base}/{rid}/versions/{vid}/transition",
        json={"action": "approve", "note": "Independent review.", "idempotency_key": "proc-race-1"},
    )
    assert r.status_code == 200, r.text
    job_id = no_dispatch[-1]
    # The broker delivered the same message six times: six worker processes.
    outcomes = run_in_processes(job_id, 6)
    # One process claims and renders; the others find it already taken and report the
    # state they saw (RUNNING or, if they looked after the winner finished, COMPLETED).
    assert outcomes.count("COMPLETED") >= 1 and set(outcomes) <= {"RUNNING", "COMPLETED"}
    job = fresh(db).get(ReportRenderJob, job_id)
    assert job is not None and job.attempts == 1  # rendered once
    running = (
        fresh(db)
        .execute(
            text(
                "SELECT count(*) FROM report_render_job_events "
                "WHERE job_id = :j AND to_status = 'RUNNING'"
            ),
            {"j": str(job_id)},
        )
        .scalar()
    )
    assert running == 1
    v = fresh(db).get(ReportVersion, uuid.UUID(vid))
    assert v is not None and v.status == VersionStatus.APPROVED
    assert v.artifact_pdf_sha256 == job.result_pdf_sha256


def test_cancel_while_a_worker_process_renders(
    rep: Rep, db: Session, no_dispatch: list[uuid.UUID]
) -> None:
    rid, vid = awaiting(rep)
    r = rep.reviewer.post(
        f"{rep.base}/{rid}/versions/{vid}/transition",
        json={
            "action": "approve",
            "note": "Independent review.",
            "idempotency_key": "proc-cancel-1",
        },
    )
    assert r.status_code == 200, r.text
    job_id = no_dispatch[-1]
    proc = spawn(concurrency_worker.run, str(job_id), WORKER_ROLE, 20.0, "slow")
    _wait_status(db, job_id, "RUNNING")
    c = rep.reviewer.post(f"{rep.base}/{rid}/versions/{vid}/render-jobs/{job_id}/cancel")
    assert c.status_code == 200, c.text
    proc.join(timeout=60)
    assert proc.exitcode == 0
    job = fresh(db).get(ReportRenderJob, job_id)
    assert job is not None and job.status.value == "CANCELLED"
    assert job.result_pdf_key is None
    v = fresh(db).get(ReportVersion, uuid.UUID(vid))
    assert v is not None and v.status == VersionStatus.REVIEWER_APPROVAL
    assert v.artifact_pdf_sha256 is None


def test_killed_worker_is_retried_after_the_lease(
    rep: Rep, db: Session, no_dispatch: list[uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A worker dies (SIGKILL: process and connection gone) in the middle of a job."""
    rid, vid = awaiting(rep)
    r = rep.reviewer.post(
        f"{rep.base}/{rid}/versions/{vid}/transition",
        json={"action": "approve", "note": "Independent review.", "idempotency_key": "proc-kill-1"},
    )
    assert r.status_code == 200, r.text
    job_id = no_dispatch[-1]
    proc = spawn(concurrency_worker.run, str(job_id), WORKER_ROLE, 60.0, "doomed")
    _wait_status(db, job_id, "RUNNING")
    assert proc.pid is not None
    os.kill(proc.pid, signal.SIGKILL)
    proc.join(timeout=30)
    # Before the lease expires nothing is taken over.
    assert jobs.maintenance(fresh(db))["requeued"] == 0
    later = jobs.utcnow() + timedelta(hours=1)
    monkeypatch.setattr(jobs, "utcnow", lambda: later)
    assert jobs.maintenance(fresh(db))["requeued"] == 1
    monkeypatch.undo()
    assert run_in_processes(job_id, 1) == ["COMPLETED"]
    job = fresh(db).get(ReportRenderJob, job_id)
    assert job is not None and job.attempts == 2
    v = fresh(db).get(ReportVersion, uuid.UUID(vid))
    assert v is not None and v.status == VersionStatus.APPROVED


def test_connection_loss_releases_the_job(
    rep: Rep, db: Session, no_dispatch: list[uuid.UUID]
) -> None:
    """A worker connection holding the job row lock is lost (backend terminated by
    PostgreSQL) while a real worker process waits for that lock: the lost transaction is
    rolled back, the waiting process gets the job and renders it exactly once."""
    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    url = f"{rep.base}/{rid}/versions/{vid}/render-jobs"
    job_id = uuid.UUID(rep.e.lead.post(url, json={"format": "pdf"}).json()["id"])
    engine = get_engine()
    with engine.connect() as victim, engine.connect() as admin:
        victim.begin()
        victim.execute(text(f'SET ROLE "{WORKER_ROLE}"'))
        victim.execute(
            text("SELECT id FROM report_render_jobs WHERE id = :j FOR UPDATE"), {"j": str(job_id)}
        )
        pid = victim.execute(text("SELECT pg_backend_pid()")).scalar()
        proc = spawn(concurrency_worker.run, str(job_id), WORKER_ROLE, 0.0, "waiting")
        time.sleep(3)  # the process is now blocked on the row lock
        assert fresh(db).get(ReportRenderJob, job_id).status.value == "QUEUED"  # type: ignore[union-attr]
        admin.execute(text("RESET ROLE"))  # the login role may end its own sessions
        admin.execute(text("SELECT pg_terminate_backend(:p)"), {"p": pid})
        admin.commit()
        with pytest.raises(sa_exc.DBAPIError):
            victim.execute(text("SELECT 1"))
        victim.invalidate()
    proc.join(timeout=120)
    assert proc.exitcode == 0
    job = fresh(db).get(ReportRenderJob, job_id)
    assert job is not None and job.status.value == "COMPLETED" and job.attempts == 1


def test_mixed_load_has_no_deadlock_and_no_server_error(rep: Rep, db: Session) -> None:
    """12 clients, 3 reports, every operation at once, three rounds."""
    reports = [new_report(rep) for _ in range(3)]
    before = deadlocks(db)
    for _round in range(3):
        calls: list[Callable[[], Any]] = []
        for rid in reports:
            calls.append(
                lambda s=twin(rep.e.lead), rid=rid: s.post(f"{rep.base}/{rid}/versions", json={})
            )
            calls.append(lambda s=twin(rep.e.lead), rid=rid: s.get(f"{rep.base}/{rid}"))
            calls.append(lambda s=twin(rep.reviewer), rid=rid: s.get(f"{rep.base}/{rid}/versions"))
            calls.append(lambda s=twin(rep.e.lead): s.get("/reports/dashboard"))
        results = race(calls)
        c = codes(results)
        assert set(c) <= ALLOWED, c
    assert deadlocks(db) == before
    for rid in reports:
        numbers = sorted(
            fresh(db).scalars(
                select(ReportVersion.number).where(ReportVersion.report_id == uuid.UUID(rid))
            )
        )
        assert numbers == list(range(1, len(numbers) + 1))


def test_load_admission_and_worker_throughput(
    rep: Rep, db: Session, no_dispatch: list[uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Controlled load (R28/R29).

    1. Admission: 16 clients request a draft rendering of 8 different versions (pdf and
       html) at the same instant. At most ``report_render_max_active_per_org`` jobs are
       admitted; the rest get 429 ``report.render_busy``.
    2. Throughput: the limit is raised, 16 jobs are queued and a pool of 4 worker
       processes (real child-process rendering with resource limits) drains them.
    Measured numbers go to ``CA_CONCURRENCY_REPORT`` (docs/OPERATIONS.md).
    """
    settings = get_settings()
    versions = []
    for _ in range(8):
        rid = new_report(rep)
        versions.append((rid, generate(rep, rid)["id"]))

    def request(s: LoggedIn, rid: str, vid: str, fmt: str) -> Any:
        t0 = time.perf_counter()
        r = s.post(f"{rep.base}/{rid}/versions/{vid}/render-jobs", json={"format": fmt})
        return r, time.perf_counter() - t0

    calls = [
        lambda s=twin(rep.e.lead), rv=rv, fmt=fmt: request(s, rv[0], rv[1], fmt)
        for rv in versions
        for fmt in ("pdf", "html")
    ]
    out = race(calls)
    admission = codes([r for r, _ in out])
    limit = settings.report_render_max_active_per_org
    assert admission[202] == limit and admission[429] == len(calls) - limit, admission
    busy = [r.json()["error"]["code"] for r, _ in out if r.status_code == 429]
    assert set(busy) == {"report.render_busy"}
    admission_latency = sorted(t for _, t in out)

    # Throughput: drain everything with 4 worker processes.
    monkeypatch.setattr(settings, "report_render_max_active_per_org", 64)
    monkeypatch.setattr(settings, "report_render_max_active_total", 64)
    for rid, vid in versions:
        for fmt in ("pdf", "html"):
            r = rep.e.lead.post(
                f"{rep.base}/{rid}/versions/{vid}/render-jobs", json={"format": fmt}
            )
            assert r.status_code == 202, r.text
    queued = sorted(set(no_dispatch))
    assert len(queued) == 16
    start = time.perf_counter()
    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(4) as pool:
        results = pool.starmap(
            concurrency_worker.run,
            [(str(j), WORKER_ROLE, 0.0, f"load{i % 4}") for i, j in enumerate(queued)],
        )
    elapsed = time.perf_counter() - start
    assert results == ["COMPLETED"] * 16
    rows = fresh(db).scalars(select(ReportRenderJob).where(ReportRenderJob.id.in_(queued))).all()
    durations = sorted((j.finished_at - j.started_at).total_seconds() for j in rows)  # type: ignore[operator]
    assert all(j.attempts == 1 for j in rows)
    report = {
        "admission": {
            "concurrent_requests": len(calls),
            "status_codes": dict(admission),
            "max_active_per_org": limit,
            "latency_p50_seconds": round(statistics.median(admission_latency), 3),
            "latency_max_seconds": round(admission_latency[-1], 3),
        },
        "throughput": {
            "jobs": len(rows),
            "worker_processes": 4,
            "isolation": "subprocess",
            "elapsed_seconds": round(elapsed, 2),
            "jobs_per_second": round(len(rows) / elapsed, 2),
            "render_p50_seconds": round(statistics.median(durations), 3),
            "render_p95_seconds": round(durations[int(0.95 * len(durations)) - 1], 3),
            "render_max_seconds": round(durations[-1], 3),
        },
        "cpu_count": os.cpu_count(),
        "deadlocks": deadlocks(db),
    }
    target = os.environ.get("CA_CONCURRENCY_REPORT")
    if target:
        with open(target, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    print(json.dumps(report))  # noqa: T201 (shown with -s)


def _wait_status(db: Session, job_id: uuid.UUID, status: str, timeout: float = 60) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = fresh(db).scalar(select(ReportRenderJob.status).where(ReportRenderJob.id == job_id))
        if value is not None and value.value == status:
            return
        time.sleep(0.2)
    raise AssertionError(f"job {job_id} never reached {status}")
