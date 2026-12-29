"""Sprint 18 — ending a relationship and exporting data under real concurrency.

Same method as tests/test_report_concurrency.py: committed data, one connection per
request, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_client_data_concurrency.py
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import Role
from app.core.technical import LIVE_TASK_STATUSES
from app.db.base import utcnow
from app.db.session import get_engine
from app.models import DataExport, DataExportEvent, DataExportPart, TechnicalTask
from app.services.export import jobs
from app.services.storage import get_document_store
from tests.conftest import PASSWORD, LoggedIn
from tests.technical_helpers import AgentClient
from tests.test_audits import Engagement, eng, make_asset, privileged  # noqa: F401
from tests.test_data_export import code_for, fetch, path, remove
from tests.test_inactive_organizations import Setup, s  # noqa: F401
from tests.test_report_concurrency import (  # noqa: F401
    app,
    codes,
    connection,
    db,
    deadlocks,
    race,
    twin,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)


def _twin(a: AgentClient) -> AgentClient:
    other = TestClient(a.client.app, base_url="http://testserver")
    return AgentClient(other, a.key, a.cert_pem, a.enrollment)


def test_nothing_starts_behind_a_deactivation(s: Setup, db: Session) -> None:  # noqa: F811
    """A deactivation meets a task being requested, one being handed out and one being
    started. Whoever comes first, no task is left alive and none runs afterwards."""
    before = deadlocks(db)
    lead, cloud, starter = twin(s.e.lead), _twin(s.cloud), _twin(s.cloud)
    path = f"/audits/{s.ready.audit_id}/technical/tasks"
    body = {
        "confirm": True,
        "asset_id": s.ready.asset["id"],
        "profile_key": "HTTP_SECURITY",
        "location": "cloud",
    }
    created = started = 0
    for n in range(8):
        for _ in range(2):
            assert s.task().status_code == 201
        p = s.cloud.post("/tasks/claim").json()["task"]["payload"]
        execution = {"execution_id": p["execution_id"]}
        off, new, claim, start = race(
            [
                # Later each time, so that both orders happen.
                lambda n=n: (  # type: ignore[misc]
                    time.sleep(n * 0.01),
                    s.active(s.e.client, False),
                )[1],
                lambda: lead.post(path, json=body),
                lambda: cloud.post("/tasks/claim"),
                lambda p=p, x=execution: starter.post(  # type: ignore[misc]
                    f"/tasks/{p['task_id']}/start", x
                ),
            ]
        )
        for r in (off, new, claim, start):
            assert not isinstance(r, Exception), repr(r)
        assert off["is_active"] is False
        assert new.status_code in (201, 403), new.text
        assert claim.status_code == start.status_code == 200
        created += new.status_code == 201
        started += start.json()["go"]
        db.expire_all()
        live = db.scalars(
            select(TechnicalTask.id).where(
                TechnicalTask.audit_id == s.ready.audit_id,
                TechnicalTask.status.in_(LIVE_TASK_STATUSES),
            )
        ).all()
        assert live == []
        # A task that had started just before is told to stop at its next report.
        r = s.cloud.post(f"/tasks/{p['task_id']}/progress", {**execution, "progress": 10})
        assert r.json()["go"] is False
        claimed: Any = claim.json()["task"]
        if claimed is not None:
            q = claimed["payload"]
            r = s.cloud.post(f"/tasks/{q['task_id']}/start", {"execution_id": q["execution_id"]})
            assert r.json()["go"] is False
        s.active(s.e.client, True)
    print(f"requested in time: {created}/8, started in time: {started}/8")
    assert deadlocks(db) == before


# --- the data export ---------------------------------------------------------------------


@pytest.fixture
def worker(app: Any, monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:  # noqa: F811
    """As in production: a request only queues the export, a worker with its own
    connections produces it. The test sends the messages."""
    monkeypatch.setattr(get_settings(), "data_export_mode", "worker")
    monkeypatch.setattr(get_settings(), "data_export_max_per_day", 100)
    monkeypatch.setattr(get_settings(), "data_export_max_running", 4)
    monkeypatch.setattr(get_settings(), "mfa_rate_limit_per_minute", 100_000)
    sent: list[uuid.UUID] = []
    monkeypatch.setattr(jobs, "dispatch", lambda i, *_a, **_k: sent.append(i))
    return sent


def _body(db: Session, who: LoggedIn) -> dict[str, str]:  # noqa: F811
    body = {"password": PASSWORD, "code": code_for(db, who.user), "lang": "ro"}
    db.commit()
    return body


def _kept(db: Session, export_id: uuid.UUID) -> int:  # noqa: F811
    db.expire_all()
    parts = db.scalars(select(DataExportPart).where(DataExportPart.export_id == export_id))
    return sum(get_document_store().exists(p.organization_id, p.storage_key) for p in parts)


def test_one_export_from_requests_made_at_once(
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
    db: Session,  # noqa: F811
    worker: list[uuid.UUID],
) -> None:
    before = deadlocks(db)
    second, where = privileged(eng.client, Role.CLIENT_ADMIN), path(eng.client)
    for _ in range(5):
        n = len(worker)
        mine, theirs = _body(db, eng.client_admin), _body(db, second)
        out = race(
            [
                lambda b=mine: eng.client_admin.post(where, json=b),  # type: ignore[misc]
                lambda b=mine: twin(eng.client_admin).post(where, json=b),  # type: ignore[misc]
                lambda b=theirs: second.post(where, json=b),  # type: ignore[misc]
            ]
        )
        got = codes(out)
        # The same code sent twice confirms one request at most.
        assert got[201] == 1 and got[201] + got[409] + got[400] == 3, got
        assert len(worker) == n + 1
        # Several copies of the queue message, one export.
        runs = race([lambda i=worker[-1]: jobs.run(i) for _ in range(3)])  # type: ignore[misc]
        assert all(isinstance(r, str) for r in runs) and "READY" in runs, runs
        db.expire_all()
        row = db.get(DataExport, worker[-1])
        assert row is not None and (row.status, row.attempts) == ("READY", 1)
        assert _kept(db, worker[-1]) == 1
    ready = select(DataExport.id).where(
        DataExport.organization_id == eng.client.id, DataExport.status == "READY"
    )
    assert db.scalars(ready).all() == [worker[-1]]
    assert sum(_kept(db, i) for i in worker) == 1
    assert deadlocks(db) == before


def test_a_download_meets_the_end_of_the_export(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    worker: list[uuid.UUID],
) -> None:
    """Whoever comes first: a download is whole or refused, and nothing stays behind."""
    before = deadlocks(db)
    where = path(eng.client)
    whole = refused = 0
    for n in range(8):
        assert eng.client_admin.post(where, json=_body(db, eng.client_admin)).status_code == 201
        export_id = worker[-1]  # the maintenance below may queue others
        assert jobs.run(export_id) == "READY"
        one = f"{where}/{export_id}"
        past = utcnow() + timedelta(days=30)

        wait = 0.02 * n if n < 7 else 1.0  # from too early to too late

        def end(p: str = one, wait: float = wait) -> Any:
            time.sleep(wait)
            return remove(twin(eng.client_admin), p)

        def expire(later: Any = past, wait: float = wait) -> int:
            time.sleep(wait)
            with Session(get_engine()) as own:
                return jobs.expire(own, later)

        a, b, _, d = race(
            [
                lambda p=one: twin(eng.client_admin).get(f"{p}/parts/1"),  # type: ignore[misc]
                lambda p=one: twin(eng.client_admin).get(f"{p}/parts/1"),  # type: ignore[misc]
                expire,
                end,
            ]
        )
        for r in (a, b):
            assert r.status_code in (200, 409), r.text
            whole += r.status_code == 200
            refused += r.status_code == 409
            if r.status_code == 200:
                digest = hashlib.sha256(r.content).hexdigest()
                assert digest == r.headers["x-content-sha256"]
        assert d.status_code in (200, 409)
        with Session(get_engine()) as own:
            jobs.maintenance(own)
        assert _kept(db, export_id) == 0
        assert eng.client_admin.get(f"{one}/parts/1").status_code == 409
        kinds = db.scalars(
            select(DataExportEvent.kind).where(DataExportEvent.export_id == export_id)
        ).all()
        assert sum(k in ("expired", "deleted") for k in kinds) == 1
        assert sum(k == "erased" for k in kinds) == 1
    assert whole > 0
    print(f"downloads: {whole} whole, {refused} refused")
    assert deadlocks(db) == before


def test_the_export_shows_one_instant(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    worker: list[uuid.UUID],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The client goes on working while the export is read: none of it gets in, neither
    whole nor in part."""
    from app.services.export import build

    org = eng.client.id
    make_asset(eng.client_admin, eng.client, name="Before", hostname="a.acme.example")
    first = build.SECTIONS[0].read

    def then_change(source: Any) -> Any:
        yield from first(source)
        make_asset(eng.client_admin, eng.client, name="During", hostname="b.acme.example")

    changed = dataclasses.replace(build.SECTIONS[0], read=then_change)
    monkeypatch.setattr(build, "SECTIONS", (changed, *build.SECTIONS[1:]))
    export = eng.client_admin.post(path(org), json=_body(db, eng.client_admin)).json()
    assert jobs.run(worker[-1]) == "READY"
    export = eng.client_admin.get(path(org)).json()["exports"][0]
    archive = fetch(eng.client_admin, org, export)
    assert [a["name"] for a in archive.section("assets")] == ["Before"]
    events = archive.section("audit_log")
    assert sum(e["action"] == "asset.create" for e in events) == 1
    names = [
        a["name"] for a in eng.client_admin.get(f"/organizations/{org}/assets").json()["items"]
    ]
    assert sorted(names) == ["Before", "During"]
