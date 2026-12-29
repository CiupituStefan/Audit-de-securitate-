"""Sprint 18 — ending a relationship and exporting data under real concurrency.

Same method as tests/test_report_concurrency.py: committed data, one connection per
request, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_client_data_concurrency.py
"""

from __future__ import annotations

import os
import time
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.technical import LIVE_TASK_STATUSES
from app.models import TechnicalTask
from tests.technical_helpers import AgentClient
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_inactive_organizations import Setup, s  # noqa: F401
from tests.test_report_concurrency import app, connection, db, deadlocks, race, twin  # noqa: F401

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
