"""Sprint 14 — the client's risk list under real concurrency on PostgreSQL.

Same method as tests/test_risk_concurrency.py: committed data, one HTTP client and one
database connection per thread, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_client_risk_concurrency.py
"""

from __future__ import annotations

import os
import uuid
from collections import Counter
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus
from app.models import (
    Audit,
    AuditRisk,
    ClientRisk,
    ClientRiskAssessment,
    ClientRiskShare,
    ClientRiskUpdate,
)
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_client_risks import Client, finish, next_audit, rated, shared
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401
from tests.test_risks import Reg, reg, share  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6


def _post(s: LoggedIn, path: str, body: dict[str, Any]) -> Any:
    return s.client.post(f"{API}{path}", json=body, headers=s.headers())


def _review(db: Session, rg: Reg) -> None:  # noqa: F811
    a = db.get(Audit, uuid.UUID(rg.aid))
    assert a is not None
    a.status = AuditStatus.REVIEW
    db.commit()


def test_import_completion_sharing_and_picking(reg: Reg, db: Session) -> None:  # noqa: F811
    e = reg.e
    cl = Client(e.client_admin, e.client.id)
    for i in range(3):
        rated(reg, f"Risk {i}")
    share(reg)
    # Completed without an intake, as before this sprint; then many imports at once.
    a = db.get(Audit, uuid.UUID(reg.aid))
    assert a is not None
    a.status = AuditStatus.COMPLETED
    db.commit()
    admins = [twin(e.client_admin) for _ in range(N)]
    calls = [(lambda c=c: _post(c, f"{cl.base}/import", {"audit_id": reg.aid})) for c in admins]
    out = race(calls)
    assert {r.status_code for r in out} == {200}
    assert sorted(r.json()["count"] for r in out) == [0] * (N - 1) + [3]
    assert sorted(db.scalars(select(ClientRisk.number))) == [1, 2, 3]
    ids = [x["id"] for x in cl.all()["entries"]]

    # The same entries shared many times at once: one share each.
    second = next_audit(reg)
    body = {"audit_id": second.aid, "entry_ids": ids[:2]}
    out = race([(lambda c=c: _post(c, f"{cl.base}/share", body)) for c in admins])
    assert sorted(r.json()["count"] for r in out) == [0] * (N - 1) + [2]
    assert db.scalar(select(func.count()).select_from(ClientRiskShare)) == 2

    # Two leads pick the same one: one risk.
    sid = shared(second)[0]["share_id"]
    leads = [twin(e.lead) for _ in range(N)]
    out = race(
        [(lambda c=c: _post(c, f"{second.base}/client-risks/{sid}/pick", {})) for c in leads]
    )
    assert Counter(r.status_code for r in out) == {201: 1, 409: N - 1}
    assert (
        db.scalar(
            select(func.count())
            .select_from(AuditRisk)
            .where(AuditRisk.origin_client_risk_id.is_not(None))
        )
        == 1
    )

    # Withdrawing races with picking: exactly one of them wins.
    x = shared(second)[1]
    eid = next(i for i in ids if cl.get(i)["shares"] and cl.get(i)["label"] == x["entry"]["label"])
    out = race(
        [
            lambda: _post(leads[0], f"{second.base}/client-risks/{x['share_id']}/pick", {}),
            lambda: _post(admins[0], f"{cl.base}/{eid}/shares/{x['share_id']}/withdraw", {}),
        ]
    )
    assert sorted(r.status_code for r in out) in ([200, 404], [201, 409]), out

    # Completion races with sharing and with a new rating: whatever the order, nothing is
    # shared with an ended audit and the list agrees with the frozen register.
    rid = rated(second, "Late change", 1, 1)
    share(second)
    _review(db, second)
    version = second.risk(rid)["version"]
    rating = {
        "version": version,
        "kind": "inherent",
        "likelihood": 5,
        "impact": 5,
        "rationale": "Changed at the last moment.",
    }
    done = {"to_status": "COMPLETED"}
    out = race(
        [
            lambda: _post(reg.reviewer, f"/audits/{second.aid}/transitions", done),
            lambda: _post(leads[1], f"{second.base}/risks/{rid}/ratings", rating),
            lambda: _post(
                admins[1], f"{cl.base}/share", {"audit_id": second.aid, "entry_ids": [ids[2]]}
            ),
        ]
    )
    assert out[0].status_code == 200, out[0].text
    assert out[1].status_code in (200, 409) and out[2].status_code in (200, 409)
    db.expire_all()
    risk = db.get(AuditRisk, uuid.UUID(rid))
    entry = db.scalar(
        select(ClientRiskAssessment).where(ClientRiskAssessment.audit_risk_id == uuid.UUID(rid))
    )
    assert risk is not None and entry is not None
    assert entry.level == risk.inherent_level
    statuses = Counter(
        db.scalars(
            select(ClientRiskShare.status).where(ClientRiskShare.audit_id == uuid.UUID(second.aid))
        )
    )
    assert "SHARED" not in statuses


def test_two_updates_from_the_same_page(reg: Reg, db: Session) -> None:  # noqa: F811
    e = reg.e
    cl = Client(e.client_admin, e.client.id)
    rated(reg, "Ransomware", owner_user_id=str(e.client_admin.user.id))
    share(reg)
    finish(db, reg)
    x = cl.entry("Ransomware")
    clients = [twin(e.client_admin) for _ in range(N)]
    body = {"version": x["version"], "kind": "done", "body": "Plan carried out."}
    out = race([(lambda c=c: _post(c, f"{cl.base}/{x['id']}/updates", body)) for c in clients])
    assert Counter(r.status_code for r in out) == {201: 1, 409: N - 1}
    assert db.scalar(select(func.count()).select_from(ClientRiskUpdate)) == 1
