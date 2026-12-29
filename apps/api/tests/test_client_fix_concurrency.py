"""Sprint 16 — the client's list of problems to fix under real concurrency on PostgreSQL.

Same method as tests/test_client_risk_concurrency.py: committed data, one HTTP client and
one database connection per thread, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_client_fix_concurrency.py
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
from app.db.base import utcnow
from app.models import (
    Audit,
    ClientFix,
    ClientFixOccurrence,
    ClientFixShare,
    ClientFixUpdate,
    ClientFixVerification,
    Remediation,
    TechnicalFinding,
    VulnerabilityMatch,
)
from tests.conftest import API, LoggedIn
from tests.test_audits import create_audit
from tests.test_client_fixes import FINDING, Fixes, found_again, match_of, share, team_file
from tests.test_contestations import confirm_match
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401
from tests.test_reports import Rep, cloud, eng, privileged, rep  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6
DONE = {"to_status": "COMPLETED"}


def _post(s: LoggedIn, path: str, body: dict[str, Any]) -> Any:
    return s.client.post(f"{API}{path}", json=body, headers=s.headers())


def _set(db: Session, aid: str, to: AuditStatus) -> None:  # noqa: F811
    a = db.get(Audit, uuid.UUID(aid))
    assert a is not None
    a.status, a.status_changed_at = to, utcnow()
    db.commit()


def _second(rep: Rep) -> str:  # noqa: F811
    aid = str(create_audit(rep.e, title="Second audit")["id"])
    r = rep.e.lead.post(
        f"/audits/{aid}/team", json={"user_id": str(rep.reviewer.user.id), "role": "reviewer"}
    )
    assert r.status_code == 201, r.text
    return aid


def _count(db: Session, model: Any) -> int:  # noqa: F811
    return db.scalar(select(func.count()).select_from(model)) or 0


def test_completion_review_import_and_sharing(rep: Rep, db: Session) -> None:  # noqa: F811
    e = rep.e
    cl = Fixes(e.client_admin, e.client.id)
    confirm_match(rep)
    _set(db, rep.audit_id, AuditStatus.REVIEW)
    # A finding is rejected at the instant the audit is completed: whatever the order, the
    # list agrees with the frozen audit.
    fid = rep.findings[FINDING]["id"]
    leads = [twin(e.lead) for _ in range(N)]
    out = race(
        [
            lambda: _post(rep.reviewer, f"/audits/{rep.audit_id}/transitions", DONE),
            *(
                (
                    lambda c=c: _post(
                        c,
                        f"/audits/{rep.audit_id}/technical/findings/{fid}/review",
                        {"status": "REJECTED", "note": "Not a problem after all."},
                    )
                )
                for c in leads[:2]
            ),
        ]
    )
    assert out[0].status_code == 200, out[0].text
    assert {r.status_code for r in out[1:]} <= {200, 409}
    db.expire_all()
    row = db.get(TechnicalFinding, uuid.UUID(fid))
    entered = db.scalar(select(ClientFixOccurrence.id).where(ClientFixOccurrence.finding_id == fid))
    assert row is not None and (row.status == "CONFIRMED") is (entered is not None)

    # An audit completed without an intake, as before this sprint; many imports at once.
    second = _second(rep)
    found_again(db, rep, second)
    _set(db, second, AuditStatus.COMPLETED)
    admins = [twin(e.client_admin) for _ in range(N)]
    body = {"audit_id": second}
    out = race([(lambda c=c: _post(c, f"{cl.base}/import", body)) for c in admins])
    assert sorted(r.json()["count"] for r in out) == [0] * (N - 1) + [1]
    numbers = sorted(db.scalars(select(ClientFix.number)))
    assert numbers == [1, 2]

    # Sharing the same entries many times at once: one share each.
    third = _second(rep)
    ids = [x["id"] for x in cl.all()["entries"]]
    body = {"audit_id": third, "entry_ids": ids}  # type: ignore[dict-item]
    out = race([(lambda c=c: _post(c, f"{cl.base}/share", body)) for c in admins])
    assert sorted(r.json()["count"] for r in out) == [0] * (N - 1) + [2]

    # Completion races with sharing: nothing stays shared with an ended audit.
    fourth = _second(rep)
    _set(db, fourth, AuditStatus.REVIEW)
    body = {"audit_id": fourth, "entry_ids": ids}  # type: ignore[dict-item]
    out = race(
        [
            lambda: _post(rep.reviewer, f"/audits/{fourth}/transitions", DONE),
            *((lambda c=c: _post(c, f"{cl.base}/share", body)) for c in admins[:3]),
        ]
    )
    assert out[0].status_code == 200, out[0].text
    assert {r.status_code for r in out[1:]} <= {200, 409}
    db.expire_all()
    left = db.scalars(
        select(ClientFixShare.status).where(ClientFixShare.audit_id == uuid.UUID(fourth))
    ).all()
    assert set(left) <= {"UNUSED"}


def test_two_verifications_and_two_updates(rep: Rep, db: Session) -> None:  # noqa: F811
    e = rep.e
    cl = Fixes(e.client_admin, e.client.id)
    confirm_match(rep)
    _set(db, rep.audit_id, AuditStatus.REVIEW)
    r = _post(rep.reviewer, f"/audits/{rep.audit_id}/transitions", DONE)
    assert r.status_code == 200, r.text
    f, v = cl.of("finding"), cl.of("vulnerability")
    admins = [twin(e.client_admin) for _ in range(N)]
    leads = [twin(e.lead) for _ in range(N)]

    # The same page sent twice: one declaration.
    body = {"version": f["version"], "kind": "done", "body": "Certificate renewed."}
    out = race([(lambda c=c: _post(c, f"{cl.base}/{f['id']}/updates", body)) for c in admins])
    assert Counter(r.status_code for r in out) == {201: 1, 409: N - 1}
    assert _count(db, ClientFixUpdate) == 1

    # "Fixed" by several auditors at once: one of them closes the entry.
    proof = team_file(e.lead, rep.audit_id, f["id"]).json()["id"]
    body = {"result": "FIXED", "note": "Seen in the browser.", "file_ids": [proof]}
    url = f"/audits/{rep.audit_id}/client-fixes/{f['id']}/verifications"
    out = race([(lambda c=c: _post(c, url, body)) for c in leads])
    assert Counter(r.status_code for r in out) == {201: 1, 409: N - 1}
    assert _count(db, ClientFixVerification) == 1
    assert cl.get(f["id"])["status"] == "VERIFIED"

    # The entry and the vulnerability's own page at once: no deadlock, one truth.
    page = f"/audits/{rep.audit_id}/vulnerabilities/{rep.match_id}/remediation"
    out = race(
        [
            lambda: _post(
                admins[0],
                f"{cl.base}/{v['id']}/updates",
                {"version": v["version"], "kind": "done", "body": "Upgraded the server."},
            ),
            lambda: _post(
                admins[1], f"{page}/progress", {"status": "DECLARED_FIXED", "note": "Upgraded."}
            ),
            lambda: _post(admins[2], f"{page}/plan", {"measure": "Upgrade the server."}),
            lambda: _post(leads[0], f"{page}/request-retest", {"note": None}),
        ]
    )
    assert all(r.status_code < 500 for r in out), [r.text for r in out]
    assert sorted(r.status_code for r in out[:2])[0] in (200, 201)
    db.expire_all()
    m: VulnerabilityMatch = match_of(db, rep)
    rem = db.scalar(select(Remediation).where(Remediation.match_id == m.id))
    entry = cl.get(v["id"])
    assert m.status == "READY_FOR_RETEST" and entry["status"] == "DECLARED_FIXED"
    assert rem is not None and rem.measure == entry["plan"]
    assert share(cl, _second(rep), v["id"]).json() == {"count": 1}
