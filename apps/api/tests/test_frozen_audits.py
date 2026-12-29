"""Sprint 16 (R86) — a completed or cancelled audit does not change.

Every write endpoint inside an audit is called on an ended audit: it answers 409
``audit.closed`` unless ``app/api/frozen.py`` lists it with a reason. A new endpoint is
covered by itself; one that should keep working must be added to the list on purpose.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.frozen import BASE, CHANGES_THE_AUDIT, STILL_WORKS, inside
from app.core.audit_domain import AuditStatus
from app.core.rate_limit import get_rate_limiter
from app.main import create_app
from app.models import Audit, TechnicalEvidence, TechnicalFinding, TechnicalTask
from tests.conftest import API, LoggedIn
from tests.test_reports import (  # noqa: F401
    TLS_RAW,
    Rep,
    cloud,
    create_task,
    eng,
    privileged,
    raw_result,
    rep,
)
from tests.test_route_guards import routes

WRITES = {"POST", "PUT", "PATCH", "DELETE"}


def endpoints() -> list[tuple[str, str]]:
    found = {
        (method, route.path)
        for route in routes(create_app())
        if BASE in route.path
        for method in route.methods & WRITES
    }
    assert len(found) > 80  # the application is really being read
    return sorted(found)


def end(db: Session, audit_id: str, to: AuditStatus) -> None:
    a = db.get(Audit, uuid.UUID(audit_id))
    assert a is not None
    a.status = to
    db.commit()


def call(s: LoggedIn, method: str, path: str, audit_id: str) -> Any:
    get_rate_limiter().reset()  # the limit counts first; here only the audit matters
    url = path.removeprefix(API).replace("{audit_id}", audit_id)
    url = re.sub(r"\{[^}]+\}", str(uuid.uuid4()), url)
    return s.client.request(method, f"{API}{url}", json={}, headers=s.headers())


def test_the_list_of_exceptions_names_real_endpoints_with_a_reason() -> None:
    real = {(m, inside(p)) for m, p in endpoints()}
    assert set(STILL_WORKS) <= real
    assert real >= CHANGES_THE_AUDIT
    assert all(reason.strip() for _, reason in STILL_WORKS.values())


@pytest.mark.parametrize("ended", [AuditStatus.COMPLETED, AuditStatus.CANCELLED])
def test_no_endpoint_changes_an_ended_audit(rep: Rep, db: Session, ended: AuditStatus) -> None:  # noqa: F811
    end(db, rep.audit_id, ended)
    for method, path in endpoints():
        key = (method, inside(path))
        r = call(rep.e.lead, method, path, rep.audit_id)
        if key in STILL_WORKS and ended in STILL_WORKS[key][0]:
            assert r.status_code != 409 or r.json()["error"]["code"] != "audit.closed", key
            continue
        assert r.status_code == 409, (key, r.status_code, r.text)
        assert r.json()["error"]["code"] == "audit.closed", (key, r.text)


def test_an_outsider_still_gets_404(rep: Rep, db: Session, privileged: Any, make_org: Any) -> None:  # noqa: F811
    from app.core.rbac import OrganizationKind, Role

    stranger = privileged(make_org(OrganizationKind.PROVIDER), Role.LEAD_AUDITOR)
    end(db, rep.audit_id, AuditStatus.COMPLETED)
    for method, path in endpoints():
        r = call(stranger, method, path, rep.audit_id)
        assert r.status_code == 404, (method, path, r.status_code, r.text)


def test_a_finding_cannot_be_reviewed_after_completion(rep: Rep, db: Session) -> None:  # noqa: F811
    """R86: until Sprint 16 this answered 200 and the client lost the finding."""
    fid = rep.findings["tls.cert_expired"]["id"]
    end(db, rep.audit_id, AuditStatus.COMPLETED)
    for body in (
        {"status": "REJECTED", "note": "Changed my mind."},
        {"status": "RESOLVED", "note": "The client says so.", "severity": "low"},
    ):
        r = rep.e.lead.post(f"/audits/{rep.audit_id}/technical/findings/{fid}/review", json=body)
        assert (r.status_code, r.json()["error"]["code"]) == (409, "audit.closed")
    url = f"/audits/{rep.audit_id}/technical/findings"
    seen = {f["id"]: f for f in rep.e.client_admin.get(url).json()}
    assert seen[fid]["status"] == "CONFIRMED" and seen[fid]["severity"] == "high"


def test_results_that_arrive_after_completion_change_no_finding(
    rep: Rep,  # noqa: F811
    db: Session,
    cloud: Any,  # noqa: F811
) -> None:
    """The scanner's answer is kept as interrupted evidence; findings stay as reported."""
    asset = db.scalar(
        select(TechnicalFinding.asset_id).where(
            TechnicalFinding.audit_id == uuid.UUID(rep.audit_id)
        )
    )
    body = {"profile_key": "TLS_SECURITY", "location": "cloud", "asset_id": str(asset)}
    r = create_task(rep.e.lead, rep.audit_id, **body)
    assert r.status_code == 201, r.text
    task_id = uuid.UUID(r.json()["id"])

    def state() -> Any:
        db.expire_all()
        return sorted(
            (str(f.id), f.status, f.severity, f.occurrences, f.last_seen_at)
            for f in db.scalars(select(TechnicalFinding))
        )

    before = state()
    p = cloud.post("/tasks/claim").json()["task"]["payload"]
    run = {"execution_id": p["execution_id"]}
    assert cloud.post(f"/tasks/{task_id}/start", run).json()["go"] is True
    end(db, rep.audit_id, AuditStatus.COMPLETED)
    found = raw_result("tls.certificate", "portal.acme.example", TLS_RAW)
    r = cloud.post(f"/tasks/{task_id}/results", {**run, "results": [found]})
    assert r.status_code < 500, r.text
    assert state() == before
    task = db.get(TechnicalTask, task_id)
    assert task is not None and task.status == "BLOCKED"
    assert task.block_reasons == ["audit_closed"]
    assert db.scalar(
        select(TechnicalEvidence.id).where(TechnicalEvidence.task_id == task_id).limit(1)
    )
