"""Sprint 09 — the risk register under real concurrency on PostgreSQL.

Same method as tests/test_operations_concurrency.py: committed data, one HTTP client and
one database connection per thread, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_risk_concurrency.py
"""

from __future__ import annotations

import os
from collections import Counter
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.rbac import Role
from app.models import AuditRisk, RiskAcceptance, RiskRating, RiskRegister
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401
from tests.test_risks import new_methodology, publish

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6


def _post(s: LoggedIn, path: str, body: dict[str, Any]) -> Any:
    return s.client.post(f"{API}{path}", json=body, headers=s.headers())


def _setup(e: Engagement) -> tuple[str, dict[str, Any]]:
    aid = str(create_audit(e)["id"])
    version = publish(e.lead, new_methodology(e.lead, e.provider.id))
    return aid, version


def test_one_register_per_audit_and_distinct_risk_numbers(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    aid, version = _setup(eng)
    clients = [twin(eng.lead) for _ in range(N)]
    body = {"methodology_version_id": version["id"]}
    calls = [(lambda c=c: _post(c, f"/audits/{aid}/risk-register", body)) for c in clients]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {201: 1, 409: N - 1}, codes
    assert (
        db.scalar(
            select(func.count()).select_from(RiskRegister).where(RiskRegister.audit_id == aid)
        )
        == 1
    )
    calls = [
        (lambda c=c, i=i: _post(c, f"/audits/{aid}/risks", {"title": f"Risk number {i}"}))
        for i, c in enumerate(clients)
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {201: N}, codes
    numbers = sorted(db.scalars(select(AuditRisk.number).where(AuditRisk.audit_id == aid)))
    assert numbers == list(range(1, N + 1))


def test_concurrent_ratings_and_acceptance_requests_one_wins(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
) -> None:
    aid, version = _setup(eng)
    assert (
        eng.lead.post(
            f"/audits/{aid}/risk-register", json={"methodology_version_id": version["id"]}
        ).status_code
        == 201
    )
    r = eng.lead.post(
        f"/audits/{aid}/risks",
        json={"title": "Data leak", "owner_user_id": str(eng.client_admin.user.id)},
    )
    rid = r.json()["id"]
    v = r.json()["version"]
    clients = [twin(eng.lead) for _ in range(N)]
    body = {
        "version": v,
        "kind": "inherent",
        "likelihood": 5,
        "impact": 5,
        "rationale": "Agreed in the workshop.",
    }
    calls = [(lambda c=c: _post(c, f"/audits/{aid}/risks/{rid}/ratings", body)) for c in clients]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {200: 1, 409: N - 1}, codes
    assert (
        db.scalar(select(func.count()).select_from(RiskRating).where(RiskRating.risk_id == rid))
        == 1
    )
    reg = eng.lead.get(f"/audits/{aid}/risk-register").json()
    assert (
        eng.lead.post(
            f"/audits/{aid}/risk-register/share", json={"version": reg["version"]}
        ).status_code
        == 200
    )
    v = eng.lead.get(f"/audits/{aid}/risks/{rid}").json()["version"]
    owners = [twin(eng.client_admin) for _ in range(N)]
    body = {"version": v, "justification": "Cost is too high."}
    calls = [(lambda c=c: _post(c, f"/audits/{aid}/risks/{rid}/acceptance", body)) for c in owners]
    codes = Counter(r.status_code for r in race(calls))
    assert codes[200] == 1 and sum(codes.values()) == N and set(codes) <= {200, 409}, codes
    pending = db.scalar(
        select(func.count())
        .select_from(RiskAcceptance)
        .where(RiskAcceptance.risk_id == rid, RiskAcceptance.status == "PENDING")
    )
    assert pending == 1
    # Two reviewers deciding at the same time: one decision only.
    reviewers = []
    for _ in range(2):
        rv = privileged(eng.provider, Role.AUDITOR)
        assert (
            eng.lead.post(
                f"/audits/{aid}/team", json={"user_id": str(rv.user.id), "role": "reviewer"}
            ).status_code
            == 201
        )
        reviewers += [twin(rv) for _ in range(N // 2)]
    calls = [
        (
            lambda c=c, i=i: _post(
                c,
                f"/audits/{aid}/risks/{rid}/acceptance/decision",
                {"decision": "approve"}
                if i % 2
                else {"decision": "reject", "note": "Not acceptable now."},
            )
        )
        for i, c in enumerate(reviewers)
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes[200] == 1 and set(codes) <= {200, 409}, codes
    decided = db.scalar(
        select(func.count())
        .select_from(RiskAcceptance)
        .where(RiskAcceptance.risk_id == rid, RiskAcceptance.decided_at.is_not(None))
    )
    assert decided == 1
