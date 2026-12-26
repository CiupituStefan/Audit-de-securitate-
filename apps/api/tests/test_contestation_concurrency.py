"""Sprint 11 — contestations under real concurrency on PostgreSQL.

Same method as tests/test_operations_concurrency.py: committed data, one HTTP client and
one database connection per thread, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_contestation_concurrency.py
"""

from __future__ import annotations

import os
import uuid
from collections import Counter
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.rbac import Role
from app.core.technical import Confidence, ExecutionLocation, FindingStatus, Severity
from app.db.base import utcnow
from app.models import ContestationEvent, FindingContestation, TechnicalFinding
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6


def _post(s: LoggedIn, path: str, body: dict[str, Any], **headers: str) -> Any:
    return s.client.post(f"{API}{path}", json=body, headers={**s.headers(), **headers})


def _finding(db: Session, e: Engagement, aid: str, n: int) -> str:  # noqa: F811
    """A finding confirmed by the lead (inserted: no scan runs in this suite)."""
    f = TechnicalFinding(
        audit_id=uuid.UUID(aid),
        organization_id=e.client.id,
        target="portal.acme.example",
        fingerprint=f"{n:064d}",
        rule_id="tls.cert_expired",
        category="tls",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        status=FindingStatus.CONFIRMED,
        source=ExecutionLocation.CLOUD,
        scanner="test",
        params={},
        references=[],
        first_seen_at=utcnow(),
        last_seen_at=utcnow(),
        occurrences=1,
        reviewed_by_user_id=e.lead.user.id,
        reviewed_at=utcnow(),
    )
    db.add(f)
    db.commit()
    return str(f.id)


def _body(target: str) -> dict[str, Any]:
    return {
        "target_kind": "finding",
        "target_id": target,
        "grounds": "severity",
        "statement": "The service is reachable only from the management network.",
    }


def test_one_open_per_item_distinct_numbers_and_one_decision(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
) -> None:
    aid = str(create_audit(eng)["id"])
    base = f"/audits/{aid}/contestations"
    clients = [twin(eng.client_admin) for _ in range(N)]
    # The same finding, six requests at once: one contestation.
    first = _finding(db, eng, aid, 0)
    codes = Counter(
        r.status_code for r in race([lambda c=c: _post(c, base, _body(first)) for c in clients])
    )
    assert codes == {201: 1, 409: N - 1}, codes
    # Different findings: distinct, consecutive numbers.
    others = [_finding(db, eng, aid, i + 1) for i in range(N)]
    calls = [
        lambda c=c, t=t: _post(c, base, _body(t)) for c, t in zip(clients, others, strict=True)
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {201: N}, codes
    numbers = sorted(
        db.scalars(select(FindingContestation.number).where(FindingContestation.audit_id == aid))
    )
    assert numbers == list(range(1, N + 2))
    # The same Idempotency-Key: one contestation, returned to everyone.
    last = _finding(db, eng, aid, 100)
    calls = [
        lambda c=c: _post(c, base, _body(last), **{"Idempotency-Key": "contest-race-1"})
        for c in clients
    ]
    results = race(calls)
    assert Counter(r.status_code for r in results) == {201: 1, 200: N - 1}
    assert len({r.json()["id"] for r in results}) == 1

    # Two reviewers decide at once (and the client withdraws): exactly one wins.
    cid = db.scalar(select(FindingContestation.id).where(FindingContestation.finding_id == first))
    r = _post(
        eng.lead,
        f"{base}/{cid}/respond",
        {"version": 1, "response": "The certificate was served to every client."},
    )
    assert r.status_code == 200, r.text
    version = r.json()["version"]
    reviewers = []
    for _ in range(2):
        who = privileged(eng.provider, Role.AUDITOR)
        r = eng.lead.post(
            f"/audits/{aid}/team", json={"user_id": str(who.user.id), "role": "reviewer"}
        )
        assert r.status_code == 201, r.text
        reviewers += [twin(who) for _ in range(2)]
    decision = {"version": version, "note": "Reviewed the evidence of both sides."}
    calls = [
        lambda s=s, i=i: _post(
            s,
            f"{base}/{cid}/decide",
            {**decision, "outcome": "DISMISSED"}
            if i % 2
            else {
                **decision,
                "outcome": "UPHELD",
                "change": {"kind": "severity", "severity": "low"},
            },
        )
        for i, s in enumerate(reviewers)
    ]
    calls.append(
        lambda: _post(
            clients[0],
            f"{base}/{cid}/withdraw",
            {"version": version, "note": "We accept the finding."},
        )
    )
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {200: 1, 409: len(calls) - 1}, codes
    c = db.get(FindingContestation, cid)
    f = db.get(TechnicalFinding, first)
    assert c is not None and f is not None
    db.refresh(c)
    db.refresh(f)
    # The finding changed exactly when the contestation was upheld.
    assert (f.severity == Severity.LOW) is (c.status.value == "UPHELD")
    closing = db.scalar(
        select(func.count())
        .select_from(ContestationEvent)
        .where(
            ContestationEvent.contestation_id == cid,
            ContestationEvent.action.in_(["decided", "withdrawn"]),
        )
    )
    assert closing == 1
