"""Sprint 08 — questionnaires under real concurrency on PostgreSQL.

Same method as tests/test_operations_concurrency.py: committed data, one HTTP client and
one database connection per thread, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_questionnaire_concurrency.py
"""

from __future__ import annotations

import os
from collections import Counter
from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditQuestionnaire, QuestionnaireEvent
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_questionnaires import new_template, publish
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6


def _put(s: LoggedIn, path: str, body: dict[str, Any]) -> Any:
    return s.client.put(f"{API}{path}", json=body, headers=s.headers())


def _post(s: LoggedIn, path: str, body: dict[str, Any]) -> Any:
    return s.client.post(f"{API}{path}", json=body, headers=s.headers())


def test_concurrent_answers_one_wins_per_version(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    aid = str(create_audit(eng)["id"])
    version = publish(eng.lead, new_template(eng.lead, eng.provider.id))
    r = eng.lead.post(
        f"/audits/{aid}/questionnaires",
        json={
            "template_version_id": version["id"],
            "due_date": str(date.today() + timedelta(days=7)),
            "send": True,
        },
    )
    assert r.status_code == 201, r.text
    qid = r.json()["id"]
    path = f"/audits/{aid}/questionnaires/{qid}/answers/access_policy"
    # First answer, N clients at once: one creates it, the others are stale.
    clients = [twin(eng.client_user) for _ in range(N)]
    calls = [
        (lambda c=c, i=i: _put(c, path, {"version": 0, "value": "yes" if i % 2 else "no"}))
        for i, c in enumerate(clients)
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {200: 1, 409: N - 1}, codes
    # Next change, N clients holding version 1: exactly one wins again.
    current = eng.client_user.get(f"/audits/{aid}/questionnaires/{qid}").json()
    a = next(x for x in current["answers"] if x["question_key"] == "access_policy")
    target = "na"
    calls = [
        (lambda c=c: _put(c, path, {"version": a["version"], "value": target})) for c in clients
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {200: 1, 409: N - 1}, codes
    answers = db.scalars(
        select(QuestionnaireEvent).where(
            QuestionnaireEvent.questionnaire_id == qid, QuestionnaireEvent.action == "answer"
        )
    ).all()
    assert len(answers) == 2  # one history row per accepted change, none for the losers
    # Concurrent submissions of the same version: one moves it, the rest are stale.
    v = eng.client_user.get(f"/audits/{aid}/questionnaires/{qid}").json()["version"]
    calls = [
        (lambda c=c: _post(c, f"/audits/{aid}/questionnaires/{qid}/submit", {"version": v}))
        for c in clients
    ]
    codes = Counter(r.status_code for r in race(calls))
    # The starter template has other required questions: every call is refused the same
    # way, and the questionnaire stays editable.
    assert codes == {422: N}, codes


def test_concurrent_questionnaires_get_distinct_numbers(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    aid = str(create_audit(eng)["id"])
    version = publish(eng.lead, new_template(eng.lead, eng.provider.id))
    clients = [twin(eng.lead) for _ in range(N)]
    body = {"template_version_id": version["id"], "due_date": str(date.today() + timedelta(days=7))}
    calls = [(lambda c=c: _post(c, f"/audits/{aid}/questionnaires", body)) for c in clients]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {201: N}, codes
    numbers = sorted(
        db.scalars(select(AuditQuestionnaire.number).where(AuditQuestionnaire.audit_id == aid))
    )
    assert numbers == list(range(1, N + 1))
