"""Sprint 07 — audit operations under real concurrency on PostgreSQL.

Same method as tests/test_report_concurrency.py: committed data, one HTTP client and
one database connection per thread, all requests released at the same instant. Locks,
unique indexes and triggers are PostgreSQL's; nothing is mocked.

    CA_RUN_CONCURRENCY=1 pytest tests/test_operations_concurrency.py
"""

from __future__ import annotations

import os
from collections import Counter
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import CalendarAttendee, DocumentRequest, Message
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6


def _post(s: LoggedIn, path: str, body: dict[str, Any], key: str | None = None) -> Any:
    headers = s.headers()
    if key:
        headers["Idempotency-Key"] = key
    return s.client.post(f"{API}{path}", json=body, headers=headers)


@pytest.fixture
def audit(eng: Engagement) -> str:  # noqa: F811
    aid = create_audit(eng)["id"]
    r = eng.lead.post(
        f"/audits/{aid}/team", json={"user_id": str(eng.auditor.user.id), "role": "auditor"}
    )
    assert r.status_code == 201, r.text
    return str(aid)


def test_concurrent_overlapping_meetings_book_once(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,  # noqa: F811
) -> None:
    start = datetime.now(UTC).replace(microsecond=0) + timedelta(days=3)
    clients = [twin(eng.lead) for _ in range(N)]
    calls = [
        (
            lambda c=c, i=i: _post(
                c,
                f"/audits/{audit}/calendar",
                {
                    "kind": "technical_meeting",
                    "title": f"Walkthrough {i}",
                    "starts_at": (start + timedelta(minutes=10 * i)).isoformat(),
                    "ends_at": (start + timedelta(hours=2)).isoformat(),
                    "timezone": "Europe/Bucharest",
                    "attendee_ids": [str(eng.auditor.user.id)],
                },
            )
        )
        for i, c in enumerate(clients)
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {201: 1, 409: N - 1}, codes
    booked = db.scalar(
        select(func.count())
        .select_from(CalendarAttendee)
        .where(CalendarAttendee.user_id == eng.auditor.user.id)
    )
    assert booked == 1


def test_concurrent_task_transitions_one_wins(eng: Engagement, audit: str) -> None:  # noqa: F811
    r = eng.lead.post(
        f"/audits/{audit}/tasks",
        json={"title": "Concurrent task", "assignee_user_id": str(eng.auditor.user.id)},
    )
    assert r.status_code == 201, r.text
    task = r.json()
    clients = [twin(eng.lead) for _ in range(N)]
    calls = [
        (
            lambda c=c: _post(
                c,
                f"/audits/{audit}/tasks/{task['id']}/transition",
                {"version": task["version"], "status": "IN_PROGRESS"},
            )
        )
        for c in clients
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {200: 1, 409: N - 1}, codes
    history = eng.lead.get(f"/audits/{audit}/tasks/{task['id']}/history").json()
    assert [h["to_status"] for h in history if h["action"] == "status"] == ["IN_PROGRESS"]


def test_concurrent_requests_get_distinct_numbers(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,  # noqa: F811
) -> None:
    clients = [twin(eng.lead) for _ in range(N)]
    due = str(date.today() + timedelta(days=5))
    calls = [
        (
            lambda c=c, i=i: _post(
                c,
                f"/audits/{audit}/requests",
                {"kind": "document", "title": f"Document {i}", "due_date": due},
            )
        )
        for i, c in enumerate(clients)
    ]
    results = race(calls)
    assert all(r.status_code == 201 for r in results), [r.text for r in results]
    numbers = sorted(
        db.scalars(select(DocumentRequest.number).where(DocumentRequest.audit_id == audit))
    )
    assert numbers == list(range(1, N + 1))


def test_concurrent_idempotent_message_is_stored_once(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,  # noqa: F811
) -> None:
    conv = eng.lead.post(
        f"/audits/{audit}/conversations",
        json={"subject_type": "audit", "subject_id": audit, "title": "Concurrency thread"},
    ).json()
    clients = [twin(eng.client_admin) for _ in range(N)]
    calls = [
        (
            lambda c=c: _post(
                c,
                f"/audits/{audit}/conversations/{conv['id']}/messages",
                {"body": "Same message, retried"},
                key="retry-key-000001",
            )
        )
        for c in clients
    ]
    results = race(calls)
    assert {r.status_code for r in results} == {201}, [r.text for r in results]
    assert len({r.json()["id"] for r in results}) == 1
    stored = db.scalar(
        select(func.count()).select_from(Message).where(Message.conversation_id == conv["id"])
    )
    assert stored == 1


def test_clients_are_independent(eng: Engagement) -> None:  # noqa: F811
    # Sanity check of the harness: each twin is its own HTTP client.
    a, b = twin(eng.lead), twin(eng.lead)
    assert isinstance(a.client, TestClient) and a.client is not b.client
