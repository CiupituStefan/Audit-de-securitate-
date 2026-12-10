"""Sprint 04.2 — emergency stops never report a stop as complete before it is.

A STOPPED status is the platform's decision; the executor learns it at its next
progress report and needs time to abort what is in flight. The task's ``halt_state``
says what is actually known (awaiting the executor / confirmed / an operation that
ignored the stop), and nothing gathered around a stop becomes complete evidence.

Every level is exercised on a task that is really RUNNING on an enrolled executor:
task, audit, agent, organisation, platform. All executor calls go through the
production authentication (gateway secret, certificate, request signature, nonce).
"""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditEvent, TechnicalEvidence, TechnicalFinding, TechnicalTask
from tests.technical_helpers import (
    AgentClient,
    enroll,
    raw_result,
    ready_engagement,
    registration_token,
)
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_technical import create_task

TARGET = "portal.acme.example"
EXPIRED_CERT = {"days_remaining": -3, "not_after": "2026-01-01T00:00:00+00:00"}


def _setup(
    eng: Engagement, privileged: Any, monkeypatch: Any, client: Any
) -> tuple[Any, AgentClient]:  # noqa: F811
    ready = ready_engagement(eng, privileged, monkeypatch, public_test_cidr=None)
    agent = enroll(client, registration_token(eng.client_admin, eng.client.id, ["PASSIVE_RECON"]))
    return ready, agent


def _running(eng: Engagement, ready: Any, agent: AgentClient) -> tuple[str, str]:  # noqa: F811
    body = {"profile_key": "PASSIVE_RECON", "location": "agent", "asset_id": ready.asset["id"]}
    t = create_task(eng.lead, ready.audit_id, **body, agent_id=agent.agent_id)
    assert t.status_code == 201, t.text
    p = agent.post("/tasks/claim").json()["task"]["payload"]
    r = agent.post(f"/tasks/{p['task_id']}/start", {"execution_id": p["execution_id"]})
    assert r.json()["go"] is True, r.text
    return p["task_id"], p["execution_id"]


def _halt(eng: Engagement, ready: Any, task_id: str) -> str:  # noqa: F811
    r = eng.lead.get(f"/audits/{ready.audit_id}/technical/tasks/{task_id}")
    assert r.status_code == 200, r.text
    return str(r.json()["halt_state"])


def _report(
    agent: AgentClient, task_id: str, execution_id: str, termination: dict[str, Any] | None
) -> Any:
    body: dict[str, Any] = {
        "execution_id": execution_id,
        "results": [raw_result("tls.certificate", TARGET, EXPIRED_CERT)],
    }
    if termination is not None:
        body["termination"] = termination
    return agent.post(f"/tasks/{task_id}/results", body)


CONFIRMED = {
    "cancel_requested": True,
    "reason": "stopped",
    "worker_stopped": True,
    "stop_latency_ms": 140,
    "aborted_io": ["stopped"],
}


@pytest.mark.parametrize("level", ["task", "audit", "agent", "organization", "platform"])
def test_running_task_stop_is_confirmed_only_by_the_executor(
    level: str,
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
    monkeypatch: Any,
    client: Any,
    db: Session,
) -> None:
    ready, agent = _setup(eng, privileged, monkeypatch, client)
    task_id, execution_id = _running(eng, ready, agent)
    assert _halt(eng, ready, task_id) == "not_applicable"

    reason = {"reason": f"Stop at {level} level"}
    if level == "task":
        r = eng.lead.post(f"/audits/{ready.audit_id}/technical/tasks/{task_id}/stop", json=reason)
    elif level == "audit":
        r = eng.client_admin.post(f"/audits/{ready.audit_id}/technical/stop", json=reason)
    elif level == "agent":
        r = eng.client_admin.post(
            f"/organizations/{eng.client.id}/agents/{agent.agent_id}/stop", json=reason
        )
    elif level == "organization":
        r = eng.client_admin.post(f"/organizations/{eng.client.id}/technical/stop", json=reason)
    else:
        admin = privileged(None, None, platform_admin=True)
        r = admin.post("/admin/technical/stop", json={"scope": "platform", **reason})
    assert r.status_code == 200, r.text
    row = db.get(TechnicalTask, task_id)
    db.refresh(row)
    assert row is not None and row.status == "STOPPED"

    # Decided, not yet confirmed: the UI must not show the work as stopped.
    assert _halt(eng, ready, task_id) == "awaiting_executor"
    d = agent.post(f"/tasks/{task_id}/progress", {"execution_id": execution_id, "progress": 60})
    assert d.json()["go"] is False
    if level != "task":
        # Agent / organisation / platform stops also reach the executor's heartbeat.
        hb = agent.post("/heartbeat", {}).json()["stop_all"]
        assert hb is (level in ("agent", "organization", "platform"))

    r = _report(agent, task_id, execution_id, CONFIRMED)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "STOPPED" and r.json()["findings"] == 0
    assert _halt(eng, ready, task_id) == "executor_confirmed"
    ev = db.scalars(select(TechnicalEvidence).where(TechnicalEvidence.task_id == task_id)).one()
    assert ev.outcome == "incomplete"  # an expired certificate seen during a stop
    assert ev.provenance["reported_outcome"] == "success"  # what the executor claimed
    assert not db.scalars(select(TechnicalFinding)).first()
    halt = db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "technical.task_halt", AuditEvent.target_id == task_id
        )
    ).one()
    assert halt.outcome == "success"
    assert halt.details["halt_state"] == "executor_confirmed"
    assert halt.details["termination"]["stop_latency_ms"] == 140


def test_operation_that_ignored_the_stop_is_recorded_as_abandoned(
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
    monkeypatch: Any,
    client: Any,
    db: Session,
) -> None:
    ready, agent = _setup(eng, privileged, monkeypatch, client)
    task_id, execution_id = _running(eng, ready, agent)
    eng.lead.post(
        f"/audits/{ready.audit_id}/technical/tasks/{task_id}/stop", json={"reason": "Stop now"}
    )
    term = {**CONFIRMED, "worker_stopped": False, "stop_latency_ms": None}
    assert _report(agent, task_id, execution_id, term).status_code == 200
    assert _halt(eng, ready, task_id) == "operation_abandoned"
    halt = db.scalars(select(AuditEvent).where(AuditEvent.action == "technical.task_halt")).one()
    assert halt.outcome == "failure"
    events = [
        e["kind"]
        for e in eng.lead.get(f"/audits/{ready.audit_id}/technical/tasks/{task_id}").json()[
            "events"
        ]
    ]
    assert "halt_unconfirmed" in events and "halt_confirmed" not in events


def test_executor_side_deadline_is_never_complete_evidence(
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
    monkeypatch: Any,
    client: Any,
    db: Session,
) -> None:
    """The platform still sees RUNNING; the executor cancelled on its own deadline."""
    ready, agent = _setup(eng, privileged, monkeypatch, client)
    task_id, execution_id = _running(eng, ready, agent)
    term = {**CONFIRMED, "reason": "deadline", "aborted_io": ["deadline"]}
    r = _report(agent, task_id, execution_id, term)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "PARTIAL" and r.json()["findings"] == 0
    row = db.get(TechnicalTask, task_id)
    assert row is not None and row.block_reasons == ["executor_deadline"]
    assert row.result_summary["interrupted"] is True
    assert db.scalars(select(TechnicalEvidence)).one().outcome == "incomplete"
    assert _halt(eng, ready, task_id) == "executor_confirmed"


def test_stop_racing_with_completion_and_stop_before_start(
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
    monkeypatch: Any,
    client: Any,
    db: Session,
) -> None:
    ready, agent = _setup(eng, privileged, monkeypatch, client)
    # The executor finished and reports *after* the stop landed, without a
    # termination record (older agent): kept as incomplete, stop not confirmed.
    task_id, execution_id = _running(eng, ready, agent)
    eng.lead.post(
        f"/audits/{ready.audit_id}/technical/tasks/{task_id}/stop", json={"reason": "Race"}
    )
    r = _report(agent, task_id, execution_id, None)
    assert r.status_code == 200 and r.json()["status"] == "STOPPED"
    assert db.scalars(select(TechnicalEvidence)).one().outcome == "incomplete"
    assert _halt(eng, ready, task_id) == "unconfirmed"
    # Results can be submitted only once: a late duplicate cannot overwrite them.
    assert _report(agent, task_id, execution_id, CONFIRMED).status_code == 409

    # Stopped after the claim, before the start: nothing ran.
    body = {"profile_key": "PASSIVE_RECON", "location": "agent", "asset_id": ready.asset["id"]}
    t = create_task(eng.lead, ready.audit_id, **body, agent_id=agent.agent_id).json()
    p = agent.post("/tasks/claim").json()["task"]["payload"]
    eng.lead.post(
        f"/audits/{ready.audit_id}/technical/tasks/{t['id']}/stop", json={"reason": "Before"}
    )
    r = agent.post(f"/tasks/{t['id']}/start", {"execution_id": p["execution_id"]}).json()
    assert r["go"] is False
    assert _halt(eng, ready, t["id"]) == "nothing_started"


def test_termination_record_is_strictly_validated(
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
    monkeypatch: Any,
    client: Any,
) -> None:
    ready, agent = _setup(eng, privileged, monkeypatch, client)
    task_id, execution_id = _running(eng, ready, agent)
    for bad in (
        {**CONFIRMED, "reason": "operator said so"},
        {**CONFIRMED, "aborted_io": ["x"]},
        {**CONFIRMED, "stop_latency_ms": -1},
        {**CONFIRMED, "extra": "field"},
        {"cancel_requested": True},
    ):
        assert _report(agent, task_id, execution_id, bad).status_code == 422, bad
