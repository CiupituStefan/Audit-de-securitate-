"""Sprint 04.2 — the security log alone reconstructs a technical task, and holds no
secrets.

Every step of a task's life is an ``audit_events`` row correlated by ``target_id``
(the task id) and ``details.execution_id``, timestamped in UTC: created, gate checks
at every phase (authorization re-verified), claimed + signed (key id and payload hash,
never the key), started, stopped, halt confirmation, results (evidence ids, incomplete
outcomes, error codes). Agent offline / back online / revoked are recorded too.
"""

from __future__ import annotations

import json
import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.models import Agent, AuditEvent
from app.services.technical import agents as agent_svc
from tests.technical_helpers import (
    GATEWAY,
    enroll,
    raw_result,
    ready_engagement,
    registration_token,
)
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_halt_state import CONFIRMED, TARGET
from tests.test_technical import create_task


def test_task_timeline_is_reconstructable_from_the_audit_log(
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
    monkeypatch: Any,
    client: Any,
    db: Session,
    caplog: Any,
) -> None:
    caplog.set_level(logging.DEBUG)
    ready = ready_engagement(eng, privileged, monkeypatch, public_test_cidr=None)
    token = registration_token(eng.client_admin, eng.client.id, ["PASSIVE_RECON"])
    agent = enroll(client, token)
    body = {"profile_key": "PASSIVE_RECON", "location": "agent", "asset_id": ready.asset["id"]}
    task = create_task(eng.lead, ready.audit_id, **body, agent_id=agent.agent_id).json()
    env = agent.post("/tasks/claim").json()["task"]
    p = env["payload"]
    assert agent.post(f"/tasks/{task['id']}/start", {"execution_id": p["execution_id"]}).json()[
        "go"
    ]
    agent.post(f"/tasks/{task['id']}/progress", {"execution_id": p["execution_id"], "progress": 30})
    eng.lead.post(
        f"/audits/{ready.audit_id}/technical/tasks/{task['id']}/stop", json={"reason": "Timeline"}
    )
    agent.post(f"/tasks/{task['id']}/progress", {"execution_id": p["execution_id"], "progress": 40})
    agent.post(
        f"/tasks/{task['id']}/results",
        {
            "execution_id": p["execution_id"],
            "results": [
                raw_result("tls.certificate", TARGET, {"days_remaining": 10}),
                {
                    **raw_result("dns.records", TARGET, {}),
                    "outcome": "unknown",
                    "error_code": "operation_error",
                },
            ],
            "termination": CONFIRMED,
        },
    )

    rows = list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.target_id == task["id"])
            .order_by(AuditEvent.occurred_at, AuditEvent.id)
        )
    )
    timeline = [(r.action, r.details.get("phase"), r.outcome) for r in rows]
    assert timeline == [
        ("technical.task_create", None, "success"),
        ("technical.gate", "claim", "success"),
        ("technical.task_claim", None, "success"),
        ("technical.gate", "start", "success"),
        ("technical.task_start", None, "success"),
        ("technical.gate", "progress", "success"),
        ("technical.emergency_stop", None, "success"),
        # The progress report after the stop is refused without a new evaluation:
        # the task is already STOPPED (answered go=false, nothing re-opened).
        ("technical.task_result", None, "success"),
        ("technical.task_halt", None, "success"),
    ], timeline
    by = {r.action: r for r in rows}
    execution = p["execution_id"]
    for action in (
        "technical.task_claim",
        "technical.task_start",
        "technical.task_result",
        "technical.task_halt",
    ):
        assert by[action].details["execution_id"] == execution, action
    claim = by["technical.task_claim"].details
    assert claim["payload_sha256"] and claim["signing_key_id"] == env["key_id"]
    assert "signature" not in json.dumps(claim)
    # The create-time gate runs before the task exists: it is filed under the audit.
    create_gate = db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "technical.gate",
            AuditEvent.target_id == ready.audit_id,
            AuditEvent.details["phase"].astext == "create",
        )
    ).one()
    assert create_gate.outcome == "success" and create_gate.occurred_at <= rows[0].occurred_at
    stop = by["technical.emergency_stop"].details
    assert stop["scope"] == "task" and stop["stopped_tasks"] == 1
    result = by["technical.task_result"].details
    assert result["interrupted"] is True and len(result["evidence_ids"]) == 2
    assert result["outcomes"] == {"incomplete": 1, "unknown": 1}
    assert result["error_codes"] == ["operation_error"]
    # UTC timestamps, monotonic order.
    assert all(r.occurred_at.utcoffset() == timedelta(0) for r in rows)
    assert [r.occurred_at for r in rows] == sorted(r.occurred_at for r in rows)

    # Agent lifecycle: offline (once), back online, revoked.
    row = db.get(Agent, agent.agent_id)
    assert row is not None
    row.last_heartbeat_at = utcnow() - timedelta(
        seconds=get_settings().agent_offline_after_seconds + 60
    )
    db.commit()
    assert agent_svc.report_offline(db) == 1
    db.commit()
    assert agent_svc.report_offline(db) == 0  # once per offline period
    agent.post("/heartbeat", {})
    eng.client_admin.post(
        f"/organizations/{eng.client.id}/agents/{agent.agent_id}/revoke", json={"reason": "Done"}
    )
    actions = [
        r.action
        for r in db.scalars(
            select(AuditEvent)
            .where(AuditEvent.target_id == agent.agent_id)
            .order_by(AuditEvent.occurred_at, AuditEvent.id)
        )
    ]
    # Revocation also files an agent-level emergency stop (live tasks halted).
    assert actions[-4:] == [
        "agent.offline",
        "agent.online",
        "technical.emergency_stop",
        "agent.revoke",
    ], actions
    assert actions[0] == "agent.enroll"

    # No secret anywhere in the security log or the application log.
    everything = (
        json.dumps([(r.action, r.details) for r in db.scalars(select(AuditEvent))], default=str)
        + caplog.text
    )
    secrets = [
        token,
        GATEWAY["X-Agent-Gateway-Secret"],
        env["signature"],
        "PRIVATE KEY",
        get_settings().task_signing_key.get_secret_value(),
    ]
    for s in filter(None, secrets):
        assert s not in everything, s[:12]
    assert all(r.occurred_at.tzinfo is not None for r in db.scalars(select(AuditEvent)))
