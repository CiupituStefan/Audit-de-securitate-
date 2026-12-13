"""Sprint 06.4 (R10): operational logs of executors, centralised only with consent.

* a local agent's logs are refused until a client administrator of its organisation
  opts in (audited, with a reason); the heartbeat tells the agent which applies;
* only the client administrator of that organisation can change the setting;
* events travel over the agent's signed channel; the platform recomputes each event
  id (altered content is refused), ingests a resent batch once, reports gaps and
  declared drops, and writes the events to its own log stream with agent and
  organisation ids;
* receipts are purged after 30 days.
"""

from __future__ import annotations

import json
import logging
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import AuditEvent
from app.models.technical import Agent, AgentLogReceipt
from app.services.technical import agent_logs
from tests.technical_helpers import AgentClient, cloud_token, enroll, registration_token
from tests.test_audits import Engagement, eng, privileged  # noqa: F401

REASON = "Client security policy allows central logs"


def _event(agent_id: str, seq: int, message: str, level: str = "INFO") -> dict[str, Any]:
    ts = f"2026-12-13T10:00:{seq % 60:02d}.000Z"
    name = "cyberaudit.agent"
    return {
        "seq": seq,
        "ts": ts,
        "level": level,
        "logger": name,
        "message": message,
        "event_id": agent_logs.event_id(agent_id, seq, ts, level, name, message),
    }


@pytest.fixture
def captured() -> Any:
    """Records of the agent-log logger (the application's logging setup may stop
    propagation to the root logger, so the handler is attached to it directly)."""
    records: list[logging.LogRecord] = []

    class _H(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    h = _H(level=logging.DEBUG)
    lg = logging.getLogger("cyberaudit.agentlog")
    old = lg.level
    # Alembic's fileConfig (migrations at session start) disables loggers that
    # already existed; the API process never runs it.
    lg.disabled = False
    lg.addHandler(h)
    lg.setLevel(logging.DEBUG)
    yield records
    lg.removeHandler(h)
    lg.setLevel(old)


@pytest.fixture
def local(eng: Engagement, client: Any) -> AgentClient:  # noqa: F811
    return enroll(client, registration_token(eng.client_admin, eng.client.id, ["PASSIVE_RECON"]))


def _toggle(session: Any, org_id: Any, enabled: bool, reason: str = REASON):  # type: ignore[no-untyped-def]
    return session.client.put(
        f"/api/v1/organizations/{org_id}/agent-log-centralization",
        json={"enabled": enabled, "reason": reason},
        headers=session.headers(),
    )


def test_local_agent_logs_refused_without_consent(local: AgentClient, eng: Engagement) -> None:  # noqa: F811
    assert local.post("/heartbeat", {"version": "0.6.4"}).json()["log_forwarding"] is False
    r = local.post("/logs", {"events": [_event(local.agent_id, 1, "agent started")]})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "agent.logs_disabled"
    got = eng.client_admin.get(f"/organizations/{eng.client.id}/agent-log-centralization")
    assert got.status_code == 200 and got.json() == {"enabled": False}


def test_only_client_admin_of_the_org_can_opt_in(
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    for who in (eng.client_user, eng.lead, eng.auditor):
        assert _toggle(who, eng.client.id, True).status_code in (403, 404)
    admin = privileged(None, None, platform_admin=True)
    assert _toggle(admin, eng.client.id, True).status_code in (403, 404)
    assert _toggle(eng.client_admin, eng.client.id, True, reason="short").status_code == 422
    r = _toggle(eng.client_admin, eng.client.id, True)
    assert r.status_code == 200 and r.json() == {"enabled": True}
    ev = db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "organization.agent_log_centralization_changed"
        )
    ).one()
    assert ev.details == {"enabled": True, "reason": REASON}
    assert ev.actor_user_id == eng.client_admin.user.id


def test_ingest_dedup_gaps_and_log_stream(
    local: AgentClient,
    eng: Engagement,  # noqa: F811
    db: Session,
    captured: list[logging.LogRecord],
) -> None:
    assert _toggle(eng.client_admin, eng.client.id, True).status_code == 200
    assert local.post("/heartbeat", {"version": "0.6.4"}).json()["log_forwarding"] is True
    aid = local.agent_id
    batch = [_event(aid, 2, "task received"), _event(aid, 1, "agent started")]
    if True:
        r = local.post("/logs", {"events": batch})
        assert r.status_code == 200, r.text
        assert r.json() == {"accepted": 2, "duplicates": 0, "last_seq": 2}
        # The same batch again (answer lost, agent retries): nothing ingested twice.
        again = local.post("/logs", {"events": batch})
        assert again.json() == {"accepted": 0, "duplicates": 2, "last_seq": 2}
        # Events 3-4 never arrive; 5 does, with 7 declared dropped by the agent.
        gap = local.post(
            "/logs",
            {"events": [_event(aid, 5, "renewal failed", level="CRITICAL")], "dropped": 7},
        )
        assert gap.json()["accepted"] == 1 and gap.json()["last_seq"] == 5
    records = captured
    shipped = [r for r in records if "seq" in r.agent_log]  # type: ignore[attr-defined]
    assert [r.agent_log["seq"] for r in shipped] == [1, 2, 5]  # type: ignore[attr-defined]
    assert all(r.agent_log["organization_id"] == str(eng.client.id) for r in records)  # type: ignore[attr-defined]
    assert all(r.agent_log["agent_id"] == aid for r in records)  # type: ignore[attr-defined]
    # As written to stdout (JSON, after redaction) for Vector -> Loki + WORM archive.
    from app.core.logs import JsonFormatter, RedactingFilter

    line = shipped[0]
    RedactingFilter().filter(line)
    out = json.loads(JsonFormatter("api", "test").format(line))
    assert out["logger"] == "cyberaudit.agentlog" and out["message"] == "agent started"
    assert out["agent_log"]["event_id"] == batch[1]["event_id"]
    crit = shipped[-1]
    assert crit.levelno == logging.ERROR and crit.agent_log["agent_level"] == "CRITICAL"  # type: ignore[attr-defined]
    gaps = [r.agent_log for r in records if "missing_from" in r.agent_log]  # type: ignore[attr-defined]
    assert gaps and gaps[0]["missing_from"] == 3 and gaps[0]["missing_to"] == 4
    assert any(r.agent_log.get("dropped") == 7 for r in records)  # type: ignore[attr-defined]
    receipts = db.scalars(select(AgentLogReceipt.seq).where(AgentLogReceipt.agent_id == aid)).all()
    assert sorted(receipts) == [1, 2, 5]


def test_altered_event_refused(local: AgentClient, eng: Engagement) -> None:  # noqa: F811
    assert _toggle(eng.client_admin, eng.client.id, True).status_code == 200
    ev = _event(local.agent_id, 1, "agent started")
    ev["message"] = "agent started (edited)"
    r = local.post("/logs", {"events": [ev]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "agent.log_invalid"
    # Another agent's event id cannot be replayed as this agent's.
    other = _event("00000000-0000-0000-0000-000000000000", 1, "agent started")
    assert local.post("/logs", {"events": [other]}).status_code == 422
    too_many = [_event(local.agent_id, i, "x") for i in range(1, 202)]
    assert local.post("/logs", {"events": too_many}).status_code == 422


def test_opt_out_stops_ingestion(local: AgentClient, eng: Engagement) -> None:  # noqa: F811
    assert _toggle(eng.client_admin, eng.client.id, True).status_code == 200
    assert local.post("/logs", {"events": [_event(local.agent_id, 1, "a")]}).status_code == 200
    assert _toggle(eng.client_admin, eng.client.id, False).status_code == 200
    assert local.post("/heartbeat", {"version": "0.6.4"}).json()["log_forwarding"] is False
    assert local.post("/logs", {"events": [_event(local.agent_id, 2, "b")]}).status_code == 403


def test_unsigned_or_foreign_requests_refused(local: AgentClient, client: Any) -> None:
    body = {"events": [_event(local.agent_id, 1, "a")]}
    # No client certificate / signature (not through the gateway as an agent).
    assert client.post("/api/v1/agent/logs", json=body).status_code == 401


def test_cloud_executor_needs_no_org_consent(
    privileged: Any,  # noqa: F811
    client: Any,
) -> None:
    admin = privileged(None, None, platform_admin=True)
    cloud = enroll(client, cloud_token(admin, ["PASSIVE_RECON"]))
    assert cloud.post("/heartbeat", {"version": "0.6.4"}).json()["log_forwarding"] is True
    r = cloud.post("/logs", {"events": [_event(cloud.agent_id, 1, "cloud executor started")]})
    assert r.status_code == 200 and r.json()["accepted"] == 1


def test_receipts_purged_after_30_days(local: AgentClient, eng: Engagement, db: Session) -> None:  # noqa: F811
    assert _toggle(eng.client_admin, eng.client.id, True).status_code == 200
    local.post("/logs", {"events": [_event(local.agent_id, i, "m") for i in (1, 2)]})
    db.execute(
        update(AgentLogReceipt)
        .where(AgentLogReceipt.seq == 1)
        .values(received_at=utcnow() - timedelta(days=31))
    )
    assert agent_logs.purge_receipts(db) == 1
    left = db.scalars(select(AgentLogReceipt.seq)).all()
    assert left == [2]
    assert db.get(Agent, local.agent_id) is not None
