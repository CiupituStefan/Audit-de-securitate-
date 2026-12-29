"""Sprint 18 (R98): a deactivated organisation stops everything technical at once."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditEvent, TechnicalTask
from tests.technical_helpers import (
    API,
    GATEWAY,
    AgentClient,
    Ready,
    cloud_token,
    enroll,
    make_csr,
    ready_engagement,
    registration_token,
)
from tests.test_audits import Engagement, eng, privileged  # noqa: F401


class Setup:
    def __init__(self, e: Engagement, privileged: Any, monkeypatch: Any, client: Any) -> None:
        self.e = e
        self.client = client
        self.ready: Ready = ready_engagement(e, privileged, monkeypatch)
        self.admin = privileged(None, None, platform_admin=True)
        self.cloud: AgentClient = enroll(client, cloud_token(self.admin, ["HTTP_SECURITY"]))
        self.agent: AgentClient = enroll(
            client, registration_token(e.client_admin, e.client.id, ["PASSIVE_RECON"])
        )

    def task(self, location: str = "cloud") -> Any:
        body: dict[str, Any] = {"confirm": True, "asset_id": self.ready.asset["id"]}
        if location == "cloud":
            body |= {"profile_key": "HTTP_SECURITY", "location": "cloud"}
        else:
            body |= {
                "profile_key": "PASSIVE_RECON",
                "location": "agent",
                "agent_id": self.agent.agent_id,
            }
        return self.e.lead.post(f"/audits/{self.ready.audit_id}/technical/tasks", json=body)

    def active(self, org: Any, value: bool) -> Any:
        r = self.admin.patch(f"/admin/organizations/{org.id}", json={"is_active": value})
        assert r.status_code == 200, r.text
        return r.json()

    def status(self, db: Session, task_id: str) -> str:
        db.expire_all()
        return str(db.get(TechnicalTask, uuid.UUID(task_id)).status.value)  # type: ignore[union-attr]


@pytest.fixture
def s(eng: Engagement, privileged: Any, monkeypatch: Any, client: Any) -> Setup:  # noqa: F811
    return Setup(eng, privileged, monkeypatch, client)


@pytest.mark.parametrize("side", ["client", "provider"])
def test_queued_tasks_stop_and_none_can_be_requested(s: Setup, db: Session, side: str) -> None:
    org = s.e.client if side == "client" else s.e.provider
    queued = s.task()
    assert queued.status_code == 201, queued.text
    impact = s.admin.get(f"/admin/organizations/{org.id}/impact").json()
    assert impact == {
        "open_audits": 1,
        "valid_authorizations": 1,
        "active_agents": 1 if side == "client" else 0,
        "live_tasks": 1,
        "active_links": 1,
    }
    s.active(org, False)
    assert s.status(db, queued.json()["id"]) == "STOPPED"
    task = db.get(TechnicalTask, uuid.UUID(queued.json()["id"]))
    assert task is not None and task.stopped_by_user_id == s.admin.user.id
    assert task.events[-1].details["cause"] == "organization_deactivated"
    event = db.scalar(select(AuditEvent).where(AuditEvent.action == "organization.deactivate"))
    assert event is not None and event.details["stopped_tasks"] == 1
    assert s.cloud.post("/tasks/claim").json()["task"] is None
    # The firm's own members lose the audit; with an inactive client the gate refuses.
    assert s.task().status_code == (403 if side == "client" else 404)
    if side == "client":
        r = s.e.lead.get(
            f"/audits/{s.ready.audit_id}/technical/eligibility",
            params={
                "profile_key": "HTTP_SECURITY",
                "location": "cloud",
                "asset_id": s.ready.asset["id"],
            },
        ).json()
        assert r["allowed"] is False
        failed = [c["code"] for c in r["checks"] if not c["passed"]]
        assert failed == ["organizations_active"]

    # Reactivated: nothing resumes, a test has to be requested again.
    s.active(org, True)
    assert s.status(db, queued.json()["id"]) == "STOPPED"
    assert s.cloud.post("/tasks/claim").json()["task"] is None
    assert s.task().status_code == 201


@pytest.mark.parametrize("phase", ["claimed", "running"])
def test_delivered_and_running_tasks_are_told_to_stop(s: Setup, db: Session, phase: str) -> None:
    assert s.task().status_code == 201
    p = s.cloud.post("/tasks/claim").json()["task"]["payload"]
    body = {"execution_id": p["execution_id"]}
    if phase == "running":
        assert s.cloud.post(f"/tasks/{p['task_id']}/start", body).json()["go"] is True
    s.active(s.e.client, False)
    path = "start" if phase == "claimed" else "progress"
    extra = {} if phase == "claimed" else {"progress": 50}
    r = s.cloud.post(f"/tasks/{p['task_id']}/{path}", {**body, **extra}).json()
    assert r["go"] is False and r["status"] == "STOPPED"
    s.active(s.e.client, True)
    r = s.cloud.post(f"/tasks/{p['task_id']}/{path}", {**body, **extra}).json()
    assert r["go"] is False


def test_the_gate_alone_refuses_a_task_left_in_the_queue(s: Setup, db: Session) -> None:
    """The second safeguard: a task that somehow is still queued is not handed out."""
    tid = s.task().json()["id"]
    s.e.client.is_active = False
    db.commit()  # behind the service's back
    assert s.cloud.post("/tasks/claim").json()["task"] is None
    task = db.get(TechnicalTask, uuid.UUID(tid))
    assert task is not None
    db.refresh(task)
    assert task.status.value == "BLOCKED" and task.block_reasons == ["organizations_active"]


def test_agents_of_an_inactive_client_are_refused(
    s: Setup,
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    unused = registration_token(s.e.client_admin, s.e.client.id, ["PASSIVE_RECON"])
    assert s.agent.post("/heartbeat", {}).status_code == 200
    s.active(s.e.client, False)
    assert s.agent.post("/heartbeat", {}).status_code == 401
    assert s.agent.post("/tasks/claim").status_code == 401
    r = s.client.post(
        f"{API}/agent/enroll",
        json={"token": unused, "csr_pem": make_csr()[1], "version": "0.4.0"},
        headers=GATEWAY,
    )
    assert r.status_code == 401
    reasons = {
        e.details.get("reason")
        for e in db.scalars(
            select(AuditEvent).where(AuditEvent.action.in_(["agent.auth", "agent.enroll"]))
        )
    }
    assert "organization_inactive" in reasons
    # The platform's own executors keep working for other clients.
    assert s.cloud.post("/heartbeat", {}).status_code == 200
    # Not revoked: the same identity works again, and the token was not used up.
    s.active(s.e.client, True)
    assert s.agent.post("/heartbeat", {}).status_code == 200
    enroll(s.client, unused)


def test_only_platform_administrators_see_the_impact(s: Setup) -> None:
    path = f"/admin/organizations/{s.e.client.id}/impact"
    assert s.e.lead.get(path).status_code == 403
    assert s.e.client_admin.get(path).status_code == 403
    assert s.admin.get(f"/admin/organizations/{uuid.uuid4()}/impact").status_code == 404


def test_other_changes_stop_nothing(s: Setup, db: Session) -> None:
    tid = s.task().json()["id"]
    r = s.admin.patch(f"/admin/organizations/{s.e.client.id}", json={"name": "Acme Renamed"})
    assert r.status_code == 200
    s.active(s.e.client, True)  # already active
    assert s.status(db, tid) == "QUEUED"
