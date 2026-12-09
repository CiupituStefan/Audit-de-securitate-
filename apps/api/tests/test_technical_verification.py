"""Sprint 04.1: operational security verification of the technical engine.

Cases that the Sprint 04 suite did not exercise explicitly:

* authorization revoked *after* a task was claimed (before start);
* an expired agent certificate (the CA signature and serial are still valid);
* cross-organisation access to every technical resource;
* forbidden targets (metadata, loopback, link-local) inside an approved local scope.

As in ``test_technical.py`` every executor call goes through the production checks
(gateway secret, certificate, current serial, request signature, timestamp, nonce).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind, Role
from app.db.base import utcnow
from app.models import AuditEvent, TechnicalTask
from app.services.technical import pki
from tests.technical_helpers import (
    AgentClient,
    enroll,
    raw_result,
    ready_engagement,
    registration_token,
)
from tests.test_audits import Engagement, eng, link, privileged  # noqa: F401
from tests.test_technical import cloud, create_task, run_cloud_task  # noqa: F401


def test_authorization_revoked_after_claim_blocks_start(
    eng: Engagement,
    privileged,
    monkeypatch,
    cloud: AgentClient,  # noqa: F811
    db: Session,
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch)
    body = {"profile_key": "PASSIVE_RECON", "location": "cloud", "asset_id": ready.asset["id"]}
    task = create_task(eng.lead, ready.audit_id, **body).json()
    env = cloud.post("/tasks/claim").json()["task"]["payload"]
    assert env["task_id"] == task["id"]

    r = eng.client_admin.post(
        f"/audits/{ready.audit_id}/authorizations/{ready.authorization['id']}/revoke",
        json={"reason": "Incident at the client"},
    )
    assert r.status_code == 200, r.text
    # The signed task is in the executor's hands, but the platform refuses to start it.
    r = cloud.post(f"/tasks/{task['id']}/start", {"execution_id": env["execution_id"]}).json()
    assert r["go"] is False
    # Nothing can be reported as a result either.
    r = cloud.post(
        f"/tasks/{task['id']}/results",
        {
            "execution_id": env["execution_id"],
            "results": [raw_result("dns.records", "portal.acme.example", {"a": []})],
        },
    )
    assert r.status_code in (403, 409), r.text
    row = db.get(TechnicalTask, task["id"])
    assert row is not None and row.started_at is None and row.status not in ("RUNNING", "COMPLETED")
    assert not db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "technical.task_result", AuditEvent.target_id == task["id"]
        )
    ).first()


def test_expired_agent_certificate_is_refused(
    eng: Engagement,
    client: Any,
    monkeypatch,
    db: Session,  # noqa: F811
) -> None:
    agent = enroll(client, registration_token(eng.client_admin, eng.client.id, ["PASSIVE_RECON"]))
    assert agent.post("/heartbeat", {}).status_code == 200
    # Same certificate, same serial, valid CA signature: only the clock has moved past
    # its validity (an agent that stayed offline too long).
    later = utcnow() + timedelta(days=400)
    monkeypatch.setattr(pki, "utcnow", lambda: later)
    assert agent.post("/heartbeat", {}).status_code == 401
    assert agent.post("/tasks/claim").status_code == 401
    reasons = [
        e.details.get("reason")
        for e in db.scalars(select(AuditEvent).where(AuditEvent.action == "agent.auth"))
    ]
    assert "certificate_expired" in reasons


def test_cross_organization_access_to_technical_resources(
    eng: Engagement,
    privileged,
    monkeypatch,
    cloud: AgentClient,  # noqa: F811
    client: Any,
    make_org,
    db: Session,
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch)
    body = {"profile_key": "PASSIVE_RECON", "location": "cloud", "asset_id": ready.asset["id"]}
    task = create_task(eng.lead, ready.audit_id, **body).json()
    run_cloud_task(cloud, [raw_result("dns.records", "portal.acme.example", {"a": []})])
    agent = enroll(client, registration_token(eng.client_admin, eng.client.id, ["PASSIVE_RECON"]))
    aid, cid = ready.audit_id, eng.client.id

    # Another audit firm and another client (linked to the same firm).
    other_provider = privileged(make_org(OrganizationKind.PROVIDER, name="Rival"), Role.ORG_ADMIN)
    other_client = make_org(OrganizationKind.CLIENT, name="Other client")
    link(db, eng.provider, other_client)
    other_admin = privileged(other_client, Role.CLIENT_ADMIN)

    reads = [
        f"/audits/{aid}/technical/tasks",
        f"/audits/{aid}/technical/tasks/{task['id']}",
        f"/audits/{aid}/technical/evidence",
        f"/audits/{aid}/technical/findings",
        f"/audits/{aid}/technical/stops",
        f"/audits/{aid}/technical/consents",
        f"/audits/{aid}/technical/eligibility?profile_key=PASSIVE_RECON&location=cloud"
        f"&asset_id={ready.asset['id']}",
        f"/organizations/{cid}/agents",
        f"/organizations/{cid}/agents/{agent.agent_id}",
        f"/organizations/{cid}/agent-tokens",
        "/admin/technical/cloud-executors",
    ]
    writes: list[tuple[str, dict[str, Any]]] = [
        (f"/audits/{aid}/technical/tasks", {**body, "confirm": True}),
        (f"/audits/{aid}/technical/tasks/{task['id']}/stop", {"reason": "not mine"}),
        (f"/audits/{aid}/technical/stop", {"reason": "not mine"}),
        (f"/audits/{aid}/technical/consents", {"profile_key": "LIMITED_TCP_CONNECTIVITY"}),
        (f"/organizations/{cid}/agents/{agent.agent_id}/revoke", {"reason": "not mine"}),
        (f"/organizations/{cid}/agents/{agent.agent_id}/stop", {"reason": "not mine"}),
        (
            f"/organizations/{cid}/agent-tokens",
            {"name": "x1", "allowed_profiles": ["DNS_SECURITY"]},
        ),
        (f"/organizations/{cid}/technical/stop", {"reason": "not mine"}),
        ("/admin/technical/stop", {"scope": "platform", "reason": "not mine"}),
    ]
    for outsider in (other_provider, other_admin):
        for path in reads:
            assert outsider.get(path).status_code in (403, 404), (outsider.user.email, path)
        for path, payload in writes:
            assert outsider.post(path, json=payload).status_code in (403, 404, 422), (
                outsider.user.email,
                path,
            )
    # Nothing changed: the agent is active, no stop exists, still one task.
    assert (
        eng.client_admin.get(f"/organizations/{cid}/agents/{agent.agent_id}").json()["status"]
        == "active"
    )
    assert eng.lead.get(f"/audits/{aid}/technical/stops").json() == []
    assert len(eng.lead.get(f"/audits/{aid}/technical/tasks").json()) == 1


def test_forbidden_targets_refused_even_inside_an_approved_local_scope(
    eng: Engagement,
    privileged,
    monkeypatch,
    client: Any,
    db: Session,  # noqa: F811
) -> None:
    # The client approved, authorized and attested a link-local range that contains the
    # cloud metadata address: every earlier layer accepts it, so this proves that the
    # technical network policy itself refuses the targets.
    ready = ready_engagement(
        eng,
        privileged,
        monkeypatch,
        public_test_cidr=None,
        network="169.254.169.0/24",
        asset_ip="169.254.169.254",
    )
    agent = enroll(
        client,
        registration_token(
            eng.client_admin, eng.client.id, ["PASSIVE_RECON", "INTERNAL_ASSET_DISCOVERY"]
        ),
    )
    assert (
        eng.client_admin.post(
            f"/audits/{ready.audit_id}/technical/consents",
            json={"profile_key": "INTERNAL_ASSET_DISCOVERY"},
        ).status_code
        == 201
    )
    before = db.scalars(select(TechnicalTask)).all()
    asset_task = {
        "profile_key": "PASSIVE_RECON",
        "location": "agent",
        "agent_id": agent.agent_id,
        "asset_id": ready.asset["id"],
    }
    r = eng.lead.get(f"/audits/{ready.audit_id}/technical/eligibility", params=asset_task)
    failed = [c["code"] for c in r.json()["checks"] if not c["passed"]]
    assert r.json()["allowed"] is False and failed == ["target_not_forbidden"], failed
    assert create_task(eng.lead, ready.audit_id, **asset_task).status_code == 403
    disc = {
        "profile_key": "INTERNAL_ASSET_DISCOVERY",
        "location": "agent",
        "agent_id": agent.agent_id,
    }
    for target in ("169.254.169.254/32", "169.254.169.0/28", "127.0.0.1/32", "0.0.0.0/32"):
        r = create_task(eng.lead, ready.audit_id, **disc, target_network=target)
        assert r.status_code in (403, 422), (target, r.text)
    assert db.scalars(select(TechnicalTask)).all() == before


def test_requester_is_rechecked_when_the_task_is_claimed(
    eng: Engagement,
    privileged,
    monkeypatch,
    cloud: AgentClient,  # noqa: F811
    db: Session,
) -> None:
    """The person who created the task must still be authorized when it executes."""
    ready = ready_engagement(eng, privileged, monkeypatch)
    spec = privileged(eng.provider, Role.AUDITOR)
    r = eng.lead.post(
        f"/audits/{ready.audit_id}/team",
        json={"user_id": str(spec.user.id), "role": "technical_specialist"},
    )
    assert r.status_code == 201, r.text
    member_id = next(m["id"] for m in r.json() if m["user"]["id"] == str(spec.user.id))
    body = {"profile_key": "PASSIVE_RECON", "location": "cloud", "asset_id": ready.asset["id"]}
    task = create_task(spec, ready.audit_id, **body)
    assert task.status_code == 201, task.text

    # Removed from the audit team before any executor picked the task up.
    removed = eng.lead.client.delete(
        f"/api/v1/audits/{ready.audit_id}/team/{member_id}", headers=eng.lead.headers()
    )
    assert removed.status_code == 204, removed.text
    assert cloud.post("/tasks/claim").json()["task"] is None
    row = db.get(TechnicalTask, task.json()["id"])
    assert row is not None
    db.refresh(row)
    assert row.status == "BLOCKED" and "requester_assigned" in (row.block_reasons or [])


def test_greenbone_stays_incomplete_even_with_the_feature_flag(
    eng: Engagement, monkeypatch
) -> None:
    """Turning the flag on must not expose a scanner that was never integrated."""
    from app.core.config import get_settings
    from app.core.technical import PROFILES, Operation

    monkeypatch.setattr(get_settings(), "greenbone_enabled", True)
    assert all(Operation.GREENBONE_SCAN not in p.operations for p in PROFILES)
    listed = eng.lead.get("/technical/profiles").json()
    assert all("greenbone.scan" not in p["operations"] for p in listed)
