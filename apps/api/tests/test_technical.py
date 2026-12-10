"""Sprint 04: technical audit engine — gate, task queue, agent API, evidence, findings.

Every executor call goes through the same checks as production (gateway secret,
certificate verification, current serial, request signature, timestamp, nonce). No
scan is performed here: results are submitted as an executor would submit them.
"""

from __future__ import annotations

import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import task_signing
from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.db.base import utcnow
from app.models import (
    AgentRegistrationToken,
    AuditAuthorization,
    AuditEvent,
    TechnicalEvidence,
    TechnicalTask,
)
from app.services import storage
from app.services.technical import pki
from tests.technical_helpers import (
    GATEWAY,
    AgentClient,
    cloud_token,
    enroll,
    make_csr,
    raw_result,
    ready_engagement,
    registration_token,
)
from tests.test_audits import Engagement, eng, link, privileged  # noqa: F401

API = "/api/v1"


def create_task(s: Any, aid: str, **body: Any):  # type: ignore[no-untyped-def]
    return s.post(f"/audits/{aid}/technical/tasks", json={"confirm": True, **body})


@pytest.fixture
def cloud(eng: Engagement, privileged: Any, client: Any) -> AgentClient:  # noqa: F811
    admin = privileged(None, None, platform_admin=True)
    token = cloud_token(
        admin, ["PASSIVE_RECON", "HTTP_SECURITY", "TLS_SECURITY", "LIMITED_TCP_CONNECTIVITY"]
    )
    return enroll(client, token)


def run_cloud_task(cloud: AgentClient, results: list[dict[str, Any]]) -> dict[str, Any]:
    env = cloud.post("/tasks/claim").json()["task"]
    assert env is not None
    assert task_signing.verify_envelope(env, cloud.enrollment["task_signing_keys"])
    p = env["payload"]
    r = cloud.post(f"/tasks/{p['task_id']}/start", {"execution_id": p["execution_id"]})
    assert r.json()["go"] is True, r.text
    r = cloud.post(
        f"/tasks/{p['task_id']}/results", {"execution_id": p["execution_id"], "results": results}
    )
    assert r.status_code == 200, r.text
    return {"payload": p, "result": r.json()}


# ---------------------------------------------------------------------------
# A. Authorization gate
# ---------------------------------------------------------------------------


def test_cloud_task_full_flow_and_signed_envelope(
    eng: Engagement,
    privileged,
    monkeypatch,
    cloud: AgentClient,
    db: Session,  # noqa: F811
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch)
    elig = eng.lead.get(
        f"/audits/{ready.audit_id}/technical/eligibility",
        params={"profile_key": "HTTP_SECURITY", "location": "cloud", "asset_id": ready.asset["id"]},
    ).json()
    assert elig["allowed"] is True, elig
    # Confirmation is mandatory.
    r = eng.lead.post(
        f"/audits/{ready.audit_id}/technical/tasks",
        json={"profile_key": "HTTP_SECURITY", "location": "cloud", "asset_id": ready.asset["id"]},
    )
    assert r.status_code == 422
    r = create_task(
        eng.lead,
        ready.audit_id,
        profile_key="HTTP_SECURITY",
        location="cloud",
        asset_id=ready.asset["id"],
    )
    assert r.status_code == 201, r.text
    task = r.json()
    assert task["status"] == "QUEUED" and task["executor_id"] is None

    env = cloud.post("/tasks/claim").json()["task"]
    p = env["payload"]
    assert p["task_id"] == task["id"] and p["executor_id"] == cloud.agent_id
    assert p["profile"] == {
        "key": "HTTP_SECURITY",
        "version": 1,
        "operations": ["http.headers", "http.redirects"],
    }
    assert p["targets"] == [
        {"asset_id": ready.asset["id"], "hostname": "portal.acme.example", "ip": "10.0.0.10"}
    ]
    assert p["organization_id"] == str(eng.client.id) and p["iss"] == "cyberaudit-pro"
    assert task_signing.verify_envelope(env, cloud.enrollment["task_signing_keys"])
    tampered = {**env, "payload": {**p, "targets": [{"ip": "10.0.0.20"}]}}
    assert not task_signing.verify_envelope(tampered, cloud.enrollment["task_signing_keys"])
    # Nothing else to claim.
    assert cloud.post("/tasks/claim").json()["task"] is None

    r = cloud.post(f"/tasks/{p['task_id']}/start", {"execution_id": p["execution_id"]})
    assert r.json() == {"go": True, "status": "RUNNING", "reasons": []}
    r = cloud.post(
        f"/tasks/{p['task_id']}/progress", {"execution_id": p["execution_id"], "progress": 50}
    )
    assert r.json()["go"] is True
    headers = {
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "content-security-policy": "default-src 'self'",
    }
    results = [
        raw_result(
            "http.headers",
            "portal.acme.example",
            {
                "url": "https://portal.acme.example/",
                "final_url": "https://portal.acme.example/",
                "status": 200,
                "headers": {**headers, "server": "nginx/1.18.0"},
                "cookies": [{"name": "sid", "secure": False, "httponly": True}],
            },
        ),
        raw_result(
            "http.redirects",
            "portal.acme.example",
            {
                "start_url": "http://portal.acme.example/",
                "chain": [],
                "final_url": "http://portal.acme.example/",
                "https_enforced": False,
                "redirect_blocked": None,
            },
        ),
    ]
    r = cloud.post(
        f"/tasks/{p['task_id']}/results", {"execution_id": p["execution_id"], "results": results}
    )
    assert r.status_code == 200, r.text
    assert r.json() == {"status": "COMPLETED", "evidence": 2, "findings": 3}

    detail = eng.lead.get(f"/audits/{ready.audit_id}/technical/tasks/{task['id']}").json()
    assert [e["kind"] for e in detail["events"]] == ["created", "claimed", "started", "results"]
    rules = {
        f["rule_id"] for f in eng.lead.get(f"/audits/{ready.audit_id}/technical/findings").json()
    }
    assert rules == {
        "http.version_disclosure",
        "http.cookie_without_secure",
        "http.no_https_redirect",
    }
    phases = [
        e.details["phase"]
        for e in db.scalars(
            select(AuditEvent).where(AuditEvent.action == "technical.gate").order_by(AuditEvent.id)
        )
    ]
    assert phases == ["create", "claim", "start", "progress"]


def test_gate_denies_unapproved_scope_unlisted_asset_and_wrong_profile(
    eng: Engagement,
    privileged,
    monkeypatch,
    db: Session,  # noqa: F811
) -> None:
    from tests.test_audits import create_audit, make_asset

    draft = create_audit(eng)["id"]
    asset = make_asset(eng.client_admin, eng.client)
    r = create_task(
        eng.lead, draft, profile_key="PASSIVE_RECON", location="cloud", asset_id=asset["id"]
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "testing.not_authorized"

    ready = ready_engagement(eng, privileged, monkeypatch)
    r = create_task(
        eng.lead,
        ready.audit_id,
        profile_key="PASSIVE_RECON",
        location="cloud",
        asset_id=ready.other_asset["id"],
    )
    assert r.status_code == 403
    denied = db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "technical.gate", AuditEvent.outcome == "denied"
        )
    ).all()
    assert any("asset_authorized" in e.details["failed_checks"] for e in denied)

    def failed(**params: Any) -> list[str]:
        r = eng.lead.get(f"/audits/{ready.audit_id}/technical/eligibility", params=params).json()
        return [c["code"] for c in r["checks"] if not c["passed"]]

    aid = ready.asset["id"]
    assert failed(profile_key="NOPE", location="cloud", asset_id=aid) == ["profile_known"]
    # Discovery runs only on agents and needs a network target.
    assert set(failed(profile_key="INTERNAL_ASSET_DISCOVERY", location="cloud", asset_id=aid)) >= {
        "profile_location",
        "profile_target_type",
    }
    # ZAP profile disabled by default (feature flag).
    assert "profile_enabled" in failed(
        profile_key="WEB_PASSIVE_ANALYSIS", location="cloud", asset_id=aid
    )
    # Port connectivity needs the client's explicit consent.
    assert failed(profile_key="LIMITED_TCP_CONNECTIVITY", location="cloud", asset_id=aid) == [
        "profile_client_consent"
    ]
    r = eng.client_admin.post(
        f"/audits/{ready.audit_id}/technical/consents",
        json={"profile_key": "LIMITED_TCP_CONNECTIVITY"},
    )
    assert r.status_code == 201, r.text
    assert (
        eng.lead.post(
            f"/audits/{ready.audit_id}/technical/consents",
            json={"profile_key": "LIMITED_TCP_CONNECTIVITY"},
        ).status_code
        == 403
    )
    assert failed(profile_key="LIMITED_TCP_CONNECTIVITY", location="cloud", asset_id=aid) == []


def test_cloud_scanner_refuses_private_targets_without_test_override(
    eng: Engagement,
    privileged,
    monkeypatch,  # noqa: F811
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch, public_test_cidr=None)
    r = eng.lead.get(
        f"/audits/{ready.audit_id}/technical/eligibility",
        params={"profile_key": "PASSIVE_RECON", "location": "cloud", "asset_id": ready.asset["id"]},
    ).json()
    assert [c["code"] for c in r["checks"] if not c["passed"]] == ["cloud_target_public"]


def test_gate_requires_role_assignment_and_tenant(
    eng: Engagement,
    privileged,
    monkeypatch,
    make_org,  # noqa: F811
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch)
    body = {"profile_key": "PASSIVE_RECON", "location": "cloud", "asset_id": ready.asset["id"]}
    # Client side may never request scans.
    assert create_task(eng.client_admin, ready.audit_id, **body).status_code == 403
    # Team-scoped auditor without a team role.
    assert create_task(eng.auditor, ready.audit_id, **body).status_code == 403
    # Lead-auditor role in the provider org but not working on this audit.
    other_lead = privileged(eng.provider, Role.LEAD_AUDITOR)
    r = other_lead.get(f"/audits/{ready.audit_id}/technical/eligibility", params=body).json()
    assert [c["code"] for c in r["checks"] if not c["passed"]] == ["requester_assigned"]
    assert create_task(other_lead, ready.audit_id, **body).status_code == 403
    # Technical specialist on the team may run it.
    spec = privileged(eng.provider, Role.AUDITOR)
    r = eng.lead.post(
        f"/audits/{ready.audit_id}/team",
        json={"user_id": str(spec.user.id), "role": "technical_specialist"},
    )
    assert r.status_code == 201, r.text
    assert create_task(spec, ready.audit_id, **body).status_code == 201
    # Another tenant does not even see the audit.
    stranger = privileged(make_org(OrganizationKind.PROVIDER, name="Other"), Role.ORG_ADMIN)
    assert create_task(stranger, ready.audit_id, **body).status_code == 404


def test_revoked_or_expired_authorization_makes_tasks_non_executable(
    eng: Engagement,
    privileged,
    monkeypatch,
    cloud: AgentClient,
    db: Session,  # noqa: F811
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch)
    body = {"profile_key": "PASSIVE_RECON", "location": "cloud", "asset_id": ready.asset["id"]}
    t1 = create_task(eng.lead, ready.audit_id, **body).json()
    t2 = create_task(eng.lead, ready.audit_id, **body).json()
    env = cloud.post("/tasks/claim").json()["task"]["payload"]
    assert env["task_id"] == t1["id"]
    assert cloud.post(f"/tasks/{t1['id']}/start", {"execution_id": env["execution_id"]}).json()[
        "go"
    ]

    # Authorization expires (validity moved to the past) -> the running task must stop.
    auth_row = db.get(AuditAuthorization, ready.authorization["id"])
    assert auth_row is not None
    original = (auth_row.valid_from, auth_row.valid_until)
    auth_row.valid_from = original[0] - timedelta(days=10)
    auth_row.valid_until = original[0] - timedelta(days=1)
    db.flush()
    r = cloud.post(
        f"/tasks/{t1['id']}/progress", {"execution_id": env["execution_id"], "progress": 10}
    ).json()
    assert r["go"] is False and r["status"] == "BLOCKED" and "authorization_valid" in r["reasons"]
    assert cloud.post("/tasks/claim").json()["task"] is None
    assert db.get(TechnicalTask, t2["id"]).status == "BLOCKED"  # type: ignore[union-attr]

    # Restored validity does not revive anything; a revocation blocks new tasks too.
    auth_row.valid_from, auth_row.valid_until = original
    db.flush()
    t3 = create_task(eng.lead, ready.audit_id, **body).json()
    r = eng.client_admin.post(
        f"/audits/{ready.audit_id}/authorizations/{ready.authorization['id']}/revoke",
        json={"reason": "Change freeze"},
    )
    assert r.status_code == 200, r.text
    assert cloud.post("/tasks/claim").json()["task"] is None
    assert db.get(TechnicalTask, t3["id"]).status == "BLOCKED"  # type: ignore[union-attr]
    assert db.get(TechnicalTask, t1["id"]).status == "BLOCKED"  # type: ignore[union-attr]
    assert create_task(eng.lead, ready.audit_id, **body).status_code == 403


def test_operational_limits_and_task_expiry(
    eng: Engagement,
    privileged,
    monkeypatch,
    cloud: AgentClient,
    db: Session,  # noqa: F811
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch)
    body = {"profile_key": "PASSIVE_RECON", "location": "cloud", "asset_id": ready.asset["id"]}
    monkeypatch.setattr(get_settings(), "technical_max_live_tasks_per_audit", 2)
    first = create_task(eng.lead, ready.audit_id, **body).json()
    assert create_task(eng.lead, ready.audit_id, **body).status_code == 201
    assert create_task(eng.lead, ready.audit_id, **body).status_code == 403
    # Expired before start: never delivered.
    row = db.get(TechnicalTask, first["id"])
    assert row is not None
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.flush()
    env = cloud.post("/tasks/claim").json()["task"]
    assert env["payload"]["task_id"] != first["id"]
    db.refresh(row)
    assert row.status == "EXPIRED"


# ---------------------------------------------------------------------------
# C. Agents: registration, identity, isolation, replay, stops
# ---------------------------------------------------------------------------


def test_registration_tokens_single_use_expiry_and_hash_only(
    eng: Engagement,
    client,
    db: Session,  # noqa: F811
) -> None:
    token = registration_token(eng.client_admin, eng.client.id, ["PASSIVE_RECON"])
    rows = db.scalars(select(AgentRegistrationToken)).all()
    assert all(token not in (r.token_hash or "") for r in rows) and len(rows[0].token_hash) == 64
    listing = eng.client_admin.get(f"/organizations/{eng.client.id}/agent-tokens").json()
    assert "token" not in listing[0]

    _, csr = make_csr()
    bad = client.post(
        f"{API}/agent/enroll", json={"token": "car_" + "x" * 40, "csr_pem": csr}, headers=GATEWAY
    )
    assert bad.status_code == 401
    # Without the gateway secret the API refuses even a valid token.
    assert (
        client.post(f"{API}/agent/enroll", json={"token": token, "csr_pem": csr}).status_code == 401
    )
    agent = enroll(client, token)
    assert agent.enrollment["organization_id"] == str(eng.client.id)
    reused = client.post(
        f"{API}/agent/enroll", json={"token": token, "csr_pem": csr}, headers=GATEWAY
    )
    assert reused.status_code == 401

    expired = registration_token(eng.client_admin, eng.client.id, ["PASSIVE_RECON"])
    for r in db.scalars(
        select(AgentRegistrationToken).where(AgentRegistrationToken.used_at.is_(None))
    ):
        r.expires_at = utcnow() - timedelta(minutes=1)
    db.flush()
    assert (
        client.post(
            f"{API}/agent/enroll", json={"token": expired, "csr_pem": csr}, headers=GATEWAY
        ).status_code
        == 401
    )
    reasons = {
        e.details.get("reason")
        for e in db.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "agent.enroll", AuditEvent.outcome == "failure"
            )
        )
    }
    assert {"token_unknown", "token_already_used", "token_expired"} <= reasons

    # Only client administrators manage agents; cloud-only profiles are refused.
    r = eng.client_user.post(
        f"/organizations/{eng.client.id}/agent-tokens",
        json={"name": "x1", "allowed_profiles": ["PASSIVE_RECON"]},
    )
    assert r.status_code == 403
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/agent-tokens",
        json={"name": "x2", "allowed_profiles": ["WEB_PASSIVE_ANALYSIS"]},
    )
    assert r.status_code == 422


def test_agent_request_authentication(eng: Engagement, client, db: Session) -> None:  # noqa: F811
    agent = enroll(client, registration_token(eng.client_admin, eng.client.id, ["PASSIVE_RECON"]))
    assert agent.post("/heartbeat", {"version": "0.4.0"}).status_code == 200

    # Replayed request (same nonce).
    nonce = "n" * 32
    assert agent.post("/heartbeat", {}, nonce=nonce).status_code == 200
    assert agent.post("/heartbeat", {}, nonce=nonce).status_code == 401
    # Stale timestamp.
    assert agent.post("/heartbeat", {}, ts=int(time.time()) - 3600).status_code == 401
    # Signed by another key (stolen certificate without the private key).
    assert (
        agent.post("/heartbeat", {}, key=ec.generate_private_key(ec.SECP256R1())).status_code == 401
    )
    # Certificate from a foreign CA.
    _foreign_key, foreign_cert = pki.generate_ca("Evil CA", 10)
    assert agent.post("/heartbeat", {}, cert_pem=foreign_cert).status_code == 401
    # Body tampered after signing.
    full = f"{API}/agent/heartbeat"
    headers = agent.headers("POST", full, b'{"version":"1"}')
    assert client.post(full, content=b'{"version":"2"}', headers=headers).status_code == 401
    # No gateway secret.
    headers = agent.headers("POST", full, b"{}")
    headers.pop("X-Agent-Gateway-Secret")
    assert client.post(full, content=b"{}", headers=headers).status_code == 401

    # Renewal replaces the certificate: the old one stops working.
    key2, csr2 = make_csr()
    r = agent.post("/certificate/renew", {"csr_pem": csr2})
    assert r.status_code == 200, r.text
    old_cert = agent.cert_pem
    renewed = AgentClient(client, key2, r.json()["certificate_pem"], agent.enrollment)
    assert renewed.post("/heartbeat", {}).status_code == 200
    assert agent.post("/heartbeat", {}, cert_pem=old_cert).status_code == 401

    reasons = {
        e.details.get("reason")
        for e in db.scalars(select(AuditEvent).where(AuditEvent.action == "agent.auth"))
    }
    assert {
        "replayed_nonce",
        "timestamp_skew",
        "request_signature_invalid",
        "certificate_untrusted",
        "gateway_secret",
        "certificate_superseded",
    } <= reasons


def test_local_agent_flow_isolation_revocation(
    eng: Engagement,
    privileged,
    monkeypatch,
    client,
    make_org,
    db: Session,  # noqa: F811
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch, public_test_cidr=None)
    agent = enroll(
        client,
        registration_token(
            eng.client_admin, eng.client.id, ["PASSIVE_RECON", "INTERNAL_ASSET_DISCOVERY"]
        ),
    )
    # Agent of another client organisation.
    other_client = make_org(OrganizationKind.CLIENT, name="Other client")
    link(db, eng.provider, other_client)
    other_admin = privileged(other_client, Role.CLIENT_ADMIN)
    foreign = enroll(client, registration_token(other_admin, other_client.id, ["PASSIVE_RECON"]))

    body = {"profile_key": "PASSIVE_RECON", "location": "agent", "asset_id": ready.asset["id"]}
    # The other client's agent cannot be targeted at this audit.
    assert (
        create_task(eng.lead, ready.audit_id, **body, agent_id=foreign.agent_id).status_code == 404
    )
    t = create_task(eng.lead, ready.audit_id, **body, agent_id=agent.agent_id)
    assert t.status_code == 201, t.text
    task = t.json()
    assert foreign.post("/tasks/claim").json()["task"] is None
    env = agent.post("/tasks/claim").json()["task"]["payload"]
    assert env["allowed_networks"] == ["10.0.0.0/24"] and env["excluded_networks"] == [
        "10.0.0.99/32"
    ]
    # The foreign agent cannot act on a task delivered to someone else.
    assert (
        foreign.post(
            f"/tasks/{task['id']}/start", {"execution_id": env["execution_id"]}
        ).status_code
        == 404
    )
    assert (
        agent.post(f"/tasks/{task['id']}/start", {"execution_id": str(uuid.uuid4())}).status_code
        == 409
    )
    assert (
        agent.post(f"/tasks/{task['id']}/start", {"execution_id": env["execution_id"]}).json()["go"]
        is True
    )

    # Discovery: only approved, attested, small IPv4 ranges.
    disc = {
        "profile_key": "INTERNAL_ASSET_DISCOVERY",
        "location": "agent",
        "agent_id": agent.agent_id,
    }
    assert (
        eng.client_admin.post(
            f"/audits/{ready.audit_id}/technical/consents",
            json={"profile_key": "INTERNAL_ASSET_DISCOVERY"},
        ).status_code
        == 201
    )
    for bad in ("10.0.0.0/16", "172.16.0.0/28", "10.0.0.99/32", "127.0.0.0/30", "10.0.0.0/33"):
        assert create_task(eng.lead, ready.audit_id, **disc, target_network=bad).status_code in (
            403,
            422,
        ), bad
    assert (
        create_task(eng.lead, ready.audit_id, **disc, target_network="10.0.0.0/28").status_code
        == 201
    )

    # Revocation: identity dead, live tasks stopped, nothing restarts.
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/agents/{agent.agent_id}/revoke",
        json={"reason": "Host decommissioned"},
    )
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    assert agent.post("/heartbeat", {}).status_code == 401
    statuses = {
        t.status
        for t in db.scalars(select(TechnicalTask).where(TechnicalTask.audit_id == ready.audit_id))
    }
    assert statuses == {"STOPPED"}
    assert create_task(eng.lead, ready.audit_id, **body, agent_id=agent.agent_id).status_code == 403
    # A provider cannot manage the client's agents.
    assert eng.lead.post(
        f"/organizations/{eng.client.id}/agents/{foreign.agent_id}/revoke", json={"reason": "x" * 5}
    ).status_code in (403, 404)


def test_emergency_stops_at_every_level(
    eng: Engagement,
    privileged,
    monkeypatch,
    cloud: AgentClient,
    db: Session,  # noqa: F811
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch)
    body = {"profile_key": "PASSIVE_RECON", "location": "cloud", "asset_id": ready.asset["id"]}

    # Task level: running task told to stop at next progress report.
    t = create_task(eng.lead, ready.audit_id, **body).json()
    p = cloud.post("/tasks/claim").json()["task"]["payload"]
    cloud.post(f"/tasks/{t['id']}/start", {"execution_id": p["execution_id"]})
    r = eng.lead.post(
        f"/audits/{ready.audit_id}/technical/tasks/{t['id']}/stop", json={"reason": "Client call"}
    )
    assert r.status_code == 200 and r.json()["status"] == "STOPPED"
    r = cloud.post(
        f"/tasks/{t['id']}/progress", {"execution_id": p["execution_id"], "progress": 20}
    ).json()
    assert r == {"go": False, "status": "STOPPED", "reasons": []}
    # Results gathered before the stop are kept but never become confirmed evidence.
    res = cloud.post(
        f"/tasks/{t['id']}/results",
        {
            "execution_id": p["execution_id"],
            "results": [
                raw_result("tls.certificate", "portal.acme.example", {"days_remaining": -3})
            ],
        },
    ).json()
    assert res["status"] == "STOPPED" and res["findings"] == 0
    assert db.scalars(select(TechnicalEvidence)).one().outcome == "incomplete"

    # Audit level (client side may stop too).
    t2 = create_task(eng.lead, ready.audit_id, **body).json()
    r = eng.client_admin.post(
        f"/audits/{ready.audit_id}/technical/stop", json={"reason": "Incident"}
    )
    assert r.status_code == 200 and r.json()["stopped_tasks"] == 1
    assert db.get(TechnicalTask, t2["id"]).status == "STOPPED"  # type: ignore[union-attr]
    assert create_task(eng.lead, ready.audit_id, **body).status_code == 403
    stop_id = r.json()["id"]
    assert (
        eng.client_user.post(
            f"/technical/stops/{stop_id}/lift", json={"reason": "ok now"}
        ).status_code
        == 403
    )
    assert (
        eng.client_admin.post(
            f"/technical/stops/{stop_id}/lift", json={"reason": "Resolved"}
        ).status_code
        == 200
    )
    assert db.get(TechnicalTask, t2["id"]).status == "STOPPED"  # type: ignore[union-attr]  # never restarted

    # Organisation level.
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/technical/stop", json={"reason": "Freeze"}
    )
    assert r.status_code == 200
    assert create_task(eng.lead, ready.audit_id, **body).status_code == 403
    eng.client_admin.post(f"/technical/stops/{r.json()['id']}/lift", json={"reason": "Over"})

    # Platform level.
    admin = privileged(None, None, platform_admin=True)
    t3 = create_task(eng.lead, ready.audit_id, **body).json()
    r = admin.post("/admin/technical/stop", json={"scope": "platform", "reason": "Kill switch"})
    assert r.status_code == 200 and r.json()["stopped_tasks"] == 1
    assert db.get(TechnicalTask, t3["id"]).status == "STOPPED"  # type: ignore[union-attr]
    assert cloud.post("/heartbeat", {}).json()["stop_all"] is True
    assert (
        eng.lead.post(
            "/admin/technical/stop", json={"scope": "platform", "reason": "x" * 5}
        ).status_code
        == 403
    )
    actions = {e.action for e in db.scalars(select(AuditEvent))}
    assert {"technical.emergency_stop", "technical.emergency_stop_lift"} <= actions


# ---------------------------------------------------------------------------
# D. Evidence
# ---------------------------------------------------------------------------


def test_evidence_integrity_access_and_storage_failures(
    eng: Engagement,
    privileged,
    monkeypatch,
    cloud: AgentClient,
    make_org,
    db: Session,  # noqa: F811
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch)
    body = {"profile_key": "TLS_SECURITY", "location": "cloud", "asset_id": ready.asset["id"]}
    create_task(eng.lead, ready.audit_id, **body)
    env = cloud.post("/tasks/claim").json()["task"]["payload"]
    tid, xid = env["task_id"], env["execution_id"]
    cloud.post(f"/tasks/{tid}/start", {"execution_id": xid})
    cert = raw_result(
        "tls.certificate", "portal.acme.example", {"days_remaining": 10, "hostname_match": True}
    )
    protos = raw_result(
        "tls.protocols", "portal.acme.example", {"protocols": {}}, outcome="incomplete"
    )

    # Integrity and scope of what the executor may report.
    assert (
        cloud.post(
            f"/tasks/{tid}/results",
            {"execution_id": xid, "results": [{**cert, "raw_sha256": "0" * 64}]},
        ).status_code
        == 422
    )
    assert (
        cloud.post(
            f"/tasks/{tid}/results",
            {"execution_id": xid, "results": [{**cert, "target": "evil.example"}]},
        ).status_code
        == 422
    )
    assert (
        cloud.post(
            f"/tasks/{tid}/results",
            {"execution_id": xid, "results": [{**cert, "operation": "tcp.connect"}]},
        ).status_code
        == 422
    )

    # Storage unavailable: nothing recorded, executor may retry.
    def broken(*a: Any, **k: Any) -> None:
        raise storage.StorageError("down")

    store = storage.get_document_store()
    monkeypatch.setattr(store, "put", broken)
    r = cloud.post(f"/tasks/{tid}/results", {"execution_id": xid, "results": [cert, protos]})
    assert r.status_code == 503 and db.scalars(select(TechnicalEvidence)).all() == []
    monkeypatch.undo()
    monkeypatch.setattr(get_settings(), "technical_test_public_cidrs", ["10.0.0.0/24"])
    r = cloud.post(f"/tasks/{tid}/results", {"execution_id": xid, "results": [cert, protos]})
    assert r.status_code == 200 and r.json() == {"status": "PARTIAL", "evidence": 2, "findings": 1}
    assert (
        cloud.post(f"/tasks/{tid}/results", {"execution_id": xid, "results": [cert]}).status_code
        == 409
    )

    evidence = eng.lead.get(f"/audits/{ready.audit_id}/technical/evidence").json()
    by_type = {e["check_type"]: e for e in evidence}
    assert by_type["tls.protocols"]["outcome"] == "incomplete"
    ev = by_type["tls.certificate"]
    assert (
        ev["source"] == "cloud" and ev["profile_key"] == "TLS_SECURITY" and len(ev["sha256"]) == 64
    )
    assert ev["provenance"]["executor_id"] == cloud.agent_id and ev["provenance"]["envelope_sha256"]
    r = eng.lead.get(f"/audits/{ready.audit_id}/technical/evidence/{ev['id']}/raw")
    assert r.status_code == 200 and r.headers["x-content-sha256"] == ev["sha256"]
    assert r.json() == {"days_remaining": 10, "hostname_match": True}
    assert (
        eng.lead.post(f"/audits/{ready.audit_id}/technical/evidence/{ev['id']}/verify").json()[
            "intact"
        ]
        is True
    )

    # Tampering with the stored object is detected.
    row = db.get(TechnicalEvidence, ev["id"])
    assert row is not None
    forged = store.keyring.encrypt(b'{"days_remaining":999}', row.storage_key.encode())
    store.backend.delete(row.storage_key)  # simulates an attacker with bucket access
    store.backend.put(row.storage_key, forged, retain_until=None)
    assert (
        eng.lead.post(f"/audits/{ready.audit_id}/technical/evidence/{ev['id']}/verify").json()[
            "intact"
        ]
        is False
    )
    assert (
        eng.lead.get(f"/audits/{ready.audit_id}/technical/evidence/{ev['id']}/raw").status_code
        == 409
    )

    # Raw evidence: provider side only; other tenants see nothing.
    assert eng.client_admin.get(f"/audits/{ready.audit_id}/technical/evidence").status_code == 403
    stranger = privileged(make_org(OrganizationKind.PROVIDER, name="Other"), Role.ORG_ADMIN)
    assert (
        stranger.get(f"/audits/{ready.audit_id}/technical/evidence/{ev['id']}/raw").status_code
        == 404
    )
    with pytest.raises(storage.StorageAccessDeniedError):
        store.get(uuid.uuid4(), row.storage_key)


# ---------------------------------------------------------------------------
# E. Findings
# ---------------------------------------------------------------------------


def test_findings_dedup_review_and_client_visibility(
    eng: Engagement,
    privileged,
    monkeypatch,
    cloud: AgentClient,  # noqa: F811
) -> None:
    ready = ready_engagement(eng, privileged, monkeypatch)
    body = {"profile_key": "TLS_SECURITY", "location": "cloud", "asset_id": ready.asset["id"]}
    raw = {
        "days_remaining": -2,
        "hostname_match": True,
        "key_type": "RSA",
        "key_bits": 1024,
        "signature_algorithm": "sha1WithRSAEncryption",
        "self_signed": False,
        "chain_trusted": True,
    }
    results = [
        raw_result("tls.certificate", "portal.acme.example", raw),
        raw_result(
            "tls.protocols",
            "portal.acme.example",
            {"protocols": {"TLSv1": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": None}},
        ),
    ]
    create_task(eng.lead, ready.audit_id, **body)
    run_cloud_task(cloud, results)
    create_task(eng.lead, ready.audit_id, **body)
    run_cloud_task(cloud, results)

    findings = eng.lead.get(f"/audits/{ready.audit_id}/technical/findings").json()
    by_rule = {f["rule_id"]: f for f in findings}
    assert set(by_rule) == {
        "tls.cert_expired",
        "tls.weak_key",
        "tls.sha1_signature",
        "tls.legacy_protocol",
    }
    expired = by_rule["tls.cert_expired"]
    assert expired["occurrences"] == 2 and len(expired["evidence_ids"]) == 2
    assert expired["status"] == "DETECTED" and expired["severity"] == "high"
    assert expired["asset_id"] == ready.asset["id"] and expired["cve"] is None
    assert by_rule["tls.legacy_protocol"]["params"] == {"protocols": ["TLSv1"]}

    # The client sees nothing until an auditor confirms.
    assert eng.client_admin.get(f"/audits/{ready.audit_id}/technical/findings").json() == []
    url = f"/audits/{ready.audit_id}/technical/findings/{expired['id']}/review"
    assert eng.client_admin.post(url, json={"status": "CONFIRMED", "note": "x"}).status_code == 403
    assert (
        eng.lead.post(url, json={"status": "CONFIRMED"}).status_code == 422
    )  # justification needed
    assert eng.lead.post(url, json={"status": "RESOLVED", "note": "n"}).status_code == 409
    r = eng.lead.post(url, json={"status": "CONFIRMED", "note": "Verified in browser"})
    assert r.status_code == 200 and r.json()["reviewed_by"]["id"] == str(eng.lead.user.id)
    rej = eng.lead.post(
        f"/audits/{ready.audit_id}/technical/findings/{by_rule['tls.sha1_signature']['id']}/review",
        json={"status": "REJECTED", "note": "Intermediate cert, not leaf"},
    )
    assert rej.json()["status"] == "REJECTED"
    visible = eng.client_admin.get(f"/audits/{ready.audit_id}/technical/findings").json()
    assert [f["rule_id"] for f in visible] == ["tls.cert_expired"] and visible[0][
        "evidence_ids"
    ] == []

    # Resolved then observed again -> REOPENED.
    assert (
        eng.lead.post(url, json={"status": "RESOLVED", "note": "Renewed"}).json()["status"]
        == "RESOLVED"
    )
    create_task(eng.lead, ready.audit_id, **body)
    run_cloud_task(cloud, results)
    again = {
        f["rule_id"]: f for f in eng.lead.get(f"/audits/{ready.audit_id}/technical/findings").json()
    }
    assert again["tls.cert_expired"]["status"] == "REOPENED"
    assert again["tls.sha1_signature"]["status"] == "REJECTED"  # auditor decision kept


def test_normalization_rules_are_factual() -> None:
    from app.services.technical.findings import observations

    assert observations("tls.certificate", {"days_remaining": 400, "hostname_match": True}) == []
    assert [o.rule_id for o in observations("tls.certificate", {"days_remaining": 20})] == [
        "tls.cert_expiring"
    ]
    dns = observations(
        "dns.security",
        {
            "spf": {"present": True, "all": "+all", "multiple": False},
            "dmarc": {"present": True, "policy": "none"},
            "caa": {"present": True},
            "dnssec": {"signed": True},
        },
    )
    assert {o.rule_id for o in dns} == {"dns.spf_permissive", "dns.dmarc_policy_none"}
    tcp = observations(
        "tcp.connect",
        {
            "ports": [
                {"port": 443, "state": "open", "service": "https"},
                {"port": 3389, "state": "open"},
                {"port": 23, "state": "filtered"},
            ]
        },
    )
    assert [(o.rule_id, o.params["port"]) for o in tcp] == [
        ("tcp.open_port", 443),
        ("tcp.risky_service_exposed", 3389),
    ]
    zap = observations(
        "web.passive",
        {
            "alerts": [
                {
                    "plugin_id": "10038",
                    "name": "CSP Header Not Set",
                    "risk": "Medium",
                    "confidence": "High",
                    "url": "https://x/",
                    "cwe_id": 693,
                    "reference": "https://owasp.org/x",
                },
                {
                    "plugin_id": "1",
                    "name": "FP",
                    "risk": "High",
                    "confidence": "False Positive",
                    "url": "https://x/",
                },
            ]
        },
    )
    assert (
        len(zap) == 1
        and zap[0].external_title == "CSP Header Not Set"
        and "CWE-693" in zap[0].references
    )
    assert all("cve" not in o.params for o in zap)
    disc = observations(
        "discovery.sweep",
        {"hosts": [{"ip": "10.0.0.10"}, {"ip": "10.0.0.7", "open_ports": [22]}]},
        known_ips={"10.0.0.10"},
    )
    assert [o.params["ip"] for o in disc] == ["10.0.0.7"]


def test_profiles_are_versioned_and_listed(eng: Engagement) -> None:  # noqa: F811
    profiles = {p["key"]: p for p in eng.lead.get("/technical/profiles").json()}
    assert set(profiles) == {
        "PASSIVE_RECON",
        "DNS_SECURITY",
        "TLS_SECURITY",
        "HTTP_SECURITY",
        "LIMITED_TCP_CONNECTIVITY",
        "WEB_PASSIVE_ANALYSIS",
        "INTERNAL_ASSET_DISCOVERY",
        # Sprint 05.1 (controlled update): read-only package inventory, agent only.
        "SOFTWARE_INVENTORY_READONLY",
    }
    inventory = profiles["SOFTWARE_INVENTORY_READONLY"]
    assert inventory["locations"] == ["agent"] and inventory["operations"] == ["inventory.packages"]
    assert all(p["version"] == 1 for p in profiles.values())
    assert profiles["INTERNAL_ASSET_DISCOVERY"]["locations"] == ["agent"]
    assert profiles["WEB_PASSIVE_ANALYSIS"]["enabled"] is False
    assert profiles["LIMITED_TCP_CONNECTIVITY"]["limits"]["ports"][:3] == [21, 22, 23]
    assert all("greenbone.scan" not in p["operations"] for p in profiles.values())


def test_audit_detail_exposes_technical_permission_hints(eng: Engagement) -> None:
    """UI hints only (Sprint 04 frontend); every technical endpoint re-checks them."""
    from tests.test_audits import create_audit

    aid = create_audit(eng)["id"]
    lead = eng.lead.get(f"/audits/{aid}").json()["permissions"]
    assert lead["technical_execute"] and lead["technical_stop"] and lead["review_findings"]
    assert not lead["technical_consent"]
    client = eng.client_admin.get(f"/audits/{aid}").json()["permissions"]
    assert client["technical_consent"] and client["technical_stop"]
    assert not client["technical_execute"] and not client["review_findings"]
    user = eng.client_user.get(f"/audits/{aid}").json()["permissions"]
    assert not any(user[k] for k in ("technical_execute", "technical_stop", "technical_consent"))
