"""Sprint 05.1 — software inventory: signed agent task, ingestion, provenance, matching
rule /2 and the security re-tests.

Every executor call goes through the production checks (gateway secret, certificate,
current serial, request signature, nonce) via ``tests/technical_helpers.py``. Results are
submitted the way the real agent submits them (``inventory.packages`` batches, see
``apps/agent/cyberaudit_agent/operations/inventory_ops.py``); the agent-side collection
itself is tested against real dpkg / rpm databases in ``apps/agent/tests``.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import task_signing
from app.core.rbac import OrganizationKind, Role
from app.core.vuln import DISTRO_RULE_VERSION, MATCH_RULE_VERSION, MatchClass, SoftwareSource
from app.models import TechnicalTask
from app.models.vulnerability import AssetSoftware, SoftwareInventoryCollection, VulnerabilityMatch
from app.services.vuln import distro_map
from app.services.vuln.matching import RangeView, SoftwareView, classify, upstream_version
from tests.technical_helpers import AgentClient, Ready, enroll, raw_result, ready_engagement
from tests.technical_helpers import registration_token as reg_token
from tests.test_audits import Engagement, eng, link, privileged  # noqa: F401
from tests.test_technical import create_task
from tests.test_vuln_workflow import ingest as ingest_feeds

PROFILE = "SOFTWARE_INVENTORY_READONLY"
HOST = "srv01.acme.example"


def _package(name: str, version: str | None, **kw: Any) -> dict[str, Any]:
    return {
        "manager": kw.pop("manager", "dpkg"),
        "name": name,
        "version": version,
        "arch": kw.pop("arch", "amd64"),
        "source_package": kw.pop("source_package", None),
        "distributor": kw.pop("distributor", "ubuntu"),
        **kw,
    }


def batches(
    packages: list[dict[str, Any]],
    *,
    status: str = "complete",
    size: int = 1000,
    collection_id: str | None = None,
    **extra: Any,
) -> list[dict[str, Any]]:
    """Raw results shaped exactly like the agent's ``inventory.packages`` output."""
    cid = collection_id or str(uuid.uuid4())
    chunks = [packages[i : i + size] for i in range(0, len(packages), size)] or [[]]
    collection = {
        "collection_id": cid,
        "status": status,
        "started_at": "2026-12-10T08:00:00+00:00",
        "host": {
            "target": HOST,
            "os_release": {"ID": "ubuntu", "VERSION_ID": "22.04", "SECRET": "never-kept"},
        },
        "sources": [{"manager": "dpkg", "status": "ok", "count": len(packages)}],
        "total_packages": len(packages),
        "truncated": False,
        "limits": {"max_items": 20000, "batch_size": size},
        **extra,
    }
    outcome = {"complete": "success", "partial": "incomplete", "unknown": "unavailable"}[status]
    return [
        raw_result(
            "inventory.packages",
            HOST,
            {"collection": {**collection, "batch": i + 1, "batches": len(chunks)}, "packages": c},
            outcome=outcome,
        )
        for i, c in enumerate(chunks)
    ]


@pytest.fixture
def setup(eng: Engagement, privileged, monkeypatch, client) -> tuple[Ready, AgentClient]:  # noqa: F811
    ready = ready_engagement(
        eng,
        privileged,
        monkeypatch,
        public_test_cidr=None,
        asset_type="server",
    )
    # The asset's hostname is the agent host.
    r = eng.client_admin.patch(
        f"/organizations/{eng.client.id}/assets/{ready.asset['id']}", json={"hostname": HOST}
    )
    assert r.status_code == 200, r.text
    ready.asset = r.json()
    agent = enroll(client, reg_token(eng.client_admin, eng.client.id, [PROFILE]))
    return ready, agent


def consent(e: Engagement, ready: Ready) -> None:
    r = e.client_admin.post(
        f"/audits/{ready.audit_id}/technical/consents", json={"profile_key": PROFILE}
    )
    assert r.status_code == 201, r.text


def run(
    e: Engagement, ready: Ready, agent: AgentClient, results: list[dict[str, Any]]
) -> dict[str, Any]:
    t = create_task(
        e.lead,
        ready.audit_id,
        profile_key=PROFILE,
        location="agent",
        asset_id=ready.asset["id"],
        agent_id=agent.agent_id,
    )
    assert t.status_code == 201, t.text
    env = agent.post("/tasks/claim").json()["task"]
    assert task_signing.verify_envelope(env, agent.enrollment["task_signing_keys"])
    p = env["payload"]
    assert p["profile"]["operations"] == ["inventory.packages"]
    assert p["limits"]["max_items"] == 20000
    assert agent.post(f"/tasks/{p['task_id']}/start", {"execution_id": p["execution_id"]}).json()[
        "go"
    ]
    r = agent.post(
        f"/tasks/{p['task_id']}/results", {"execution_id": p["execution_id"], "results": results}
    )
    assert r.status_code == 200, r.text
    return {"task": t.json(), "payload": p, "result": r.json()}


def collections(e: Engagement, ready: Ready) -> list[dict[str, Any]]:
    r = e.lead.get(f"/audits/{ready.audit_id}/technical/inventory-collections")
    assert r.status_code == 200, r.text
    return list(r.json())


def software(s: Any, org_id: Any, asset_id: str) -> dict[str, dict[str, Any]]:
    r = s.get(f"/organizations/{org_id}/assets/{asset_id}/software")
    assert r.status_code == 200, r.text
    return {
        f"{x['product']}@{x['version']}": x
        for x in r.json()
        if x["source"] == "agent_collected" and x["retired_at"] is None
    }


# ---------------------------------------------------------------------------
# Profile, authorisation and provenance
# ---------------------------------------------------------------------------


def test_inventory_profile_requires_consent_agent_and_server(
    eng: Engagement,
    setup,  # noqa: F811
) -> None:
    ready, agent = setup
    body = {"profile_key": PROFILE, "asset_id": ready.asset["id"], "agent_id": agent.agent_id}
    # Without the client's explicit consent for this profile: refused.
    r = create_task(eng.lead, ready.audit_id, location="agent", **body)
    assert r.status_code == 403
    consent(eng, ready)
    # Never from the cloud scanner (agent only).
    assert create_task(eng.lead, ready.audit_id, location="cloud", **body).status_code in (
        403,
        422,
    )
    # The client side cannot launch technical tasks.
    assert create_task(eng.client_admin, ready.audit_id, location="agent", **body).status_code in (
        403,
        404,
    )
    assert create_task(eng.lead, ready.audit_id, location="agent", **body).status_code == 201


def test_full_flow_provenance_and_collected_source(
    eng: Engagement,
    setup,
    db: Session,  # noqa: F811
) -> None:
    ready, agent = setup
    consent(eng, ready)
    pkgs = [
        _package("apache2", "2.4.52-1ubuntu4.6", source_package="apache2"),
        _package("libssl3", "3.0.2-0ubuntu1.10", source_package="openssl"),
        _package("bash", "5.1-6ubuntu1"),
        _package("libfoo", "1.0-1"),  # not in the curated map
    ] + [_package(f"lib{i}", f"1.{i}-1") for i in range(1500)]
    out = run(eng, ready, agent, batches(pkgs))
    assert out["result"]["status"] == "COMPLETED"

    [coll] = collections(eng, ready)
    task = db.get(TechnicalTask, out["task"]["id"])
    assert task is not None
    # Provenance comes from the task row, not from the payload.
    assert coll["status"] == "complete"
    assert coll["task_id"] == str(task.id)
    assert coll["audit_id"] == ready.audit_id
    assert coll["asset_id"] == ready.asset["id"]
    assert coll["organization_id"] == str(eng.client.id)
    assert coll["agent_id"] == agent.agent_id
    assert coll["scope_version_id"] == str(task.scope_version_id)
    assert coll["authorization_id"] == str(task.authorization_id)
    assert coll["agent_version"] == "0.4.0"
    assert coll["batches_expected"] == 2 and coll["batches_received"] == 2
    assert coll["received_packages"] == len(pkgs) == coll["created_count"]
    assert len(coll["sha256"]) == 64 and len(coll["evidence_ids"]) == 2
    assert coll["os_release"] == {"ID": "ubuntu", "VERSION_ID": "22.04"}  # unknown keys dropped

    items = software(eng.lead, eng.client.id, ready.asset["id"])
    apache = items["apache2@2.4.52-1ubuntu4.6"]
    assert apache["source"] == SoftwareSource.AGENT_COLLECTED.value
    assert apache["package_manager"] == "dpkg" and apache["architecture"] == "amd64"
    assert apache["distributor"] == "ubuntu" and apache["source_package"] == "apache2"
    assert apache["cpe_vendor"] == "apache" and apache["cpe_product"] == "http_server"
    assert apache["cpe_verified"] is False  # declared by the curated map, never verified
    assert apache["evidence"]["mapping"]["version"] == distro_map.map_version()
    prov = apache["evidence"]["provenance"]
    assert prov["task_id"] == str(task.id) and prov["agent_id"] == agent.agent_id
    assert prov["inventory_source"] == "dpkg" and prov["collection_status"] == "complete"
    assert items["libssl3@3.0.2-0ubuntu1.10"]["cpe_product"] == "openssl"
    assert items["libfoo@1.0-1"]["cpe"] is None
    assert items["libfoo@1.0-1"]["evidence"]["mapping"]["status"] == "unmapped"
    # The client can read the collected inventory of its own asset.
    assert "apache2@2.4.52-1ubuntu4.6" in software(
        eng.client_admin, eng.client.id, ready.asset["id"]
    )
    r = eng.client_admin.get(
        f"/organizations/{eng.client.id}/assets/{ready.asset['id']}/inventory-collections"
    )
    assert r.status_code == 200 and len(r.json()) == 1


def test_client_cannot_create_or_alter_collected_items(
    eng: Engagement,
    setup,  # noqa: F811
) -> None:
    ready, agent = setup
    consent(eng, ready)
    run(eng, ready, agent, batches([_package("apache2", "2.4.52-1ubuntu4.6")]))
    sw = software(eng.lead, eng.client.id, ready.asset["id"])["apache2@2.4.52-1ubuntu4.6"]
    base = f"/organizations/{eng.client.id}/assets/{ready.asset['id']}/software"
    # Nobody can create an "agent_collected" item through the API.
    for s in (eng.client_admin, eng.lead):
        r = s.post(base, json={"product": "x", "version": "1", "source": "agent_collected"})
        assert r.status_code == 403, r.text
    # The client cannot change, re-identify or retire a collected item.
    for body in (
        {"version": "9.9", "justification": "upgrade"},
        {"cpe": None, "justification": "x" * 3},
    ):
        assert eng.client_admin.patch(f"{base}/{sw['id']}", json=body).status_code == 403
    assert (
        eng.client_admin.post(f"{base}/{sw['id']}/retire", json={"note": "removed"}).status_code
        == 403
    )
    # Even the auditor cannot rewrite what the host reported.
    r = eng.lead.patch(f"{base}/{sw['id']}", json={"version": "2.4.99", "justification": "edit"})
    assert r.status_code == 409
    # The auditor may verify; the item stays "collected" with its provenance.
    r = eng.lead.post(
        f"{base}/{sw['id']}/verification",
        json={"cpe_verified": True, "version_verified": True, "method": "dpkg -l on console"},
    )
    assert r.status_code == 200, r.text
    after = r.json()
    assert after["source"] == "agent_collected" and after["cpe_verified"] is True
    assert after["evidence"]["version_verified"] is True
    assert after["evidence"]["provenance"] == sw["evidence"]["provenance"]


def test_recollection_version_change_retirement_and_partial(
    eng: Engagement,
    setup,
    db: Session,  # noqa: F811
) -> None:
    ready, agent = setup
    consent(eng, ready)
    ingest_feeds(db)
    first = [
        _package("apache2", "2.4.49-1ubuntu1", source_package="apache2"),
        _package("bash", "5.1-6ubuntu1"),
        _package("oldpkg", "1.0-1"),
    ]
    run(eng, ready, agent, batches(first))
    r = eng.lead.post(f"/audits/{ready.audit_id}/vulnerabilities/correlate")
    assert r.status_code == 200, r.text
    match = db.scalars(select(VulnerabilityMatch)).one()
    # Distribution version 2.4.49-1ubuntu1: upstream in range but backport possible.
    assert match.match_class == MatchClass.VERSION_AMBIGUOUS
    assert match.rule_version == DISTRO_RULE_VERSION
    assert match.evidence["reason"] == "distribution_version_backport_possible"
    assert match.status.value == "REQUIRES_REVIEW"  # a human decides

    # A partial collection never retires anything.
    run(eng, ready, agent, batches([_package("bash", "5.1-6ubuntu1")], status="partial"))
    live = software(eng.lead, eng.client.id, ready.asset["id"])
    assert {"apache2@2.4.49-1ubuntu1", "oldpkg@1.0-1"} <= set(live)
    assert collections(eng, ready)[0]["status"] == "partial"

    # A complete one: version change flags the match, missing package is retired.
    run(
        eng,
        ready,
        agent,
        batches(
            [
                _package("apache2", "2.4.52-1ubuntu4.6", source_package="apache2"),
                _package("bash", "5.1-6ubuntu1"),
            ]
        ),
    )
    latest = collections(eng, ready)[0]
    assert latest["status"] == "complete"
    assert (latest["updated_count"], latest["unchanged_count"], latest["retired_count"]) == (
        1,
        1,
        1,
    )
    live = software(eng.lead, eng.client.id, ready.asset["id"])
    assert set(live) == {"apache2@2.4.52-1ubuntu4.6", "bash@5.1-6ubuntu1"}
    db.refresh(match)
    assert match.needs_review is True and match.needs_review_reason == "version_changed"
    assert match.status.value not in ("CLOSED", "NOT_AFFECTED")  # never closed automatically
    old = db.scalars(select(AssetSoftware).where(AssetSoftware.product == "oldpkg")).one()
    assert old.retired_at is not None and old.retired_reason == "absent_from_complete_collection"


def test_bad_batches_and_records_make_the_collection_partial(
    eng: Engagement,
    setup,
    db: Session,  # noqa: F811
) -> None:
    ready, agent = setup
    consent(eng, ready)
    good = [_package(f"p{i}", "1.0-1") for i in range(3)]
    # Missing batch 2 of 2 (announced 1500 packages, 1000 received).
    results = batches(good + [_package(f"q{i}", "1.0-1") for i in range(1497)])[:1]
    run(eng, ready, agent, results)
    coll = collections(eng, ready)[0]
    assert coll["status"] == "partial"
    assert {"batch_missing", "package_count_mismatch"} <= set(coll["error_codes"])
    # Invalid records are skipped, not stored.
    bad = [
        _package("ok", "1.0-1"),
        {"manager": "pip", "name": "x", "version": "1"},
        {"manager": "dpkg", "name": "", "version": "1"},
        {"manager": "dpkg", "name": "x" * 500, "version": "1"},
        "not-an-object",
    ]
    run(eng, ready, agent, batches(bad))
    coll = collections(eng, ready)[0]
    assert coll["status"] == "partial" and "invalid_package_record" in coll["error_codes"]
    assert coll["received_packages"] == 1
    # "unknown" (no package manager) is recorded as such and retires nothing.
    run(eng, ready, agent, batches([], status="unknown"))
    coll = collections(eng, ready)[0]
    assert coll["status"] == "unknown" and coll["retired_count"] == 0
    assert db.scalars(
        select(AssetSoftware).where(
            AssetSoftware.product == "p0", AssetSoftware.retired_at.is_(None)
        )
    ).one()


def test_payload_cannot_forge_provenance_or_target(
    eng: Engagement,
    setup,
    privileged,
    make_org,
    db: Session,  # noqa: F811
) -> None:
    ready, agent = setup
    consent(eng, ready)
    other = make_org(OrganizationKind.CLIENT, name="Victim")
    forged = batches(
        [_package("apache2", "2.4.52-1")],
        organization_id=str(other.id),
        asset_id=str(uuid.uuid4()),
        audit_id=str(uuid.uuid4()),
    )
    run(eng, ready, agent, forged)
    coll = db.scalars(select(SoftwareInventoryCollection)).one()
    assert coll.organization_id == eng.client.id
    assert str(coll.asset_id) == ready.asset["id"]
    assert not db.scalars(
        select(AssetSoftware).where(AssetSoftware.organization_id == other.id)
    ).first()
    # A result for another host than the task's asset is refused outright.
    t = create_task(
        eng.lead,
        ready.audit_id,
        profile_key=PROFILE,
        location="agent",
        asset_id=ready.asset["id"],
        agent_id=agent.agent_id,
    ).json()
    p = agent.post("/tasks/claim").json()["task"]["payload"]
    agent.post(f"/tasks/{t['id']}/start", {"execution_id": p["execution_id"]})
    wrong = batches([_package("x", "1")])
    wrong[0]["target"] = "other.acme.example"
    r = agent.post(
        f"/tasks/{t['id']}/results", {"execution_id": p["execution_id"], "results": wrong}
    )
    assert r.status_code == 422
    # Operations outside the profile are refused.
    bad_op = raw_result("dns.records", HOST, {"a": []})
    r = agent.post(
        f"/tasks/{t['id']}/results", {"execution_id": p["execution_id"], "results": [bad_op]}
    )
    assert r.status_code == 422


def test_revocation_and_scope_change_block_inventory(
    eng: Engagement,
    setup,
    db: Session,  # noqa: F811
) -> None:
    ready, agent = setup
    consent(eng, ready)
    body = {
        "profile_key": PROFILE,
        "location": "agent",
        "asset_id": ready.asset["id"],
        "agent_id": agent.agent_id,
    }
    # Mandate (authorization) revoked after claim: start refused, no collection.
    t = create_task(eng.lead, ready.audit_id, **body).json()
    p = agent.post("/tasks/claim").json()["task"]["payload"]
    r = eng.client_admin.post(
        f"/audits/{ready.audit_id}/authorizations/{ready.authorization['id']}/revoke",
        json={"reason": "Change freeze"},
    )
    assert r.status_code == 200, r.text
    assert (
        agent.post(f"/tasks/{t['id']}/start", {"execution_id": p["execution_id"]}).json()["go"]
        is False
    )
    r = agent.post(
        f"/tasks/{t['id']}/results",
        {"execution_id": p["execution_id"], "results": batches([_package("a", "1")])},
    )
    assert r.status_code in (403, 409)
    assert create_task(eng.lead, ready.audit_id, **body).status_code == 403
    assert not db.scalars(select(SoftwareInventoryCollection)).first()


def test_revoked_agent_cannot_report(
    eng: Engagement,
    setup,
    db: Session,  # noqa: F811
) -> None:
    ready, agent = setup
    consent(eng, ready)
    t = create_task(
        eng.lead,
        ready.audit_id,
        profile_key=PROFILE,
        location="agent",
        asset_id=ready.asset["id"],
        agent_id=agent.agent_id,
    ).json()
    p = agent.post("/tasks/claim").json()["task"]["payload"]
    assert agent.post(f"/tasks/{t['id']}/start", {"execution_id": p["execution_id"]}).json()["go"]
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/agents/{agent.agent_id}/revoke",
        json={"reason": "Host decommissioned"},
    )
    assert r.status_code == 200
    r = agent.post(
        f"/tasks/{t['id']}/results",
        {"execution_id": p["execution_id"], "results": batches([_package("a", "1")])},
    )
    assert r.status_code == 401
    assert not db.scalars(select(SoftwareInventoryCollection)).first()


def test_agent_without_the_profile_gets_nothing(
    eng: Engagement,
    setup,
    client,  # noqa: F811
) -> None:
    ready, _agent = setup
    consent(eng, ready)
    other = enroll(client, reg_token(eng.client_admin, eng.client.id, ["PASSIVE_RECON"]))
    r = create_task(
        eng.lead,
        ready.audit_id,
        profile_key=PROFILE,
        location="agent",
        asset_id=ready.asset["id"],
        agent_id=other.agent_id,
    )
    assert r.status_code == 403
    assert other.post("/tasks/claim").json()["task"] is None


def test_cross_tenant_inventory_is_invisible(
    eng: Engagement,
    setup,
    privileged,
    make_org,
    db: Session,  # noqa: F811
) -> None:
    ready, agent = setup
    consent(eng, ready)
    run(eng, ready, agent, batches([_package("apache2", "2.4.52-1")]))
    other_client = make_org(OrganizationKind.CLIENT, name="Other client")
    link(db, eng.provider, other_client)
    other_admin = privileged(other_client, Role.CLIENT_ADMIN)
    base = f"/organizations/{eng.client.id}/assets/{ready.asset['id']}"
    for path in (f"{base}/software", f"{base}/inventory-collections"):
        assert other_admin.get(path).status_code in (403, 404)
    # Asset id manipulation: the other client's own URL with this asset id is 404.
    r = other_admin.get(
        f"/organizations/{other_client.id}/assets/{ready.asset['id']}/inventory-collections"
    )
    assert r.status_code == 404
    assert other_admin.get(
        f"/audits/{ready.audit_id}/technical/inventory-collections"
    ).status_code in (403, 404)


# ---------------------------------------------------------------------------
# Matching rule /2 (pure unit tests)
# ---------------------------------------------------------------------------


def _range(**kw: Any) -> RangeView:
    base = {
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "vendor": "apache",
        "product": "http_server",
        "version": "*",
        "update": "*",
        "vulnerable": True,
        "has_conditions": False,
    }
    return RangeView(**{**base, **kw})


def _sw(version: str | None, source: SoftwareSource, manager: str | None = None) -> SoftwareView:
    return SoftwareView(
        vendor="Apache",
        product="http_server",
        version=version,
        cpe_vendor="apache",
        cpe_product="http_server",
        cpe_verified=True,
        source=source,
        package_manager=manager,
    )


FIXED_IN_2455 = [_range(start_incl="2.4.0", end_excl="2.4.55")]


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("2.4.52-1ubuntu4.6", "2.4.52"),
        ("1:2.4.52-1ubuntu4.6", "2.4.52"),
        ("3.0.7-27.el9", "3.0.7"),
        ("1.2.13-r0", "1.2.13"),
        ("2.0.4", "2.0.4"),
        ("1.1.1f-1ubuntu2.20", "1.1.1f"),
        ("9.0.1+dfsg-1", "9.0.1"),
        ("2.36~rc1-1", "2.36"),
        ("", None),
        (None, None),
    ],
)
def test_upstream_version_extraction(version: str | None, expected: str | None) -> None:
    assert upstream_version(version) == expected


def test_upstream_rule_unchanged_for_declared_and_verified() -> None:
    declared = classify(_sw("2.4.52", SoftwareSource.CLIENT_DECLARED), FIXED_IN_2455)
    assert declared is not None and declared.match_class == MatchClass.POTENTIAL_MATCH
    assert declared.rule_version == MATCH_RULE_VERSION
    verified = classify(_sw("2.4.52", SoftwareSource.AUDITOR_VERIFIED), FIXED_IN_2455)
    assert verified is not None and verified.match_class == MatchClass.CONFIRMED_MATCH


def test_distribution_version_is_never_confirmed_nor_potential() -> None:
    # Upstream inside the range: a backport is possible -> ambiguous, human review.
    for source in (SoftwareSource.AGENT_COLLECTED, SoftwareSource.AUDITOR_VERIFIED):
        d = classify(_sw("2.4.52-1ubuntu4.6", source, "dpkg"), FIXED_IN_2455)
        assert d is not None
        assert d.match_class == MatchClass.VERSION_AMBIGUOUS
        assert d.reason == "distribution_version_backport_possible"
        assert d.rule_version == DISTRO_RULE_VERSION
        assert d.evaluations[0]["upstream_version"] == "2.4.52"
    # Exact distribution version string equal to the CVE version: still ambiguous.
    exact = [_range(version="2.4.49")]
    d = classify(_sw("2.4.49-1ubuntu1", SoftwareSource.AGENT_COLLECTED, "dpkg"), exact)
    assert d is not None and d.match_class == MatchClass.VERSION_AMBIGUOUS


def test_distribution_upstream_outside_range_and_other_cases() -> None:
    d = classify(_sw("2.4.57-2", SoftwareSource.AGENT_COLLECTED, "dpkg"), FIXED_IN_2455)
    assert d is not None and d.match_class == MatchClass.NOT_AFFECTED and d.confidence == "medium"
    # Non-numeric upstream (OpenSSL letter releases): ambiguous.
    d = classify(_sw("1.1.1f-1ubuntu2.20", SoftwareSource.AGENT_COLLECTED, "dpkg"), FIXED_IN_2455)
    assert d is not None and d.match_class == MatchClass.VERSION_AMBIGUOUS
    # Conditional configuration: requires review.
    cond = [_range(start_incl="2.4.0", end_excl="2.4.55", has_conditions=True)]
    d = classify(_sw("2.4.52-1", SoftwareSource.AGENT_COLLECTED, "dpkg"), cond)
    assert d is not None and d.match_class == MatchClass.REQUIRES_REVIEW
    # No version: insufficient evidence.
    d = classify(_sw(None, SoftwareSource.AGENT_COLLECTED, "rpm"), FIXED_IN_2455)
    assert d is not None and d.match_class == MatchClass.INSUFFICIENT_EVIDENCE


def test_distro_map_is_exact_and_versioned() -> None:
    assert distro_map.map_version() == "distro-cpe-map/2"  # Sprint 05.2 (verified entries)
    assert distro_map.identities("apache2") == [("apache", "http_server")]
    assert distro_map.identities("libssl3", "openssl") == [("openssl", "openssl")]
    assert distro_map.identities("libssl-dev-unknown", "openssl") == [("openssl", "openssl")]
    assert distro_map.identities("apache") == []  # no fuzzy match
    # Sprint 05.2: nginx:nginx removed (deprecated in NVD, in no CVE configuration),
    # f5:nginx_open_source added (NVD's identity for nginx CVEs from 2024).
    assert distro_map.identities("nginx") == [("f5", "nginx"), ("f5", "nginx_open_source")]
