"""Sprint 15 (R53) — the role dashboards with much data.

* Always: the number of queries does not grow with the number of audits, and the figures
  are the right ones.
* On request: response times at the declared volume (200 audits, 20 000 tasks and
  findings, 5 000 client risks, 5 000 problems to fix), all for one lead and one client,
  which is the worst case.

      CA_RUN_VOLUME=1 pytest tests/test_dashboards_volume.py -s --no-cov

Everything is synthetic and is rolled back with the test.
"""

from __future__ import annotations

import os
import statistics
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import Connection, event, insert, text
from sqlalchemy.orm import Session

from app.core.audit_domain import AssetSource, AssetType, AuditStatus, Criticality, TeamRole
from app.core.client_fixes import FixKind, FixStatus
from app.core.contestations import ContestStatus, Grounds, TargetKind
from app.core.library import Classification, DocStatus, DocType
from app.core.operations import RemediationLifecycle, RequestKind, TaskPriority, TaskStatus
from app.core.rbac import Role
from app.core.risks import OrgRiskLevel, RegisterStatus, RiskStatus
from app.core.technical import Confidence, ExecutionLocation, FindingStatus, Severity
from app.core.vuln import (
    MatchClass,
    RemediationPriority,
    RemediationStatus,
    SoftwareSource,
    VulnStatus,
)
from app.db.base import utcnow
from app.models import (
    Asset,
    AssetSoftware,
    Audit,
    AuditRisk,
    AuditTask,
    AuditTeamMember,
    ClientFix,
    ClientFixOccurrence,
    ClientRisk,
    ClientRiskAssessment,
    DocumentRequest,
    FindingContestation,
    LibraryDocument,
    Remediation,
    RiskRegister,
    TechnicalFinding,
    Vulnerability,
    VulnerabilityMatch,
)
from tests.conftest import LoggedIn, owner_role
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_risks import new_methodology, publish

KINDS = ("platform", "lead", "reviewer", "client")
LEVELS = list(OrgRiskLevel)


def fill(
    db: Session, e: Engagement, reviewer: LoggedIn, methodology: uuid.UUID, n: range, per: int
) -> None:
    """The running audits numbered ``n``; each gets ``per`` tasks, ``per`` findings, half as many
    risks and a few of everything else."""
    today, now = date.today(), utcnow()
    lead, client = e.lead.user.id, e.client.id

    def add(model: Any, rows: list[dict[str, Any]]) -> None:
        db.execute(insert(model), rows)

    aids = [uuid.uuid4() for _ in n]
    tag = uuid.uuid4().hex[:6]
    add(
        Audit,
        [
            {
                "id": a,
                "reference": f"VOL-{tag}-{i}",
                "title": f"Audit {i}",
                "provider_organization_id": e.provider.id,
                "client_organization_id": client,
                "lead_auditor_id": lead,
                "status": AuditStatus.IN_PROGRESS,
                "end_date": today + timedelta(days=i % 60 - 10),
            }
            for i, a in enumerate(aids)
        ],
    )
    add(
        AuditTeamMember,
        [{"audit_id": a, "user_id": reviewer.user.id, "role": TeamRole.REVIEWER} for a in aids],
    )
    statuses = [TaskStatus.TODO, TaskStatus.IN_PROGRESS, TaskStatus.BLOCKED, TaskStatus.DONE]
    add(
        AuditTask,
        [
            {
                "audit_id": a,
                "client_organization_id": client,
                "title": f"Task {k}",
                "priority": TaskPriority.MEDIUM,
                "status": statuses[k % 4],
                "assignee_user_id": lead,
                "client_visible": k % 2 == 0,
                "due_date": today + timedelta(days=k % 40 - 5),
            }
            for a in aids
            for k in range(per)
        ],
    )
    findings = [(uuid.uuid4(), a, k) for a in aids for k in range(per)]
    add(
        TechnicalFinding,
        [
            {
                "id": f,
                "audit_id": a,
                "organization_id": client,
                "target": "10.0.0.1",
                "fingerprint": f"{k:064d}",
                "rule_id": "synthetic",
                "category": "network",
                "severity": Severity.MEDIUM,
                "confidence": Confidence.MEDIUM,
                "source": ExecutionLocation.CLOUD,
                "scanner": "synthetic",
                "status": FindingStatus.DETECTED if k % 2 else FindingStatus.CONFIRMED,
                "first_seen_at": now,
                "last_seen_at": now,
            }
            for f, a, k in findings
        ],
    )
    # Sprint 16: every confirmed finding is also an entry of the client's list.
    severities = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    fixes = [(uuid.uuid4(), f, a, k // 2) for f, a, k in findings if k % 2 == 0]
    add(
        ClientFix,
        [
            {
                "id": x,
                "organization_id": client,
                "number": n.start * len(fixes) // len(n) + i + 1,
                "kind": FixKind.FINDING,
                "identity": f"{x.hex}{x.hex}",
                "title": f"Problem {k}",
                "rule_id": "synthetic",
                "target": "10.0.0.1",
                "status": FixStatus.OPEN,
                "due_date": today - timedelta(days=1),
            }
            for i, (x, _, _, k) in enumerate(fixes)
        ],
    )
    add(
        ClientFixOccurrence,
        [
            {
                "client_fix_id": x,
                "organization_id": client,
                "audit_id": a,
                "finding_id": f,
                "severity": severities[k % 4],
                "left_as": FixStatus.OPEN,
                "concluded_at": now,
            }
            for x, f, a, k in fixes
        ],
    )
    asset, software = uuid.uuid4(), uuid.uuid4()
    add(
        Asset,
        [
            {
                "id": asset,
                "organization_id": client,
                "name": "Server",
                "asset_type": AssetType.SERVER,
                "environment": "production",
                "criticality": Criticality.HIGH,
                "source": AssetSource.CLIENT_DECLARED,
            }
        ],
    )
    add(
        AssetSoftware,
        [
            {
                "id": software,
                "organization_id": client,
                "asset_id": asset,
                "product": "synthetic",
                "source": SoftwareSource.CLIENT_DECLARED,
            }
        ],
    )
    few = max(per // 10, 1)
    cves = [uuid.uuid4() for _ in range(few)]
    base = uuid.uuid4().int % 10**9
    add(Vulnerability, [{"id": v, "cve_id": f"CVE-2099-{base + i}"} for i, v in enumerate(cves)])
    matches = [(uuid.uuid4(), a, v) for a in aids for v in cves]
    add(
        VulnerabilityMatch,
        [
            {
                "id": m,
                "organization_id": client,
                "audit_id": a,
                "asset_id": asset,
                "software_id": software,
                "vulnerability_id": v,
                "match_class": MatchClass.CONFIRMED_MATCH,
                "status": VulnStatus.CONFIRMED,
                "product": "synthetic",
                "version_source": SoftwareSource.CLIENT_DECLARED,
                "method": "synthetic",
                "confidence": "high",
                "rule_version": "synthetic",
                "matched_at": now,
                "last_correlated_at": now,
                "decided_by_user_id": lead,
            }
            for m, a, v in matches
        ],
    )
    add(
        Remediation,
        [
            {
                "organization_id": client,
                "match_id": m,
                "recommendation": "Update.",
                "priority": RemediationPriority.P2,
                "status": RemediationStatus.OPEN,
                "lifecycle_status": RemediationLifecycle.OPEN,
                "due_date": today - timedelta(days=1),
            }
            for m, _, _ in matches
        ],
    )
    # One contestation per audit, answered by the lead: the reviewer may decide it.
    first = {a: m for m, a, _ in reversed(matches)}
    add(
        FindingContestation,
        [
            {
                "audit_id": a,
                "client_organization_id": client,
                "number": 1,
                "target_kind": TargetKind.VULNERABILITY,
                "match_id": m,
                "target_label": "synthetic",
                "target_status": VulnStatus.CONFIRMED.value,
                "grounds": Grounds.OTHER,
                "statement": "Synthetic.",
                "status": ContestStatus.RESPONDED,
                "created_by_user_id": e.client_admin.user.id,
                "responded_by_user_id": lead,
                "response_due_on": today,
                "decision_due_on": today + timedelta(days=5),
            }
            for a, m in first.items()
        ],
    )
    add(
        DocumentRequest,
        [
            {
                "audit_id": a,
                "client_organization_id": client,
                "number": k + 1,
                "kind": RequestKind.DOCUMENT,
                "title": f"Request {k}",
                "due_date": today + timedelta(days=k - 1),
            }
            for a in aids
            for k in range(few)
        ],
    )
    add(
        LibraryDocument,
        [
            {
                "organization_id": client,
                "number": i + 1,
                "title": f"Document {i}",
                "doc_type": DocType.POLICY,
                "classification": Classification.INTERNAL,
                "status": DocStatus.ACTIVE,
                "review_date": today,
            }
            for i in n
        ],
    )
    registers = {a: uuid.uuid4() for a in aids}
    add(
        RiskRegister,
        [
            {
                "id": r,
                "audit_id": a,
                "client_organization_id": client,
                "methodology_version_id": methodology,
                "status": RegisterStatus.SHARED,
                "shared_at": now,
            }
            for a, r in registers.items()
        ],
    )
    half = per // 2
    risks = [(uuid.uuid4(), uuid.uuid4(), a, k) for a in aids for k in range(half)]
    add(
        AuditRisk,
        [
            {
                "id": r,
                "audit_id": a,
                "client_organization_id": client,
                "register_id": registers[a],
                "number": k + 1,
                "title": f"Risk {k}",
                "inherent_likelihood": 3,
                "inherent_impact": 3,
                "inherent_level": LEVELS[k % 4],
                "status": RiskStatus.IN_TREATMENT,
                "owner_user_id": e.client_admin.user.id,
                "due_date": today - timedelta(days=1),
            }
            for r, _, a, k in risks
        ],
    )
    add(
        ClientRisk,
        [
            {
                "id": c,
                "organization_id": client,
                "number": n.start * half + i + 1,
                "title": f"Risk {k}",
                "due_date": today - timedelta(days=1),
            }
            for i, (_, c, _, k) in enumerate(risks)
        ],
    )
    add(
        ClientRiskAssessment,
        [
            {
                "client_risk_id": c,
                "organization_id": client,
                "number": 1,
                "audit_id": a,
                "audit_risk_id": r,
                "level": LEVELS[k % 4],
                "inherent_level": LEVELS[k % 4],
                "outcome": RiskStatus.IN_TREATMENT,
                "methodology_version_id": methodology,
                "assessed_at": now,
            }
            for r, c, a, k in risks
        ],
    )


@contextmanager
def counted(connection: Connection) -> Iterator[list[str]]:
    out: list[str] = []

    def note(_c: Any, _cur: Any, statement: str, *_: Any) -> None:
        if statement.lstrip().upper().startswith("SELECT"):
            out.append(statement)

    event.listen(connection, "before_cursor_execute", note)
    try:
        yield out
    finally:
        event.remove(connection, "before_cursor_execute", note)


@pytest.fixture
def people(eng: Engagement, privileged) -> dict[str, LoggedIn]:  # type: ignore[no-untyped-def] # noqa: F811
    return {
        "platform": privileged(None, None, platform_admin=True),
        "lead": eng.lead,
        "reviewer": privileged(eng.provider, Role.AUDITOR),
        "client": eng.client_admin,
    }


def read(people: dict[str, LoggedIn], kind: str, db: Session) -> dict[str, Any]:
    db.expire_all()  # each request of a real API starts with an empty session
    r = people[kind].get(f"/dashboards/{kind}")
    assert r.status_code == 200, r.text
    return dict(r.json())


@pytest.fixture
def methodology(eng: Engagement) -> uuid.UUID:  # noqa: F811
    return uuid.UUID(publish(eng.lead, new_methodology(eng.lead, eng.provider.id))["id"])


def test_the_number_of_queries_does_not_grow(  # type: ignore[no-untyped-def]
    eng: Engagement,  # noqa: F811
    people,
    methodology: uuid.UUID,
    db: Session,
    connection: Connection,
) -> None:
    def measure() -> dict[str, int]:
        out = {}
        for kind in KINDS:
            with counted(connection) as q:
                read(people, kind, db)
            out[kind] = len(q)
        return out

    fill(db, eng, people["reviewer"], methodology, range(2), 20)
    before = measure()
    fill(db, eng, people["reviewer"], methodology, range(2, 12), 20)
    assert measure() == before


def test_the_figures_are_right(  # type: ignore[no-untyped-def]
    eng: Engagement,  # noqa: F811
    people,
    methodology: uuid.UUID,
    db: Session,
) -> None:
    fill(db, eng, people["reviewer"], methodology, range(3), 20)

    def counters(kind: str) -> dict[str, int]:
        return {c["key"]: c["value"] for c in read(people, kind, db)["counters"]}

    lead = counters("lead")
    # 3 audits; 20 tasks each, a quarter of them done and a quarter blocked.
    assert (lead["assigned_audits"], lead["open_tasks"], lead["blocked_tasks"]) == (3, 45, 15)
    # 10 risks each: low, medium, high, critical, low, ... = 4 above medium.
    assert (lead["risks_open"], lead["risks_high"], lead["risk_treatments_overdue"]) == (30, 12, 30)
    assert lead["findings_to_review"] == 30
    reviewer = counters("reviewer")
    assert (reviewer["audits"], reviewer["contestations_to_decide"]) == (3, 3)
    client = counters("client")
    assert (client["audits"], client["overdue_remediations"]) == (3, 6)
    assert (client["client_risks_open"], client["client_risks_high"]) == (30, 12)
    assert client["client_risks_overdue"] == 30
    # 10 problems each: low, medium, high, critical, low, ... = 4 above medium.
    assert (client["client_fixes_open"], client["client_fixes_high"]) == (30, 12)
    assert (client["client_fixes_overdue"], client["client_fixes_declared"]) == (30, 0)
    assert client["documents_to_review"] == 3

    rows = read(people, "client", db)["items"]["audits"]
    # The client counts only the tasks it may see: every second one, done or blocked never.
    assert [(r["tasks_total"], r["tasks_done"], r["progress"]) for r in rows] == [(10, 0, 0)] * 3
    rows = read(people, "lead", db)["items"]["audits"]
    assert [(r["tasks_total"], r["tasks_done"], r["blocked_tasks"]) for r in rows] == [
        (20, 5, 5)
    ] * 3
    ends = [r["end_date"] for r in rows]
    assert ends == sorted(ends)


@pytest.mark.skipif(
    os.environ.get("CA_RUN_VOLUME") != "1", reason="measurement: run with CA_RUN_VOLUME=1"
)
def test_response_times_at_the_declared_volume(  # type: ignore[no-untyped-def]
    eng: Engagement,  # noqa: F811
    people,
    methodology: uuid.UUID,
    db: Session,
    connection: Connection,
) -> None:
    started = time.perf_counter()
    fill(db, eng, people["reviewer"], methodology, range(200), 50)
    with owner_role(db):
        db.execute(text("ANALYZE"))
    print(f"\nprepared in {time.perf_counter() - started:.1f} s")
    for kind in KINDS:
        with counted(connection) as q:
            read(people, kind, db)
        times = []
        for _ in range(7):
            t = time.perf_counter()
            read(people, kind, db)
            times.append((time.perf_counter() - t) * 1000)
        print(
            f"{kind}: median {statistics.median(times):.0f} ms, "
            f"max {max(times):.0f} ms, {len(q)} queries"
        )
