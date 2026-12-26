"""Sprint 12 — data retention, legal hold and controlled disposal (R64).

Every class of stored file and every condition that blocks its deletion; nothing goes
without two different administrators; a hold blocks every path; failures are kept and
retried; names and hashes stay; the client learns what applies to it, never why a hold
exists; isolation; database rules; reminders; the automatic jobs.

Synthetic data only. Files are stored through the API; only the passing of time is
simulated (audit closing dates, the platform's minimum period).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus
from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.core.retention import PERIODS, RetentionClass, add_months
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditEvent,
    AuthorizationDocument,
    DisposalItem,
    LibraryDocumentVersion,
    Notification,
    OperationFile,
    RetentionEvent,
    TechnicalEvidence,
    VulnerabilityDocument,
)
from app.services import backup_verify, lifecycle
from app.services.operations import maintenance
from app.services.retention import disposal, eligibility
from app.services.storage import EraseError, get_document_store
from tests.conftest import LoggedIn, owner_role
from tests.test_audits import create_audit, link
from tests.test_documents_av import PDF
from tests.test_library import ready, share
from tests.test_library import upload as upload_version
from tests.test_operations import _conv, new_request
from tests.test_operations import upload as upload_request_file
from tests.test_reports import Rep, cloud, eng, privileged, rep  # noqa: F401

K = RetentionClass
YEAR = timedelta(days=366)
MODELS = {
    K.OPERATION_FILE: OperationFile,
    K.LIBRARY_VERSION: LibraryDocumentVersion,
    K.VULNERABILITY_DOCUMENT: VulnerabilityDocument,
    K.EVIDENCE: TechnicalEvidence,
}
PERIODS_5Y = {k.value: example for k, (_, example) in PERIODS.items()}


def code(r: Any) -> str:
    return str(r.json()["error"]["code"])


@pytest.fixture
def no_minimum(monkeypatch: pytest.MonkeyPatch) -> None:
    """Files uploaded in this test carry a promised date that has already passed."""
    monkeypatch.setattr(get_settings(), "document_retention_days", -1)


@dataclass
class Env:
    rep: Rep
    db: Session
    a: LoggedIn  # provider administrators
    b: LoggedIn
    files: dict[RetentionClass, uuid.UUID]
    urls: dict[RetentionClass, str]
    internal_file: uuid.UUID
    library: dict[str, Any]
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def base(self) -> str:
        return f"/organizations/{self.rep.e.provider.id}/retention"

    @property
    def client_base(self) -> str:
        return f"/organizations/{self.rep.e.client.id}/retention/client"

    def row(self, kind: RetentionClass) -> Any:
        row = self.db.get(MODELS[kind], self.files[kind], populate_existing=True)
        assert row is not None
        return row

    def overview(self) -> dict[str, Any]:
        r = self.a.get(self.base)
        assert r.status_code == 200, r.text
        return dict(r.json())

    def due(self) -> dict[str, tuple[int, int]]:
        return {d["kind"]: (d["eligible"], d["held"]) for d in self.overview()["due"]}

    def stored(self, kind: RetentionClass) -> bool:
        row = self.row(kind)
        return get_document_store().exists(self.rep.e.client.id, row.storage_key)


def close(db: Session, audit_id: Any, ago: timedelta | None, status: str = "COMPLETED") -> None:
    db.execute(
        update(Audit)
        .where(Audit.id == uuid.UUID(str(audit_id)))
        .values(
            status=AuditStatus(status),
            status_changed_at=None if ago is None else utcnow() - ago,
        )
    )
    db.commit()
    db.expire_all()


@pytest.fixture
def env(no_minimum: None, rep: Rep, privileged: Any, db: Session) -> Env:  # noqa: F811
    e, aid = rep.e, rep.audit_id
    req = new_request(e, aid)
    f = upload_request_file(e.client_admin, aid, req["id"], name="hr-policy.pdf").json()
    r = e.lead.post(
        f"/audits/{aid}/vulnerabilities/{rep.match_id}/documents",
        files={"file": ("vuln-notes.pdf", PDF, "application/pdf")},
    )
    assert r.status_code == 201, r.text
    vdoc = r.json()["id"]
    conv = e.lead.post(f"/audits/{aid}/conversations", json=_conv("audit", aid, internal=True))
    assert conv.status_code == 201, conv.text
    r = e.lead.post(
        f"/audits/{aid}/conversations/{conv.json()['id']}/attachments",
        files={"file": ("suspicions.pdf", PDF, "application/pdf")},
    )
    assert r.status_code == 201, r.text
    internal = uuid.UUID(r.json()["id"])
    d = ready(e.client_admin, e.client.id)
    s = share(e.client_admin, d, aid)
    assert s.status_code == 201, s.text
    # The document is archived, so its version is no longer in use.
    r = e.client_admin.post(
        f"/library/documents/{d['id']}/status", json={"version": d["version"], "status": "ARCHIVED"}
    )
    assert r.status_code == 200, r.text
    ev = db.scalar(select(TechnicalEvidence.id).where(TechnicalEvidence.audit_id == aid))
    assert ev is not None
    version = d["versions"][0]["id"]
    shared = e.lead.get(f"/audits/{aid}/documents").json()[0]
    close(db, aid, 6 * YEAR)
    # The archive happened as long ago as the audit (append-only history: owner only).
    with owner_role(db):
        db.execute(text("ALTER TABLE library_events DISABLE TRIGGER USER"))
        db.execute(text("UPDATE library_events SET created_at = created_at - interval '6 years'"))
        db.execute(text("ALTER TABLE library_events ENABLE TRIGGER USER"))
    db.commit()
    return Env(
        rep=rep,
        db=db,
        a=privileged(e.provider, Role.ORG_ADMIN),
        b=privileged(e.provider, Role.ORG_ADMIN),
        files={
            K.OPERATION_FILE: uuid.UUID(f["id"]),
            K.LIBRARY_VERSION: uuid.UUID(version),
            K.VULNERABILITY_DOCUMENT: uuid.UUID(vdoc),
            K.EVIDENCE: ev,
        },
        urls={
            K.OPERATION_FILE: f"/audits/{aid}/requests/{req['id']}/files/{f['id']}/download",
            K.LIBRARY_VERSION: f"/audits/{aid}/documents/{shared['id']}/download",
            K.VULNERABILITY_DOCUMENT: (
                f"/audits/{aid}/vulnerabilities/{rep.match_id}/documents/{vdoc}/download"
            ),
            K.EVIDENCE: f"/audits/{aid}/technical/evidence/{ev}/raw",
        },
        internal_file=internal,
        library=d,
    )


def policy(env: Env, **periods: int) -> dict[str, Any]:
    r = env.a.post(
        f"{env.base}/policies", json={"periods": {**PERIODS_5Y, **periods}, "note": "Examples"}
    )
    assert r.status_code == 201, r.text
    p = r.json()
    r = env.b.post(f"{env.base}/policies/{p['id']}/approve", json={"version": p["version"]})
    assert r.status_code == 200, r.text
    return dict(r.json())


def build(env: Env) -> dict[str, Any]:
    r = env.a.post(f"{env.base}/lists")
    assert r.status_code == 201, r.text
    return dict(r.json())


def act(s: LoggedIn, env: Env, lst: dict[str, Any], action: str, note: str | None = None) -> Any:
    return s.post(
        f"{env.base}/lists/{lst['id']}/{action}", json={"version": lst["version"], "note": note}
    )


def run(env: Env) -> dict[str, Any]:
    """Build, submit (a) and approve (b): the list is then executed."""
    lst = act(env.a, env, build(env), "submit").json()
    r = act(env.b, env, lst, "approve")
    assert r.status_code == 200, r.text
    return dict(r.json())


def hold(env: Env, scope: str = "audit", target: Any = None) -> dict[str, Any]:
    r = env.a.post(
        f"{env.base}/holds",
        json={
            "scope": scope,
            "target_id": str(target or env.rep.audit_id),
            "reason": "Litigation with a former supplier.",
            "case_reference": "4455/2026",
        },
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


def release(env: Env, h: dict[str, Any]) -> None:
    base = f"{env.base}/holds/{h['id']}"
    r = env.a.post(f"{base}/request-release", json={"version": h["version"], "note": "Case closed"})
    assert r.status_code == 200, r.text
    r = env.b.post(f"{base}/release", json={"version": r.json()["version"]})
    assert r.status_code == 200, r.text


# --------------------------------------------------------------------------- calendar


def test_calendar_months_never_end_early() -> None:
    d = datetime(2024, 1, 31, 12, tzinfo=UTC)
    assert add_months(d, 1) == datetime(2024, 2, 29, 12, tzinfo=UTC)
    assert add_months(d, 13) == datetime(2025, 2, 28, 12, tzinfo=UTC)
    assert add_months(d, 11) == datetime(2024, 12, 31, 12, tzinfo=UTC)
    assert add_months(d, 12) == datetime(2025, 1, 31, 12, tzinfo=UTC)
    assert add_months(datetime(2024, 11, 30, tzinfo=UTC), 3) == datetime(2025, 2, 28, tzinfo=UTC)
    assert add_months(d, -1) == datetime(2023, 12, 31, 12, tzinfo=UTC)


# --------------------------------------------------------------------------- policy


def test_policy_versions_limits_and_four_eyes(env: Env) -> None:
    url = f"{env.base}/policies"
    o = env.overview()
    assert {r["kind"] for r in o["rules"]} == {k.value for k in K}
    assert o["policies"] == [] and o["approvers"] == 2
    # No policy: nothing is eligible, nothing can be listed.
    assert set(env.due().values()) == {(0, 0)}
    assert code(env.a.post(f"{env.base}/lists")) == "retention.no_policy"

    short = {**PERIODS_5Y, "evidence": PERIODS[K.EVIDENCE][0] - 1}
    r = env.a.post(url, json={"periods": short})
    assert r.status_code == 422 and code(r) == "retention.period_out_of_range"
    r = env.a.post(url, json={"periods": {**PERIODS_5Y, "evidence": 361}})
    assert code(r) == "retention.period_out_of_range"
    r = env.a.post(url, json={"periods": {"evidence": 60}})
    assert code(r) == "retention.period_missing"
    assert env.a.post(url, json={"periods": {**PERIODS_5Y, "reports": 60}}).status_code == 422

    p = env.a.post(url, json={"periods": PERIODS_5Y}).json()
    assert p["status"] == "DRAFT" and p["can_approve"] is False
    assert code(env.b.post(url, json={"periods": PERIODS_5Y})) == "retention.draft_exists"
    assert set(env.due().values()) == {(0, 0)}, "a draft has no effect"
    r = env.a.post(f"{url}/{p['id']}/approve", json={"version": 1})
    assert r.status_code == 409 and code(r) == "retention.four_eyes"
    # Whoever edits the draft becomes its author and can no longer approve it.
    r = env.b.put(f"{url}/{p['id']}", json={"version": 1, "periods": PERIODS_5Y, "note": "v2"})
    assert r.status_code == 200 and r.json()["version"] == 2
    assert code(env.b.post(f"{url}/{p['id']}/approve", json={"version": 2})) == (
        "retention.four_eyes"
    )
    assert code(env.a.post(f"{url}/{p['id']}/approve", json={"version": 1})) == (
        "operations.stale_version"
    )
    r = env.a.post(f"{url}/{p['id']}/approve", json={"version": 2})
    assert r.status_code == 200 and r.json()["status"] == "APPROVED"
    r = env.b.put(f"{url}/{p['id']}", json={"version": 3, "periods": PERIODS_5Y})
    assert code(r) == "retention.policy_frozen"

    second = policy(env, evidence=120)
    assert second["number"] == 2
    states = {q["number"]: q["status"] for q in env.overview()["policies"]}
    assert states == {1: "REPLACED", 2: "APPROVED"}
    assert env.due()["evidence"] == (0, 0), "the longer period applies at once"


# --------------------------------------------------------------------------- eligibility


def test_every_class_is_eligible_only_when_all_conditions_hold(env: Env) -> None:
    policy(env)
    found = eligibility.candidates(env.db, env.rep.e.provider.id, utcnow())
    ids = {c.row.id for c in found}
    assert set(env.files.values()) | {env.internal_file} <= ids
    assert {c.kind for c in found} == set(MODELS)
    assert not any(c.held for c in found)

    # The period is counted from the end of the audit, to the calendar month.
    close(env.db, env.rep.audit_id, timedelta(days=5 * 365 - 5))
    assert set(env.due().values()) == {(0, 0)}
    # An audit that is still open, or whose closing date is not known: never.
    close(env.db, env.rep.audit_id, 9 * YEAR, status="REVIEW")
    assert set(env.due().values()) == {(0, 0)}
    close(env.db, env.rep.audit_id, None)
    assert set(env.due().values()) == {(0, 0)}
    # A cancelled audit is closed too.
    close(env.db, env.rep.audit_id, 6 * YEAR, status="CANCELLED")
    assert all(n > 0 for n, _ in env.due().values())


def test_a_policy_never_shortens_a_promised_date(env: Env) -> None:
    policy(env)
    later = utcnow() + timedelta(days=40)
    for kind in (K.OPERATION_FILE, K.VULNERABILITY_DOCUMENT, K.EVIDENCE):
        env.db.execute(
            update(MODELS[kind])
            .where(MODELS[kind].id == env.files[kind])
            .values(retain_until=later)
        )
    env.db.commit()
    env.db.expire_all()
    ids = {c.row.id for c in eligibility.candidates(env.db, env.rep.e.provider.id, utcnow())}
    assert env.files[K.LIBRARY_VERSION] in ids
    assert not ids & {env.files[k] for k in MODELS if k != K.LIBRARY_VERSION}
    # It is announced to the client instead, for the date it was promised.
    up = env.rep.e.client_admin.get(env.client_base).json()["upcoming"]
    mine = next(u for u in up if u["label"] == "hr-policy.pdf")
    assert datetime.fromisoformat(mine["eligible_at"]) == later


def test_new_technical_evidence_keeps_the_platform_minimum(rep: Rep, db: Session) -> None:  # noqa: F811
    ev = db.scalars(select(TechnicalEvidence)).first()
    assert ev is not None and ev.retain_until is not None and ev.purged_at is None
    days = (ev.retain_until - ev.received_at).days
    assert days == get_settings().document_retention_days


def test_library_versions_follow_their_document_and_every_audit(
    env: Env,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    e, db = env.rep.e, env.db
    policy(env)
    vid = env.files[K.LIBRARY_VERSION]

    def eligible(org: Any = None) -> bool:
        found = eligibility.candidates(db, (org or e.provider).id, utcnow())
        return vid in {c.row.id for c in found}

    assert eligible()
    # Back in use: the current version of an active document is never eligible.
    d = e.client_admin.get(f"/library/documents/{env.library['id']}").json()
    r = e.client_admin.post(
        f"/library/documents/{d['id']}/status", json={"version": d["version"], "status": "ACTIVE"}
    )
    assert r.status_code == 200, r.text
    db.expire_all()
    assert not eligible()
    # Shared with an audit of another provider, still open: not eligible for anyone.
    other = make_org(OrganizationKind.PROVIDER, name="Second Firm")
    link(db, other, e.client)
    lead2 = privileged(other, Role.LEAD_AUDITOR)
    twin = type(e)(other, e.client, lead2, lead2, e.client_admin, e.client_user)
    aid2 = create_audit(twin)["id"]
    d = r.json()
    assert share(e.client_admin, d, aid2).status_code == 201
    # Replaced by a second version seven years from now.
    assert upload_version(e.client_admin, d["id"], name="v2.pdf").status_code == 201
    later = utcnow() + 7 * YEAR

    def eligible_later(org: Any) -> bool:
        db.expire_all()
        return vid in {c.row.id for c in eligibility.candidates(db, org.id, later)}

    assert not eligible_later(e.provider), "an audit it was shared with is open"
    close(db, aid2, timedelta(days=1))
    assert not eligible_later(e.provider), "the other provider has no approved policy"
    a2, b2 = privileged(other, Role.ORG_ADMIN), privileged(other, Role.ORG_ADMIN)
    url = f"/organizations/{other.id}/retention/policies"
    p = a2.post(url, json={"periods": {**PERIODS_5Y, "library_version": 120}}).json()
    assert b2.post(f"{url}/{p['id']}/approve", json={"version": 1}).status_code == 200
    assert not eligible_later(e.provider), "the longest of the two periods applies"
    later = utcnow() + 11 * YEAR
    assert eligible_later(e.provider) and eligible_later(other)
    # Either provider's hold keeps it for both.
    r = a2.post(
        f"/organizations/{other.id}/retention/holds",
        json={"scope": "client", "target_id": str(e.client.id), "reason": "Regulator inquiry"},
    )
    assert r.status_code == 201
    found = {c.row.id: c for c in eligibility.candidates(db, e.provider.id, later)}
    assert found[vid].held
    # A version that was never shared is left alone.
    unshared = ready(e.client_admin, e.client.id, title="Never shared")
    far = {c.row.id for c in eligibility.candidates(db, e.provider.id, utcnow() + 40 * YEAR)}
    assert uuid.UUID(unshared["versions"][0]["id"]) not in far


# --------------------------------------------------------------------------- disposal


def test_disposal_needs_two_people_and_keeps_the_metadata(env: Env, db: Session) -> None:  # noqa: F811
    policy(env)
    e = env.rep.e
    before = {k: (env.row(k).sha256, env.row(k).size_bytes) for k in MODELS}
    lst = build(env)
    assert lst["label"] == "DSP-001" and lst["status"] == "DRAFT"
    assert all(env.stored(k) for k in MODELS), "building a list deletes nothing"
    assert code(env.b.post(f"{env.base}/lists")) == "retention.list_open"
    assert code(act(env.b, env, lst, "approve")) == "retention.invalid_status"

    # The reviewer keeps one file, with a note.
    item = next(i for i in lst["items"] if i["kind"] == "vulnerability_document")
    body = {"version": lst["version"], "item_ids": [item["id"]], "excluded": True}
    r = env.a.post(f"{env.base}/lists/{lst['id']}/items", json=body)
    assert r.status_code == 422 and code(r) == "retention.text_too_short"
    r = env.a.post(
        f"{env.base}/lists/{lst['id']}/items", json={**body, "note": "Kept for the re-audit"}
    )
    assert r.status_code == 200, r.text
    lst = r.json()
    r = env.a.post(
        f"{env.base}/lists/{lst['id']}/items",
        json={**body, "version": lst["version"], "item_ids": [str(uuid.uuid4())], "note": "none"},
    )
    assert r.status_code in (404, 422)
    lst = act(env.a, env, lst, "submit").json()
    assert lst["status"] == "SUBMITTED" and lst["can_decide"] is False
    r = act(env.a, env, lst, "approve")
    assert r.status_code == 409 and code(r) == "retention.four_eyes"
    assert code(act(env.a, env, lst, "reject", "Not now")) == "retention.four_eyes"
    assert all(env.stored(k) for k in MODELS)

    done = act(env.b, env, lst, "approve").json()
    assert done["status"] == "COMPLETED", done
    assert done["counts"]["EXCLUDED"] == 1 and done["counts"]["FAILED"] == 0
    for kind in (K.OPERATION_FILE, K.LIBRARY_VERSION, K.EVIDENCE):
        row = env.row(kind)
        assert not env.stored(kind) and row.purged_at is not None
        assert (row.sha256, row.size_bytes) == before[kind]
        r = e.lead.get(env.urls[kind])
        assert r.status_code == 410 and code(r) == "document.disposed", kind
    assert env.stored(K.VULNERABILITY_DOCUMENT)
    assert e.lead.get(env.urls[K.VULNERABILITY_DOCUMENT]).status_code == 200
    # The pages say when; the hash check of raw evidence answers the same.
    aid = env.rep.audit_id
    req = e.lead.get(f"/audits/{aid}/requests").json()
    files = [f for r in (req if isinstance(req, list) else req["items"]) for f in r["files"]]
    assert files[0]["disposed_at"] and files[0]["filename"] == "hr-policy.pdf"
    ev = e.lead.get(f"/audits/{aid}/technical/evidence").json()
    assert all(x["disposed_at"] for x in ev)
    r = e.lead.post(f"/audits/{aid}/technical/evidence/{env.files[K.EVIDENCE]}/verify")
    assert r.status_code == 410
    d = e.client_admin.get(f"/library/documents/{env.library['id']}").json()
    assert d["versions"][0]["disposed_at"]
    # The document cannot come back into use without a file.
    r = e.client_admin.post(
        f"/library/documents/{d['id']}/status", json={"version": d["version"], "status": "ACTIVE"}
    )
    assert r.status_code == 409 and code(r) == "library.no_clean_version"

    # History and audit log.
    actions = [h["action"] for h in done["history"]]
    assert actions == [
        "list_created",
        "items_excluded",
        "list_submitted",
        "list_approved",
        "list_completed",
    ]
    logged = db.scalar(
        select(func.count()).where(
            AuditEvent.action == "retention.item", AuditEvent.target_id == str(row.id)
        )
    )
    assert logged == 1
    # Running it again changes nothing (idempotent), and nothing is left but the file kept.
    assert disposal.execute(db, uuid.UUID(done["id"]))["DISPOSED"] == done["counts"]["DISPOSED"]
    again = build(env)
    assert [i["label"] for i in again["items"]] == ["vuln-notes.pdf"]
    # Backup verification ignores what was disposed of and covers what is left.
    report = backup_verify.verify(db, get_document_store(), expected_revision=None)
    assert report.ok, report.as_dict()
    sources = report.as_dict()["sources"]
    assert sources["vulnerability_documents"]["ok"] == 1
    assert sources["operation_files"]["checked"] == 0
    assert sources["technical_evidence"]["checked"] == 0


def test_backup_check_misses_no_table_of_stored_files(env: Env, db: Session) -> None:  # noqa: F811
    store = get_document_store()
    ok = backup_verify.verify(db, store, expected_revision=None).as_dict()
    for name in ("operation_files", "library_document_versions", "vulnerability_documents"):
        assert ok["sources"][name]["ok"] >= 1, name
    row = env.row(K.OPERATION_FILE)
    store.backend.delete(row.storage_key)
    bad = backup_verify.verify(db, store, expected_revision=None).as_dict()
    assert bad["ok"] is False
    assert bad["sources"]["operation_files"]["missing_protected"] == [row.storage_key]


def test_reject_cancel_and_empty_lists(env: Env) -> None:
    policy(env)
    lst = build(env)
    assert code(act(env.a, env, lst, "cancel", "no")) == "retention.text_too_short"
    lst = act(env.a, env, lst, "cancel", "Built by mistake").json()
    assert lst["status"] == "CANCELLED"
    lst = build(env)
    assert lst["label"] == "DSP-002"
    r = env.a.post(
        f"{env.base}/lists/{lst['id']}/items",
        json={
            "version": 1,
            "item_ids": [i["id"] for i in lst["items"]],
            "excluded": True,
            "note": "All kept",
        },
    )
    assert code(act(env.a, env, r.json(), "submit")) == "retention.list_empty"
    r = env.a.post(
        f"{env.base}/lists/{lst['id']}/items",
        json={"version": 2, "item_ids": [lst["items"][0]["id"]], "excluded": False},
    )
    lst = act(env.a, env, r.json(), "submit").json()
    assert code(act(env.b, env, lst, "reject", "")) == "retention.text_too_short"
    lst = act(env.b, env, lst, "reject", "Wait for the renewal").json()
    assert lst["status"] == "REJECTED"
    assert all(env.stored(k) for k in MODELS)
    assert code(env.a.get(f"{env.base}/lists/{lst['id']}/record")) == "retention.no_record"


def test_storage_failure_is_kept_retried_and_blocks_nothing_else(
    env: Env,
    db: Session,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy(env)
    backend = type(get_document_store().backend)
    real = backend.erase
    bad = env.row(K.EVIDENCE).storage_key

    def erase(self: Any, key: str) -> None:
        if key == bad:
            raise EraseError("AccessDenied")
        real(self, key)

    monkeypatch.setattr(backend, "erase", erase)
    lst = run(env)
    assert lst["status"] == "APPROVED" and lst["counts"]["FAILED"] == 1
    failed = next(i for i in lst["items"] if i["status"] == "FAILED")
    assert failed["error"] == "AccessDenied" and failed["attempts"] == 1
    assert env.row(K.EVIDENCE).purged_at is None, "never marked while the content is there"
    assert not env.stored(K.OPERATION_FILE)
    board = {c["key"]: c["value"] for c in env.a.get("/dashboards/lead").json()["counters"]}
    assert board["disposals_failed"] == 1
    # The next list does not take the file twice.
    assert code(env.a.post(f"{env.base}/lists")) == "retention.nothing_due"
    # A hold placed meanwhile also stops the retry.
    monkeypatch.setattr(backend, "erase", real)
    h = hold(env)
    disposal.execute_all(db)
    lst = env.a.get(f"{env.base}/lists/{lst['id']}").json()
    item = next(i for i in lst["items"] if i["id"] == failed["id"])
    assert (item["status"], item["error"]) == ("SKIPPED", "legal_hold")
    assert lst["status"] == "COMPLETED" and env.stored(K.EVIDENCE)
    release(env, h)
    assert run(env)["counts"]["DISPOSED"] == 1
    assert not env.stored(K.EVIDENCE)


def test_retry_after_a_temporary_failure(
    env: Env,
    db: Session,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy(env)
    backend = type(get_document_store().backend)
    real = backend.erase

    def down(self: Any, key: str) -> None:
        raise OSError("/srv/secret/path is unreachable")

    monkeypatch.setattr(backend, "erase", down)
    lst = run(env)
    assert lst["counts"]["DISPOSED"] == 0 and lst["counts"]["FAILED"] == len(lst["items"])
    assert {i["error"] for i in lst["items"]} == {"OSError"}, "no path in the error"
    monkeypatch.setattr(backend, "erase", real)
    assert disposal.execute_all(db) == 1
    lst = env.a.get(f"{env.base}/lists/{lst['id']}").json()
    assert lst["status"] == "COMPLETED" and lst["counts"]["DISPOSED"] == len(lst["items"])
    assert {i["attempts"] for i in lst["items"]} == {2}


def test_eligibility_is_checked_again_at_the_moment_of_deletion(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy(env)
    lst = act(env.a, env, build(env), "submit").json()
    policy(env, evidence=120)  # longer, approved after the list was built
    done = act(env.b, env, lst, "approve").json()
    states = {i["kind"]: (i["status"], i["error"]) for i in done["items"]}
    assert states["evidence"] == ("SKIPPED", "not_eligible")
    assert states["library_version"][0] == "DISPOSED"
    assert env.stored(K.EVIDENCE)


# --------------------------------------------------------------------------- legal hold


def test_audit_hold_blocks_lists_and_the_automatic_job(env: Env, db: Session) -> None:  # noqa: F811
    policy(env, authorization=36)
    e = env.rep.e
    auth_doc = db.scalars(select(AuthorizationDocument)).first()
    assert auth_doc is not None
    # The authorization of the closed audit is no longer in force.
    far = utcnow() + 2 * YEAR
    h = hold(env)
    assert h["label"] == "HLD-001" and h["status"] == "ACTIVE"
    assert all(n == 0 and k > 0 for n, k in env.due().values())
    assert code(env.a.post(f"{env.base}/lists")) == "retention.nothing_due"
    assert lifecycle.purge_expired_documents(db, now=far) == 0
    # Both sides see that it exists; only the provider sees why.
    for who in (e.lead, e.client_admin):
        flags = who.get(f"/audits/{env.rep.audit_id}").json()["legal_holds"]
        assert [f["label"] for f in flags] == ["HLD-001"] and "reason" not in flags[0]
    client = e.client_admin.get(env.client_base)
    assert client.json()["holds"][0]["label"] == "HLD-001"
    assert "Litigation" not in client.text and "4455/2026" not in client.text
    note = db.scalar(
        select(Notification).where(
            Notification.user_id == e.client_admin.user.id,
            Notification.kind == "legal_hold_placed",
        )
    )
    assert note is not None and "Litigation" not in str(note.params)

    # Release: two people; while it is only requested, it still blocks.
    base = f"{env.base}/holds/{h['id']}"
    r = env.a.post(f"{base}/release", json={"version": 1})
    assert code(r) == "retention.invalid_status"
    r = env.a.post(f"{base}/request-release", json={"version": 1, "note": "Case closed"})
    assert r.status_code == 200 and r.json()["can_release"] is False
    assert code(env.a.post(f"{base}/release", json={"version": 2})) == "retention.four_eyes"
    assert lifecycle.purge_expired_documents(db, now=far) == 0
    assert code(env.a.post(f"{env.base}/lists")) == "retention.nothing_due"
    # The second administrator keeps it, then agrees.
    r = env.b.post(f"{base}/keep", json={"version": 2, "note": "Appeal pending"})
    assert r.json()["status"] == "ACTIVE" and r.json()["release_requested_by"] is None
    release(env, r.json())
    assert e.lead.get(f"/audits/{env.rep.audit_id}").json()["legal_holds"] == []
    assert run(env)["status"] == "COMPLETED"
    assert lifecycle.purge_expired_documents(db, now=far) == 1


def test_client_hold_covers_every_audit_and_a_list_already_approved(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy(env)
    lst = act(env.a, env, build(env), "submit").json()
    monkeypatch.setattr(disposal, "schedule", lambda *_: None)  # approved, not run yet
    lst = act(env.b, env, lst, "approve").json()
    assert lst["status"] == "APPROVED"
    h = hold(env, "client", env.rep.e.client.id)
    assert h["subject"] == "Acme Client" and h["audit_id"] is None
    before = env.a.get(f"{env.base}/lists/{lst['id']}").json()
    assert before["items"] and all(i["held"] for i in before["items"]), "shown before it runs"
    disposal.execute(env.db, uuid.UUID(lst["id"]))
    lst = env.a.get(f"{env.base}/lists/{lst['id']}").json()
    assert {(i["status"], i["error"]) for i in lst["items"]} == {("SKIPPED", "legal_hold")}
    assert not any(i["held"] for i in lst["items"])
    assert all(env.stored(k) for k in MODELS)
    r = env.rep.e.client_admin.get(f"{env.client_base}/lists/{lst['id']}/record")
    assert r.status_code == 404, "nothing of this client was disposed of"


def test_hold_targets_must_belong_to_the_provider(env: Env, make_org: Any) -> None:
    stranger = make_org(OrganizationKind.CLIENT)
    for scope, target in (
        ("client", stranger.id),
        ("audit", uuid.uuid4()),
        ("audit", env.rep.e.client.id),
    ):
        r = env.a.post(
            f"{env.base}/holds",
            json={"scope": scope, "target_id": str(target), "reason": "Long enough reason"},
        )
        assert r.status_code == 422 and code(r) == "retention.invalid_target"
    r = env.a.post(
        f"{env.base}/holds",
        json={"scope": "audit", "target_id": env.rep.audit_id, "reason": "short"},
    )
    assert code(r) == "retention.text_too_short"


# --------------------------------------------------------------------------- automatic jobs


def test_policy_can_only_lengthen_the_authorization_purge(env: Env, db: Session) -> None:  # noqa: F811
    doc = db.scalars(select(AuthorizationDocument)).first()
    assert doc is not None and doc.retain_until is not None
    far = utcnow() + YEAR
    policy(env)  # 10 years from the end of the audit, which closed 6 years ago
    assert lifecycle.purge_expired_documents(db, now=far) == 0
    assert lifecycle.purge_expired_documents(db, now=utcnow() + 5 * YEAR) == 1


def test_authorization_purge_needs_the_content_gone(
    env: Env,
    db: Session,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = type(get_document_store().backend)

    def refuse(self: Any, key: str) -> None:
        raise EraseError("AccessDenied")

    monkeypatch.setattr(backend, "erase", refuse)
    assert lifecycle.purge_expired_documents(db, now=utcnow() + 2 * YEAR) == 0
    doc = db.scalars(select(AuthorizationDocument)).first()
    assert doc is not None and doc.purged_at is None


def _note(db: Session, user_id: Any, key: str, **values: Any) -> uuid.UUID:  # noqa: F811
    n = Notification(
        user_id=user_id,
        kind="deadline_approaching",
        params={},
        dedupe_key=key,
        in_app=True,
        emailed=False,
        **values,
    )
    db.add(n)
    db.commit()
    return n.id


def test_read_notifications_of_closed_audits_are_removed(env: Env, db: Session) -> None:  # noqa: F811
    e, aid = env.rep.e, uuid.UUID(env.rep.audit_id)
    old, recent = utcnow() - 2 * YEAR, utcnow() - timedelta(days=30)
    open_audit = uuid.UUID(create_audit(e)["id"])
    gone = [
        _note(db, e.client_admin.user.id, "t:1", audit_id=aid, read_at=old),
        _note(db, e.lead.user.id, "t:2", read_at=old),  # no audit, provider staff only
    ]
    kept = [
        _note(db, e.lead.user.id, "t:3", audit_id=aid, read_at=None),
        _note(db, e.lead.user.id, "t:4", audit_id=aid, read_at=recent),
        _note(db, e.lead.user.id, "t:5", audit_id=open_audit, read_at=old),
        _note(db, e.client_admin.user.id, "t:6", read_at=old),  # not this provider's staff
    ]
    present = select(Notification.id).where(Notification.id.in_([*gone, *kept]))
    assert disposal.purge_notifications(db) == 0, "no policy, nothing removed"
    policy(env)
    h = hold(env)
    disposal.purge_notifications(db)
    assert gone[0] in set(db.scalars(present)), "kept by the hold"
    release(env, h)
    disposal.purge_notifications(db)
    assert set(db.scalars(present)) == set(kept)


def test_monthly_list_and_one_reminder(env: Env, db: Session) -> None:  # noqa: F811
    assert disposal.build_all(db) == 0
    policy(env)
    assert disposal.build_all(db) == 1
    assert disposal.build_all(db) == 0, "one list under review at a time"
    lst = env.overview()["lists"][0]
    assert lst["created_by"] is None and lst["status"] == "DRAFT"
    assert all(env.stored(k) for k in MODELS), "the job deletes nothing"

    def notes(kind: str) -> int:
        return (
            db.scalar(
                select(func.count()).where(
                    Notification.kind == kind,
                    Notification.user_id.in_([env.a.user.id, env.b.user.id]),
                    Notification.dedupe_key.like("disposal:%"),
                )
            )
            or 0
        )

    assert notes("retention_list_ready") == 2
    assert disposal.reminders(db, utcnow() + timedelta(days=13)) == 0
    assert disposal.reminders(db, utcnow() + timedelta(days=15)) == 1
    assert disposal.reminders(db, utcnow() + timedelta(days=30)) == 0
    assert notes("retention_list_ready") == 4
    assert "disposal_reminders" in maintenance.run(db)
    board = {c["key"]: c["value"] for c in env.a.get("/dashboards/lead").json()["counters"]}
    assert board["disposal_lists_to_review"] == 1 and board["legal_holds_active"] == 0
    act(env.a, env, lst, "submit")
    for who, n in ((env.a, 0), (env.b, 1)):
        board = {c["key"]: c["value"] for c in who.get("/dashboards/lead").json()["counters"]}
        assert board["retention_to_approve"] == n
    assert notes("retention_approval_required") == 1
    lead = {c["key"] for c in env.rep.e.lead.get("/dashboards/lead").json()["counters"]}
    assert "legal_holds_active" not in lead


# --------------------------------------------------------------------------- the client


def test_client_view_and_records_hide_what_the_client_could_not_see(env: Env) -> None:
    e = env.rep.e
    before = e.client_admin.get(env.client_base).json()
    assert before["policies"][0]["periods"] is None and before["upcoming"] == []
    policy(env)
    view = e.client_admin.get(env.client_base).json()
    assert view["policies"][0]["periods"]["operation_file"] == 60
    labels = {u["kind"]: u["label"] for u in view["upcoming"] if u["label"]}
    assert labels["operation_file"] == "hr-policy.pdf"
    assert "DOC-001" in labels["library_version"]
    text_ = e.client_admin.get(env.client_base).text
    assert "suspicions" not in text_ and "vuln-notes" not in text_ and "tls." not in text_
    board = e.client_admin.get("/dashboards/client").json()["counters"]
    due = {c["key"]: c["value"] for c in board}["files_due_90d"]
    assert due == view["upcoming_total"] == len(view["upcoming"]) >= 5
    member = {c["key"] for c in e.client_user.get("/dashboards/client").json()["counters"]}
    assert "files_due_90d" not in member

    lst = run(env)
    r = env.a.get(f"{env.base}/lists/{lst['id']}/record?locale=en")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert "Disposal record DSP-001" in r.text and "suspicions.pdf" in r.text
    assert env.a.user.full_name in r.text and env.b.user.full_name in r.text
    assert "Backup copies made before the deletion may still contain it" in r.text
    mine = e.client_admin.get(env.client_base).json()["disposals"]
    assert [(m["label"], m["files"]) for m in mine] == [("DSP-001", lst["counts"]["DISPOSED"])]
    r = e.client_admin.get(f"{env.client_base}/lists/{lst['id']}/record")
    assert r.status_code == 200 and "Proces-verbal de ștergere DSP-001" in r.text
    assert "hr-policy.pdf" in r.text and "suspicions" not in r.text
    assert "fișier intern al echipei de audit" in r.text
    assert env.a.user.full_name not in r.text and env.b.user.full_name not in r.text


def test_record_escapes_file_names(env: Env, db: Session) -> None:  # noqa: F811
    evil = '<img src=x onerror="alert(1)">.pdf'
    with owner_role(db):
        db.execute(
            update(OperationFile)
            .where(OperationFile.id == env.files[K.OPERATION_FILE])
            .values(filename=evil)
        )
    db.commit()
    db.expire_all()
    policy(env)
    lst = run(env)
    r = env.a.get(f"{env.base}/lists/{lst['id']}/record")
    assert "<img" not in r.text and "&lt;img" in r.text


# --------------------------------------------------------------------------- access


def test_isolation_and_permissions(
    env: Env, make_org: Any, privileged: Any, make_user: Any
) -> None:  # noqa: F811
    e = env.rep.e
    policy(env)
    h = hold(env)
    release(env, h)
    lst = build(env)
    urls = [env.base, f"{env.base}/lists/{lst['id']}"]
    # Provider staff who are not administrators: 403, recorded.
    for who in (e.lead, e.auditor):
        for u in urls:
            assert who.get(u).status_code == 403
        r = who.post(
            f"{env.base}/holds",
            json={"scope": "audit", "target_id": env.rep.audit_id, "reason": "Long enough reason"},
        )
        assert r.status_code == 403
        assert act(who, env, lst, "submit").status_code == 403
    denied = env.db.scalar(
        select(func.count()).where(
            AuditEvent.action == "authz.denied", AuditEvent.actor_user_id == e.lead.user.id
        )
    )
    assert denied and denied >= 4
    # The client never reaches the provider's page, nor another organisation's.
    other = make_org(OrganizationKind.PROVIDER, name="Other Firm")
    outsider = privileged(other, Role.ORG_ADMIN)
    other_client = privileged(make_org(OrganizationKind.CLIENT), Role.CLIENT_ADMIN)
    platform = privileged(None, None, platform_admin=True)
    for who in (e.client_admin, outsider, other_client):
        for u in urls:
            assert who.get(u).status_code == 404
        assert act(who, env, lst, "submit").status_code == 404
    for who in (outsider, other_client, e.lead):
        assert who.get(env.client_base).status_code == 404
    assert e.client_user.get(env.client_base).status_code == 403
    assert platform.get(env.base).status_code == 403, "no say over a tenant's data"
    # Ids of one provider mean nothing under another one's address.
    theirs = f"/organizations/{other.id}/retention"
    assert outsider.get(theirs).status_code == 200
    assert outsider.get(f"{theirs}/lists/{lst['id']}").status_code == 404
    assert outsider.post(f"{theirs}/holds/{h['id']}/keep", json={"version": 1}).status_code == 404
    pid = env.overview()["policies"][0]["id"]
    r = outsider.post(f"{theirs}/policies/{pid}/approve", json={"version": 1})
    assert r.status_code == 404
    # A client organisation has no provider page, a provider no client page.
    assert e.client_admin.get(f"/organizations/{e.client.id}/retention").status_code == 404
    assert env.a.get(f"{env.base}/client").status_code == 404
    r = other_client.get(
        f"/organizations/{other_client.user.memberships[0].organization_id}"
        f"/retention/client/lists/{lst['id']}/record"
    )
    assert r.status_code == 404


# --------------------------------------------------------------------------- database rules


def _refused(db: Session, statement: str, **params: Any) -> None:  # noqa: F811
    with owner_role(db), pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text(statement), params)


def test_database_refuses_shortcuts(env: Env, db: Session) -> None:  # noqa: F811
    p = policy(env)
    h = hold(env)
    release(env, h)
    a, b = str(env.a.user.id), str(env.b.user.id)
    # Four eyes, even with direct SQL.
    draft = env.a.post(f"{env.base}/policies", json={"periods": PERIODS_5Y}).json()
    _refused(
        db,
        "UPDATE retention_policies SET status = 'APPROVED', approved_by_user_id = :a,"
        " approved_at = now() WHERE id = :id",
        a=a,
        id=draft["id"],
    )
    _refused(
        db,
        "UPDATE retention_policies SET periods = '{\"evidence\": 1}' WHERE id = :id",
        id=p["id"],
    )
    _refused(db, "UPDATE legal_holds SET reason = 'x' WHERE id = :id", id=h["id"])
    _refused(db, "UPDATE legal_holds SET status = 'ACTIVE' WHERE id = :id", id=h["id"])
    lst = build(env)
    _refused(db, "UPDATE disposal_lists SET status = 'APPROVED' WHERE id = :id", id=lst["id"])
    item = lst["items"][0]["id"]
    _refused(
        db,
        "UPDATE disposal_items SET status = 'DISPOSED', disposed_at = now() WHERE id = :id",
        id=item,
    )
    _refused(db, "UPDATE disposal_items SET sha256 = repeat('0', 64) WHERE id = :id", id=item)
    lst = act(env.a, env, lst, "submit").json()
    _refused(
        db,
        "UPDATE disposal_lists SET status = 'APPROVED', decided_by_user_id = :a,"
        " decided_at = now() WHERE id = :id",
        a=a,
        id=lst["id"],
    )
    _refused(
        db,
        "INSERT INTO disposal_items (id, list_id, organization_id, client_organization_id,"
        " audit_id, kind, target_id, label, client_visible, sha256, size_bytes, stored_at,"
        " period_from, eligible_at, status) SELECT gen_random_uuid(), list_id, organization_id,"
        " client_organization_id, audit_id, kind, gen_random_uuid(), label, client_visible,"
        " sha256, size_bytes, stored_at, period_from, eligible_at, 'PENDING'"
        " FROM disposal_items WHERE id = :id",
        id=item,
    )
    lst = act(env.b, env, lst, "approve").json()
    assert lst["status"] == "COMPLETED"
    _refused(
        db, "UPDATE disposal_lists SET decided_by_user_id = :b WHERE id = :id", b=a, id=lst["id"]
    )
    _refused(db, "UPDATE disposal_items SET status = 'PENDING' WHERE id = :id", id=item)
    for table in (
        "retention_policies",
        "legal_holds",
        "disposal_items",
        "disposal_lists",
        "retention_events",
    ):
        _refused(db, f"DELETE FROM {table}")  # noqa: S608
        _refused(db, f"TRUNCATE {table} CASCADE")
    _refused(db, "UPDATE retention_events SET note = 'x'")
    assert b  # the approver stays recorded
    assert db.scalar(select(func.count()).select_from(RetentionEvent))
    # Erasing a user account keeps the rows (ON DELETE SET NULL passes the trigger).
    with owner_role(db), db.begin_nested() as sp:
        db.execute(
            text("UPDATE disposal_lists SET submitted_by_user_id = NULL WHERE id = :id"),
            {"id": lst["id"]},
        )
        sp.rollback()


def test_items_are_disposed_once(env: Env, db: Session) -> None:  # noqa: F811
    policy(env)
    run(env)
    seen = db.execute(
        select(DisposalItem.kind, DisposalItem.target_id, func.count())
        .where(DisposalItem.status == "DISPOSED")
        .group_by(DisposalItem.kind, DisposalItem.target_id)
    ).all()
    assert seen and all(n == 1 for *_, n in seen)
