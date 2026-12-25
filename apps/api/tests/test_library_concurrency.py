"""Sprint 10 — the client document library under real concurrency on PostgreSQL.

Same method as tests/test_operations_concurrency.py: committed data, one HTTP client and
one database connection per thread, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_library_concurrency.py
"""

from __future__ import annotations

import os
from collections import Counter
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.rbac import Role
from app.models import LibraryDocument, LibraryDocumentVersion, LibraryShare
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_documents_av import PDF
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6


def _post(s: LoggedIn, path: str, body: dict[str, Any]) -> Any:
    return s.client.post(f"{API}{path}", json=body, headers=s.headers())


def _upload(s: LoggedIn, doc_id: str, data: bytes) -> Any:
    return s.client.post(
        f"{API}/library/documents/{doc_id}/versions",
        files={"file": ("p.pdf", data, "application/pdf")},
        headers=s.headers(),
    )


def _doc(s: LoggedIn, org: Any, **body: Any) -> dict[str, Any]:
    r = s.post(
        f"/organizations/{org}/library/documents",
        json={"title": "Access policy", "doc_type": "policy", "classification": "internal", **body},
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


def _ready(s: LoggedIn, org: Any, **body: Any) -> dict[str, Any]:
    d = _doc(s, org, **body)
    assert _upload(s, d["id"], PDF).status_code == 201
    cur = s.get(f"/library/documents/{d['id']}").json()
    r = s.post(
        f"/library/documents/{d['id']}/status", json={"version": cur["version"], "status": "ACTIVE"}
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


def test_distinct_document_and_version_numbers(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    org = eng.client.id
    clients = [twin(eng.client_admin) for _ in range(N)]
    calls = [
        (
            lambda c=c, i=i: _post(
                c,
                f"/organizations/{org}/library/documents",
                {"title": f"Policy {i}", "doc_type": "policy", "classification": "internal"},
            )
        )
        for i, c in enumerate(clients)
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {201: N}, codes
    numbers = sorted(
        db.scalars(select(LibraryDocument.number).where(LibraryDocument.organization_id == org))
    )
    assert numbers == list(range(1, N + 1))
    doc_id = db.scalar(
        select(LibraryDocument.id).where(
            LibraryDocument.organization_id == org, LibraryDocument.number == 1
        )
    )
    calls = [
        (lambda c=c, i=i: _upload(c, str(doc_id), PDF + f"\n% {i}\n".encode()))
        for i, c in enumerate(clients)
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {201: N}, codes
    vnums = sorted(
        db.scalars(
            select(LibraryDocumentVersion.number).where(
                LibraryDocumentVersion.document_id == doc_id
            )
        )
    )
    assert vnums == list(range(1, N + 1))


def test_one_open_share_and_one_four_eyes_decision(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
) -> None:
    aid = str(create_audit(eng)["id"])
    d = _ready(eng.client_admin, eng.client.id)
    body = {"audit_id": aid, "version_id": d["versions"][0]["id"]}
    clients = [twin(eng.client_admin) for _ in range(N)]
    calls = [(lambda c=c: _post(c, f"/library/documents/{d['id']}/shares", body)) for c in clients]
    codes = Counter(r.status_code for r in race(calls))
    assert codes == {201: 1, 409: N - 1}, codes
    assert (
        db.scalar(
            select(func.count())
            .select_from(LibraryShare)
            .where(LibraryShare.document_id == d["id"])
        )
        == 1
    )
    # A restricted share decided by two other administrators at once: one decision.
    rd = _ready(eng.client_admin, eng.client.id, title="Keys", classification="restricted")
    r = eng.client_admin.post(
        f"/library/documents/{rd['id']}/shares",
        json={"audit_id": aid, "version_id": rd["versions"][0]["id"]},
    )
    assert r.status_code == 201, r.text
    sid = r.json()["shares"][0]["id"]
    deciders = []
    for _ in range(2):
        admin = privileged(eng.client, Role.CLIENT_ADMIN)
        deciders += [twin(admin) for _ in range(N // 2)]
    calls = [
        (
            lambda c=c, i=i: _post(
                c,
                f"/library/shares/{sid}/decision",
                {"decision": "approve"}
                if i % 2
                else {"decision": "reject", "note": "Not for this audit."},
            )
        )
        for i, c in enumerate(deciders)
    ]
    codes = Counter(r.status_code for r in race(calls))
    assert codes[200] == 1 and set(codes) <= {200, 409}, codes
    share = db.get(LibraryShare, sid)
    assert share is not None
    db.refresh(share)
    assert share.decided_by_user_id is not None
    assert share.decided_by_user_id != share.requested_by_user_id
