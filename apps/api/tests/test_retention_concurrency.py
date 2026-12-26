"""Sprint 12 — legal holds and disposal under real concurrency on PostgreSQL.

Same method as tests/test_operations_concurrency.py: committed data, one HTTP client and
one database connection per thread, all calls released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_retention_concurrency.py
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
import uuid
from collections import Counter
from typing import Any

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus, DocumentScanStatus
from app.core.operations import FileOwnerKind
from app.core.rbac import Role
from app.core.retention import PERIODS
from app.db.base import utcnow
from app.db.session import get_sessionmaker
from app.models import Audit, AuditEvent, DisposalItem, LegalHold, OperationFile
from app.services.retention import disposal
from app.services.storage import get_document_store, new_key
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401
from tests.test_retention import YEAR

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6
FILES = 12


def _post(s: LoggedIn, path: str, body: dict[str, Any] | None = None) -> Any:
    return s.client.post(f"{API}{path}", json=body or {}, headers=s.headers())


def _closed_audit(db: Session, e: Engagement, files: int = FILES) -> str:  # noqa: F811
    """An audit closed six years ago with ``files`` stored files."""
    aid = str(create_audit(e)["id"])
    store = get_document_store()
    for i in range(files):
        data = f"%PDF-1.4 file {i}".encode()
        key = new_key(e.client.id, "documents", "requests", aid)
        store.put(e.client.id, key, data)
        db.add(
            OperationFile(
                audit_id=uuid.UUID(aid),
                client_organization_id=e.client.id,
                owner_kind=FileOwnerKind.DOCUMENT_REQUEST,
                owner_id=uuid.uuid4(),
                filename=f"file-{i}.pdf",
                version=1,
                content_type="application/pdf",
                size_bytes=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                storage_key=key,
                uploaded_side="client",
                scan_status=DocumentScanStatus.CLEAN,
            )
        )
    db.flush()
    db.execute(
        update(Audit)
        .where(Audit.id == uuid.UUID(aid))
        .values(status=AuditStatus.COMPLETED, status_changed_at=utcnow() - 6 * YEAR)
    )
    db.commit()
    return aid


def _setup(e: Engagement, privileged: Any) -> tuple[str, LoggedIn, LoggedIn]:  # noqa: F811
    base = f"/organizations/{e.provider.id}/retention"
    a, b = privileged(e.provider, Role.ORG_ADMIN), privileged(e.provider, Role.ORG_ADMIN)
    periods = {k.value: example for k, (_, example) in PERIODS.items()}
    # Six administrators' clicks at once: one draft, one approval.
    drafts = race(
        [lambda c=twin(a): _post(c, f"{base}/policies", {"periods": periods}) for _ in range(N)]
    )
    assert Counter(r.status_code for r in drafts) == {201: 1, 409: N - 1}
    pid = next(r.json()["id"] for r in drafts if r.status_code == 201)
    done = race(
        [
            lambda c=twin(b): _post(c, f"{base}/policies/{pid}/approve", {"version": 1})
            for _ in range(N)
        ]
    )
    assert Counter(r.status_code for r in done) == {200: 1, 409: N - 1}
    return base, a, b


def _gone(db: Session, aid: str) -> tuple[int, int]:  # noqa: F811
    """(marked as disposed, really absent from the storage); they must be equal."""
    db.expire_all()
    rows = list(db.scalars(select(OperationFile).where(OperationFile.audit_id == aid)))
    store = get_document_store()
    return (
        sum(1 for r in rows if r.purged_at is not None),
        sum(1 for r in rows if not store.exists(r.client_organization_id, r.storage_key)),
    )


def test_one_list_one_approval_one_deletion_per_file(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aid = _closed_audit(db, eng)
    base, a, b = _setup(eng, privileged)
    built = race([lambda c=twin(a): _post(c, f"{base}/lists") for _ in range(N)])
    assert Counter(r.status_code for r in built) == {201: 1, 409: N - 1}
    lst = next(r.json() for r in built if r.status_code == 201)
    assert len(lst["items"]) == FILES
    url = f"{base}/lists/{lst['id']}"
    sent = race([lambda c=twin(a): _post(c, f"{url}/submit", {"version": 1}) for _ in range(N)])
    assert Counter(r.status_code for r in sent) == {200: 1, 409: N - 1}

    # Three approvals at once: one counts. Then six workers run the same list.
    monkeypatch.setattr(disposal, "schedule", lambda *_: None)
    calls = [
        lambda c=twin(b), what=what: _post(c, f"{url}/{what}", {"version": 2, "note": "Decided"})
        for what in ("approve", "approve", "approve")
    ]
    assert Counter(r.status_code for r in race(calls)) == {200: 1, 409: 2}
    erased: list[str] = []
    backend = type(get_document_store().backend)
    real = backend.erase

    def erase(self: Any, key: str) -> None:
        erased.append(key)
        real(self, key)

    monkeypatch.setattr(backend, "erase", erase)

    def worker() -> dict[str, int]:
        with get_sessionmaker()() as s:
            return disposal.execute(s, uuid.UUID(lst["id"]))

    results = race([worker for _ in range(N)])
    assert all(isinstance(r, dict) for r in results), results
    assert len(erased) == len(set(erased)) == FILES, "each file is deleted once"
    assert _gone(db, aid) == (FILES, FILES)
    n = db.scalar(
        select(func.count()).where(
            AuditEvent.action == "retention.item",
            AuditEvent.organization_id == eng.provider.id,
        )
    )
    assert n == FILES
    final = a.get(url).json()
    assert final["status"] == "COMPLETED"
    assert [h["action"] for h in final["history"]].count("list_completed") == 1


def test_a_hold_placed_during_a_disposal_wins(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aid = _closed_audit(db, eng)
    base, a, b = _setup(eng, privileged)
    lst = _post(a, f"{base}/lists").json()
    url = f"{base}/lists/{lst['id']}"
    assert _post(a, f"{url}/submit", {"version": 1}).status_code == 200
    monkeypatch.setattr(disposal, "schedule", lambda *_: None)
    assert _post(b, f"{url}/approve", {"version": 2}).status_code == 200

    # A slow storage, so that the hold arrives in the middle of the run.
    backend = type(get_document_store().backend)
    real = backend.erase
    log: list[float] = []
    started = threading.Event()

    def erase(self: Any, key: str) -> None:
        started.set()
        time.sleep(0.15)
        real(self, key)
        log.append(time.monotonic())

    monkeypatch.setattr(backend, "erase", erase)
    held_at: list[float] = []

    def worker() -> dict[str, int]:
        with get_sessionmaker()() as s:
            return disposal.execute(s, uuid.UUID(lst["id"]))

    def place() -> Any:
        started.wait(timeout=30)
        r = _post(
            twin(a),
            f"{base}/holds",
            {"scope": "audit", "target_id": aid, "reason": "Court order received today"},
        )
        held_at.append(time.monotonic())
        return r

    _, answer = race([worker, place])
    assert answer.status_code == 201, answer.text
    assert log and all(t <= held_at[0] for t in log), "nothing deleted after the hold was confirmed"
    marked, absent = _gone(db, aid)
    assert marked == absent == len(log) and 0 < marked < FILES, (marked, absent)
    states = Counter(
        s.value
        for s in db.scalars(select(DisposalItem.status).where(DisposalItem.list_id == lst["id"]))
    )
    assert states == {"DISPOSED": marked, "SKIPPED": FILES - marked}


def test_hold_numbers_and_release_are_serialised(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
) -> None:
    aid = _closed_audit(db, eng, files=1)
    base = f"/organizations/{eng.provider.id}/retention"
    a, b = privileged(eng.provider, Role.ORG_ADMIN), privileged(eng.provider, Role.ORG_ADMIN)
    body = {"scope": "audit", "target_id": aid, "reason": "Several cases opened together"}
    placed = race([lambda c=twin(a): _post(c, f"{base}/holds", body) for _ in range(N)])
    assert Counter(r.status_code for r in placed) == {201: N}
    numbers = sorted(
        db.scalars(select(LegalHold.number).where(LegalHold.organization_id == eng.provider.id))
    )
    assert numbers == list(range(1, N + 1))
    hid = placed[0].json()["id"]
    r = _post(a, f"{base}/holds/{hid}/request-release", {"version": 1, "note": "Case closed"})
    assert r.status_code == 200
    # Released by one and kept by the other at the same time: exactly one wins.
    calls = [
        lambda c=twin(b if i % 2 else a), what="release" if i % 2 else "keep": _post(
            c, f"{base}/holds/{hid}/{what}", {"version": 2}
        )
        for i in range(N)
    ]
    assert Counter(r.status_code for r in race(calls)) == {200: 1, 409: N - 1}
