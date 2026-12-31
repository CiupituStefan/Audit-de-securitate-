"""Sprint 23 — a new key for the stored files while people work: uploads with their scan,
downloads, disposal and the regular check, all at once.

Committed data, one connection per thread (see tests/test_report_concurrency.py). It moves
the files the suites before it left, too, so it runs last.

    CA_RUN_CONCURRENCY=1 pytest tests/test_stored_files_concurrency.py
"""

from __future__ import annotations

import base64
import json
import os
import threading
import uuid
from collections import Counter
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import _DEV_PLACEHOLDER, get_settings
from app.core.retention import RetentionClass
from app.db.base import utcnow
from app.db.session import get_engine, get_sessionmaker
from app.models import AuthorizationDocument, OperationFile, StoredFileCheck
from app.services import lifecycle
from app.services.retention import eligibility
from app.services.storage import (
    DocumentStore,
    Keyring,
    LocalStorage,
    StorageError,
    get_document_store,
)
from app.services.stored_files import checks, keys, reencrypt
from tests.conftest import API
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_documents_av import draft_authorization, upload  # noqa: F401
from tests.test_library import ready as library_document
from tests.test_report_concurrency import (  # noqa: F401
    app,
    connection,
    db,
    deadlocks,
    race,
    twin,
)
from tests.test_retention_concurrency import _closed_audit

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

FILES = 30


@pytest.fixture
def two_keys(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """The application is started again with a new key, and the one of the tests before."""
    settings = get_settings()

    def use() -> DocumentStore:
        keys_before = {settings.storage_encryption_key_id: _DEV_PLACEHOLDER}
        name = f"t{uuid.uuid4().hex[:8]}"
        monkeypatch.setattr(settings, "storage_encryption_key_id", name)
        new = base64.urlsafe_b64encode(os.urandom(32)).decode()
        monkeypatch.setattr(settings, "storage_encryption_key", SecretStr(new))
        monkeypatch.setattr(settings, "storage_previous_keys", SecretStr(json.dumps(keys_before)))
        get_document_store.cache_clear()
        store = get_document_store()
        with get_sessionmaker()() as s:
            keys.register(s, store.keyring)
        return store

    yield use
    monkeypatch.undo()
    get_document_store.cache_clear()


def test_a_new_key_while_people_work(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    two_keys: Any,
) -> None:
    aid = _closed_audit(db, eng, FILES)
    document = library_document(eng.client_admin, eng.client.id, title="Read all the time")
    version = document["versions"][0]["id"]
    rows = list(db.scalars(select(OperationFile).where(OperationFile.audit_id == uuid.UUID(aid))))
    disposed = rows[::2]
    before = deadlocks(db)
    store = two_keys()
    done = threading.Event()

    def move() -> Any:
        try:
            return reencrypt.reencrypt(get_engine(), store)
        finally:
            done.set()

    def dispose(some: list[OperationFile]) -> str:
        """As the disposal of an approved list does it for each file."""
        for row in some:
            with get_sessionmaker()() as s:
                kind = RetentionClass.OPERATION_FILE
                target = eligibility.lock_target(s, kind, row.id)
                assert isinstance(target, OperationFile) and target.purged_at is None
                get_document_store().dispose(
                    eng.client.id, target.storage_key, retain_until=None, now=utcnow()
                )
                target.purged_at = utcnow()
                s.commit()
        return "disposed"

    def read(client: Any) -> Counter[int]:
        seen: Counter[int] = Counter()
        while not done.is_set() or not seen:
            url = f"{API}/library/documents/{document['id']}/versions/{version}/download"
            seen[client.client.get(url).status_code] += 1
        return seen

    def upload(n: int) -> dict[str, Any]:
        d: dict[str, Any] = library_document(
            twin(eng.client_admin), eng.client.id, title=f"Meanwhile {n}"
        )
        return d

    def check() -> Any:
        with get_sessionmaker()() as s:
            return checks.run(s, get_document_store())

    calls: list[Any] = [move, move, check, lambda: read(twin(eng.client_admin))]
    calls += [lambda: dispose(disposed[::2]), lambda: dispose(disposed[1::2])]
    calls += [lambda n=n: upload(n) for n in range(3)]
    out = race(calls)
    for r in out:
        assert not isinstance(r, BaseException), repr(r)
    assert set(out[3]) == {200}, out[3]  # nobody noticed
    assert out[2].stopped is None

    # What was disposed of did not come back, and nothing else was lost.
    db.expire_all()
    for row in rows:
        gone = row in disposed
        db.refresh(row)
        assert (row.purged_at is not None) is gone
        assert store.exists(eng.client.id, row.storage_key) is not gone, row.filename
    mine = {r.storage_key for r in rows if r not in disposed}
    wrong = db.scalars(
        select(StoredFileCheck.storage_key).where(
            StoredFileCheck.storage_key.in_([r.storage_key for r in rows]),
            StoredFileCheck.result != "ok",
        )
    ).all()
    assert wrong == []
    reencrypt.reencrypt(get_engine(), store)  # what was uploaded with the earlier key, if any
    alone = DocumentStore(
        LocalStorage(get_settings().storage_local_dir),
        Keyring(
            store.keyring.active_id,
            {store.keyring.active_id: store.keyring.keys[store.keyring.active_id]},
        ),
    )
    for row in rows:
        if row.storage_key in mine:
            assert alone.get(eng.client.id, row.storage_key, sha256=row.sha256)
    assert deadlocks(db) == before


class SlowStore(LocalStorage):
    """Stops in the middle of a replacement until it is told to go on."""

    reached, go_on = threading.Event(), threading.Event()

    def replace(self, key: str, data: bytes, **kw: Any) -> None:
        self.reached.set()
        assert self.go_on.wait(timeout=60)
        super().replace(key, data, **kw)


def test_a_letter_whose_term_ended_does_not_come_back(
    eng: Engagement,  # noqa: F811
    db: Session,  # noqa: F811
    two_keys: Any,
    draft_authorization: Any,  # noqa: F811
) -> None:
    """The end of the term waits for whoever is writing the file again. Without that, the file
    was deleted first and written after."""
    aid, auth_id = draft_authorization
    doc = upload(eng, aid, auth_id).json()["documents"][0]
    letter = db.get(AuthorizationDocument, uuid.UUID(doc["id"]))
    assert letter is not None and letter.scan_status == "clean"
    key = letter.storage_key
    letter.retain_until = utcnow() - timedelta(days=1)
    db.commit()
    store = two_keys()
    slow = DocumentStore(SlowStore(get_settings().storage_local_dir), store.keyring)
    (file,) = [f for f in _files(db) if f.storage_key == key]

    def move() -> Any:
        report = reencrypt.Report()
        with get_sessionmaker()() as s:
            reencrypt._move(s, slow, file, report)
            s.commit()
        return report

    def purge() -> int:
        assert SlowStore.reached.wait(timeout=60)
        threading.Timer(1.0, SlowStore.go_on.set).start()
        with get_sessionmaker()() as s:
            n = lifecycle.purge_expired_documents(s)
            s.commit()
        return n

    moved, purged = race([move, purge])
    assert moved.moved == 1 and purged >= 1
    db.refresh(letter)
    assert letter.purged_at is not None and not store.exists(eng.client.id, key)
    with pytest.raises(StorageError):
        store.get(eng.client.id, key)


def _files(db: Session) -> list[Any]:  # noqa: F811
    from tests.test_stored_files import all_files

    return all_files(db)
