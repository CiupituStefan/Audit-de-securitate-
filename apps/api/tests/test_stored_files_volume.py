"""Sprint 23 — a new key and the regular check at volume: 2 000 files of 64 KB.

A measurement, run on its own; with ``CA_TEST_S3_ENDPOINT`` also on a storage service that
keeps versions:

    CA_RUN_VOLUME=1 pytest tests/test_stored_files_volume.py -s --no-cov
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.operations import FileOwnerKind
from app.db.base import utcnow
from app.models import OperationFile, StoredFileCheck
from app.services.storage import DocumentStore, get_document_store, new_key
from app.services.stored_files import checks, keys, reencrypt
from tests.conftest import owner_role
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_storage_s3 import ENDPOINT, s3  # noqa: F401
from tests.test_stored_files import one_transaction  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_VOLUME") != "1", reason="measurement: run with CA_RUN_VOLUME=1"
)

FILES, SIZE = int(os.environ.get("CA_VOLUME_FILES", "2000")), 64 * 1024


def new() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


@pytest.mark.parametrize("backend", ["local", "s3"])
def test_two_thousand_files(
    backend: str,
    eng: Engagement,  # noqa: F811
    db: Session,
    one_transaction: None,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    request: pytest.FixtureRequest,
) -> None:
    settings = get_settings()
    if backend == "s3":
        if not ENDPOINT:
            pytest.skip("CA_TEST_S3_ENDPOINT not set")
        s3_ = request.getfixturevalue("s3")
        s3_._ensure_bucket()
        s3_.client.put_bucket_versioning(
            Bucket=s3_.bucket, VersioningConfiguration={"Status": "Enabled"}
        )
    monkeypatch.setattr(settings, "storage_local_dir", str(tmp_path))
    k1, k2 = new(), new()

    def use(name: str, value: str, **earlier: str) -> DocumentStore:
        monkeypatch.setattr(settings, "storage_encryption_key_id", name)
        monkeypatch.setattr(settings, "storage_encryption_key", SecretStr(value))
        monkeypatch.setattr(settings, "storage_previous_keys", SecretStr(json.dumps(earlier)))
        get_document_store.cache_clear()
        store = get_document_store()
        keys.register(db, store.keyring)
        return store

    took: dict[str, float] = {}

    def timed(name: str, what: Any) -> Any:
        started = time.perf_counter()
        out = what()
        took[name] = round(time.perf_counter() - started, 2)
        return out

    try:
        store, aid = use("k1", k1), uuid.UUID(str(create_audit(eng)["id"]))
        for i in range(FILES):
            data = b"%PDF-1.4 " + os.urandom(SIZE)
            key = new_key(eng.client.id, "documents", "requests", str(aid))
            store.put(eng.client.id, key, data)
            db.add(
                OperationFile(
                    audit_id=aid,
                    client_organization_id=eng.client.id,
                    owner_kind=FileOwnerKind.DOCUMENT_REQUEST,
                    owner_id=uuid.uuid4(),
                    filename=f"file-{i}.pdf",
                    version=1,
                    content_type="application/pdf",
                    size_bytes=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),
                    storage_key=key,
                    uploaded_side="client",
                    scan_status="clean",
                )
            )
        db.flush()
        with owner_role(db):
            db.execute(text("ANALYZE"))
        db.commit()

        store = use("k2", k2, k1=k1)
        engine: Any = None
        assert timed("status", lambda: reencrypt.status(engine, store)).by_key["k1"] >= FILES
        assert timed("reencrypt", lambda: reencrypt.reencrypt(engine, store)).moved >= FILES
        store = use("k2", k2)
        assert timed("status after", lambda: reencrypt.status(engine, store)).finished("k2")
        assert timed("again", lambda: reencrypt.reencrypt(engine, store)).moved == 0
        # The first nights: a part of them each.
        now, nights = utcnow() + timedelta(days=1), 0
        db.execute(text("DELETE FROM stored_file_checks"))
        while (db.scalar(select(func.count()).select_from(StoredFileCheck)) or 0) < FILES:
            done = timed("one night", lambda n=nights: checks.run(db, store, now + timedelta(n)))
            assert done.found == {"ok": done.looked} and done.looked <= FILES // 28 + 2
            nights += 1
        assert nights <= settings.stored_file_check_days - 2
        assert timed("page", lambda: checks.overview(db))["total"] >= FILES
        print(f"\n{backend}: {FILES} files of {SIZE // 1024} KB, {nights} nights, seconds: {took}")
        assert took["page"] < 2
    finally:
        if backend == "s3":
            for v in [
                v
                for v in s3_.client.get_paginator("list_object_versions").paginate(
                    Bucket=s3_.bucket
                )
            ]:
                gone = [
                    {"Key": x["Key"], "VersionId": x["VersionId"]} for x in v.get("Versions", [])
                ]
                s3_.client.delete_objects(Bucket=s3_.bucket, Delete={"Objects": gone})
        monkeypatch.undo()
        get_document_store.cache_clear()
