"""Sprint 23: a new key for files in a real S3-compatible service, with versions and Object
Lock. Skipped without ``CA_TEST_S3_ENDPOINT``, like ``tests/test_storage_s3.py``."""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from botocore.exceptions import ClientError
from pydantic import SecretStr
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.services.storage import (
    DocumentStore,
    Keyring,
    S3Storage,
    StorageIntegrityError,
    get_document_store,
    new_key,
)
from app.services.stored_files import checks, keys
from tests.test_data_export import (  # noqa: F401
    cloud,
    eng,
    methodology,
    privileged,
    rep,
    rich,
    sandbox,
)
from tests.test_storage_s3 import ENDPOINT, _versions, s3  # noqa: F401
from tests.test_stored_files import NEW, OLD, all_files, one, one_transaction, run_cli  # noqa: F401

pytestmark = pytest.mark.skipif(not ENDPOINT, reason="CA_TEST_S3_ENDPOINT not set")

K1, K2 = os.urandom(32), os.urandom(32)
DATA = b"%PDF-1.4 signed authorization letter"
SHA = hashlib.sha256(DATA).hexdigest()
ORG = uuid.uuid4()


def stores(s3: S3Storage) -> tuple[DocumentStore, DocumentStore, DocumentStore]:  # noqa: F811
    """Before the change, during it, and when the earlier key is gone."""
    return (
        DocumentStore(s3, Keyring("k1", {"k1": K1})),
        DocumentStore(s3, Keyring("k2", {"k2": K2, "k1": K1})),
        DocumentStore(s3, Keyring("k2", {"k2": K2})),
    )


def versioned(s3: S3Storage) -> None:  # noqa: F811
    s3._ensure_bucket()
    s3.client.put_bucket_versioning(Bucket=s3.bucket, VersioningConfiguration={"Status": "Enabled"})


@pytest.mark.parametrize("versions", [False, True])
def test_the_object_is_replaced_and_what_was_there_goes(s3: S3Storage, versions: bool) -> None:  # noqa: F811
    if versions:
        versioned(s3)
    before, both, after = stores(s3)
    key, neighbour = (new_key(ORG, "documents", "a") for _ in range(2))
    before.put(ORG, key, DATA)
    before.put(ORG, neighbour, DATA)
    assert Keyring.name_in(s3.head(key)) == "k1" and len(s3.head(key)) < 200
    both.reencrypt(ORG, key, sha256=SHA)
    assert after.get(ORG, key, sha256=SHA) == DATA
    assert Keyring.name_in(s3.head(key)) == "k2"
    if versions:
        (old,) = s3.older_versions(key)
        assert Keyring.name_in(s3.head_of(old)) == "k1"  # still there until it is removed
        assert [v.key for v in s3.older_versions()] == [key]
        assert s3.remove_older(key) == []
    assert len(_versions(s3, key)) == 1 and list(s3.older_versions()) == []
    assert before.get(ORG, neighbour, sha256=SHA) == DATA


@pytest.mark.parametrize("versions", [False, True])
def test_what_cannot_be_read_back_is_undone(s3: S3Storage, versions: bool) -> None:  # noqa: F811
    if versions:
        versioned(s3)
    before, _, _ = stores(s3)
    key = new_key(ORG, "documents", "a")
    before.put(ORG, key, DATA)
    raw = s3.get(key)

    def not_right(_: bytes) -> None:
        raise StorageIntegrityError("not what was written")

    with pytest.raises(StorageIntegrityError):
        s3.replace(key, b"something else", check=not_right)
    assert s3.get(key) == raw and before.get(ORG, key, sha256=SHA) == DATA
    assert len(_versions(s3, key)) == 1


def test_the_lock_and_the_hold_go_with_it(
    s3: S3Storage,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(get_settings(), "s3_object_lock", True)
    before, both, after = stores(s3)
    key = new_key(ORG, "documents", "a")
    until = (utcnow() + timedelta(seconds=12)).replace(microsecond=0)
    before.put(ORG, key, DATA, retain_until=until)
    hold: dict[str, Any] = {"Bucket": s3.bucket, "Key": key}
    s3.client.put_object_legal_hold(**hold, LegalHold={"Status": "ON"})

    both.reencrypt(ORG, key, sha256=SHA)
    assert after.get(ORG, key, sha256=SHA) == DATA
    kept = s3.client.get_object_retention(Bucket=s3.bucket, Key=key)["Retention"]
    assert (kept["Mode"], kept["RetainUntilDate"]) == ("COMPLIANCE", until)
    assert s3.client.get_object_legal_hold(**hold)["LegalHold"]["Status"] == "ON"
    # The one of before cannot go yet, and is counted with its date.
    (old,) = s3.remove_older(key)
    assert (old.key, old.locked_until, old.held) == (key, until, True)
    assert Keyring.name_in(s3.head_of(old)) == "k1"
    # Nor can the new one: nothing was made easier to delete.
    with pytest.raises(ClientError):
        s3.client.delete_object(
            Bucket=s3.bucket,
            Key=key,
            VersionId=s3.client.head_object(Bucket=s3.bucket, Key=key)["VersionId"],
        )
    for version in _versions(s3, key):
        s3.client.put_object_legal_hold(**hold, VersionId=version, LegalHold={"Status": "OFF"})
    time.sleep(max(0.0, (until - utcnow()).total_seconds()) + 2)
    assert s3.remove_older(key) == []
    assert after.get(ORG, key, sha256=SHA) == DATA and len(_versions(s3, key)) == 1
    # A lock that is over is not renewed.
    both.reencrypt(ORG, key, sha256=SHA)
    with pytest.raises(ClientError):
        s3.client.get_object_retention(Bucket=s3.bucket, Key=key)
    assert s3.remove_older(key) == []


def test_everything_with_the_commands_and_the_check(
    s3: S3Storage,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
    db: Session,
    one_transaction: None,  # noqa: F811
    capsys: Any,
) -> None:
    settings = get_settings()

    def use(name: str, value: str, earlier: str = "") -> DocumentStore:
        monkeypatch.setattr(settings, "storage_encryption_key_id", name)
        monkeypatch.setattr(settings, "storage_encryption_key", SecretStr(value))
        monkeypatch.setattr(settings, "storage_previous_keys", SecretStr(earlier))
        get_document_store.cache_clear()
        return get_document_store()

    versioned(s3)
    try:
        keys.register(db, use("k1", OLD).keyring)
        request.getfixturevalue("rich")
        total = len(all_files(db))
        store = use("k2", NEW, f'{{"k1": "{OLD}"}}')
        keys.register(db, store.keyring)
        # Stopped after the new version was written, before the one of before was removed.
        real = S3Storage.remove_older

        def stops(*_: Any) -> Any:
            raise KeyboardInterrupt

        monkeypatch.setattr(S3Storage, "remove_older", stops)
        assert run_cli("storage-reencrypt") == 130
        monkeypatch.setattr(S3Storage, "remove_older", real)
        assert run_cli("storage-status") == 1
        shown = capsys.readouterr().out
        assert "key k2 (current): 1" in shown and f"key k1: {total - 1}" in shown
        assert "versions of before still in the bucket: 1" in shown
        assert run_cli("storage-reencrypt") == 0
        assert run_cli("storage-status") == 0
        assert "versions of before" not in capsys.readouterr().out

        store = use("k2", NEW)
        done = checks.run(db, store)
        assert done.found == {"ok": total}
        evidence = one(db, "technical_evidence").storage_key
        s3.erase(evidence)
        letter = one(db, "authorization_documents").storage_key
        s3.client.put_object(Bucket=s3.bucket, Key=letter, Body=b"CAE1\x02k2garbage")
        done = checks.run(db, store, utcnow() + timedelta(days=1))
        assert (done.found["missing"], done.found["damaged"], done.stopped) == (1, 1, None)
        # Another bucket by mistake: nothing in it, and nothing is said about the files.
        monkeypatch.setattr(store.backend, "bucket", f"{s3.bucket}-other")
        assert checks.run(db, store, utcnow() + timedelta(days=2)).stopped == "no_answer"
    finally:
        get_document_store.cache_clear()
