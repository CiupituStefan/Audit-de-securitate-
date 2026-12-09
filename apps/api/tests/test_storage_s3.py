"""Sprint 03 — S3 storage integration tests against a real S3-compatible service.

Run in CI against SeaweedFS. Locally they are skipped unless ``CA_TEST_S3_ENDPOINT``,
``CA_TEST_S3_ACCESS_KEY`` and ``CA_TEST_S3_SECRET_KEY`` are set.
"""

from __future__ import annotations

import hashlib
import os
import urllib.error
import urllib.request
import uuid
from collections.abc import Iterator
from datetime import timedelta

import pytest
from pydantic import SecretStr

from app.core.config import get_settings
from app.db.base import utcnow
from app.services.storage import (
    DocumentStore,
    Keyring,
    RetentionActiveError,
    S3Storage,
    StorageAccessDeniedError,
    StorageIntegrityError,
    new_key,
)

ENDPOINT = os.environ.get("CA_TEST_S3_ENDPOINT")
pytestmark = pytest.mark.skipif(not ENDPOINT, reason="CA_TEST_S3_ENDPOINT not set")


@pytest.fixture
def s3(monkeypatch: pytest.MonkeyPatch) -> Iterator[S3Storage]:
    s = get_settings()
    monkeypatch.setattr(s, "storage_backend", "s3")
    monkeypatch.setattr(s, "s3_endpoint_url", ENDPOINT)
    monkeypatch.setattr(s, "s3_bucket", f"ca-test-{uuid.uuid4().hex[:12]}")
    monkeypatch.setattr(s, "s3_access_key", SecretStr(os.environ["CA_TEST_S3_ACCESS_KEY"]))
    monkeypatch.setattr(s, "s3_secret_key", SecretStr(os.environ["CA_TEST_S3_SECRET_KEY"]))
    monkeypatch.setattr(s, "s3_manage_bucket", True)
    backend = S3Storage()
    yield backend
    # Clean up the throw-away bucket.
    for obj in backend.client.list_objects_v2(Bucket=backend.bucket).get("Contents", []):
        backend.client.delete_object(Bucket=backend.bucket, Key=obj["Key"])
    backend.client.delete_bucket(Bucket=backend.bucket)


def test_write_read_delete_with_encryption_at_rest(s3: S3Storage) -> None:
    store = DocumentStore(s3, Keyring.from_settings())
    org = uuid.uuid4()
    key = new_key(org, "documents", "authorizations", "a")
    data = b"%PDF-1.4 signed authorization letter"
    store.put(org, key, data, retain_until=None)
    assert store.exists(org, key)
    assert store.get(org, key, sha256=hashlib.sha256(data).hexdigest()) == data
    # What the storage service holds is ciphertext only.
    raw = s3.client.get_object(Bucket=s3.bucket, Key=key)["Body"].read()
    assert data not in raw and raw.startswith(b"CAE1")
    store.delete(org, key, retain_until=None, now=utcnow())
    assert not store.exists(org, key)


def test_objects_are_not_publicly_readable(s3: S3Storage) -> None:
    store = DocumentStore(s3, Keyring.from_settings())
    org = uuid.uuid4()
    key = new_key(org, "documents", "authorizations", "a")
    store.put(org, key, b"%PDF-1.4 private", retain_until=None)
    url = f"{ENDPOINT}/{s3.bucket}/{key}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with pytest.raises(urllib.error.HTTPError) as exc:
        opener.open(url, timeout=10)  # noqa: S310 (local test endpoint)
    assert exc.value.code in (401, 403)
    with pytest.raises(urllib.error.HTTPError) as listing:
        opener.open(f"{ENDPOINT}/{s3.bucket}", timeout=10)  # noqa: S310
    assert listing.value.code in (401, 403)


def test_cross_organisation_access_is_refused(s3: S3Storage) -> None:
    store = DocumentStore(s3, Keyring.from_settings())
    org_a, org_b = uuid.uuid4(), uuid.uuid4()
    key = new_key(org_a, "documents", "authorizations", "a")
    store.put(org_a, key, b"%PDF-1.4 a", retain_until=None)
    with pytest.raises(StorageAccessDeniedError):
        store.get(org_b, key)
    with pytest.raises(StorageAccessDeniedError):
        store.delete(org_b, key, retain_until=None, now=utcnow())
    with pytest.raises(StorageAccessDeniedError):
        store.put(org_b, key, b"overwrite", retain_until=None)
    assert store.get(org_a, key) == b"%PDF-1.4 a"


def test_retention_and_tamper_detection(s3: S3Storage) -> None:
    store = DocumentStore(s3, Keyring.from_settings())
    org = uuid.uuid4()
    key = new_key(org, "documents", "authorizations", "a")
    until = utcnow() + timedelta(days=30)
    store.put(org, key, b"%PDF-1.4 kept", retain_until=until)
    with pytest.raises(RetentionActiveError):
        store.delete(org, key, retain_until=until, now=utcnow())
    assert store.exists(org, key)
    # Modified directly in the bucket => refused on read.
    s3.client.put_object(Bucket=s3.bucket, Key=key, Body=b"CAE1\x02k1garbage")
    with pytest.raises(StorageIntegrityError):
        store.get(org, key)


def test_wrong_credentials_are_rejected(s3: S3Storage, monkeypatch: pytest.MonkeyPatch) -> None:
    store = DocumentStore(s3, Keyring.from_settings())
    org = uuid.uuid4()
    key = new_key(org, "documents", "authorizations", "a")
    store.put(org, key, b"%PDF-1.4 x", retain_until=None)
    monkeypatch.setattr(get_settings(), "s3_secret_key", SecretStr("wrong-secret-value"))
    monkeypatch.setattr(get_settings(), "s3_manage_bucket", False)
    intruder = S3Storage()
    from botocore.exceptions import ClientError

    with pytest.raises(ClientError):
        intruder.get(key)
