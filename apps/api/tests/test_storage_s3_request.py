"""Sprint 06.2: the S3 upload request carries no ACL (runs without an S3 service).

The storage identity is granted no ACL-writing permission (with it, a compromised
application could make objects "public-read"); objects are private by default.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.core.config import get_settings
from app.services.storage import EraseError, S3Storage


class _Client:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def put_object(self, **kwargs: Any) -> None:
        self.calls.append(kwargs)


def test_upload_sends_no_acl_header(monkeypatch: pytest.MonkeyPatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "s3_manage_bucket", False)
    monkeypatch.setattr(s, "s3_endpoint_url", "http://storage.invalid:8333")
    storage = S3Storage()
    fake = _Client()
    storage.client = fake
    storage.put("org/x/documents/a", b"CAE1ciphertext", retain_until=None)
    (call,) = fake.calls
    assert "ACL" not in call and "GrantRead" not in call
    assert call["ContentType"] == "application/octet-stream"


# --- Sprint 12: deletion on a versioned bucket --------------------------------------------


def _client_error(code: str) -> Exception:
    from botocore.exceptions import ClientError

    return ClientError({"Error": {"Code": code}}, "DeleteObject")


class _VersionedBucket:
    """The documented S3 rules only: a delete without a version id adds a marker, one
    with it removes that version, unless Object Lock or the policy refuses."""

    def __init__(self, status: str | None = "Enabled") -> None:
        self.status = status
        self.versions: dict[str, list[str]] = {}
        self.markers: list[str] = []
        self.locked: set[str] = set()
        self.denied = False

    def get_bucket_versioning(self, **_: Any) -> dict[str, Any]:
        return {"Status": self.status} if self.status else {}

    def get_paginator(self, name: str) -> Any:
        assert name == "list_object_versions"
        return self

    def paginate(self, *, Bucket: str, Prefix: str) -> list[dict[str, Any]]:  # noqa: N803
        found = [
            {"Key": k, "VersionId": v}
            for k, ids in self.versions.items()
            if k.startswith(Prefix)
            for v in ids
        ]
        # One version per page: the caller must read them all.
        return [{"Versions": [v]} for v in found] or [{}]

    def delete_object(self, *, Bucket: str, Key: str, VersionId: str | None = None) -> None:  # noqa: N803
        if VersionId is None:
            if self.status:
                self.markers.append(Key)
            else:
                self.versions.pop(Key, None)
            return
        if self.denied or VersionId in self.locked:
            raise _client_error("AccessDenied")
        self.versions[Key].remove(VersionId)

    def head_object(self, *, Bucket: str, Key: str) -> None:  # noqa: N803
        if Key not in self.versions or Key in self.markers:
            raise _client_error("404")


@pytest.fixture
def bucket(monkeypatch: pytest.MonkeyPatch) -> tuple[S3Storage, _VersionedBucket]:
    s = get_settings()
    monkeypatch.setattr(s, "s3_manage_bucket", False)
    monkeypatch.setattr(s, "s3_endpoint_url", "http://storage.invalid:8333")
    storage, fake = S3Storage(), _VersionedBucket()
    fake.versions = {"org/x/a": ["v1", "v2", "v3"], "org/x/a2": ["w1"]}
    storage.client = fake
    return storage, fake


def test_erase_removes_every_version_of_that_key_only(
    bucket: tuple[S3Storage, _VersionedBucket],
) -> None:
    storage, fake = bucket
    storage.erase("org/x/a")
    assert fake.versions == {"org/x/a": [], "org/x/a2": ["w1"]}
    storage.erase("org/x/a")  # nothing left: still a success
    fake.status = "Suspended"  # older versions stay after versioning is suspended
    storage.erase("org/x/a2")
    assert fake.versions["org/x/a2"] == []


@pytest.mark.parametrize("why", ["object_lock", "policy"])
def test_erase_refuses_while_a_version_remains(
    bucket: tuple[S3Storage, _VersionedBucket], why: str
) -> None:
    storage, fake = bucket
    if why == "object_lock":
        fake.locked = {"v2"}
    else:
        fake.denied = True
    with pytest.raises(EraseError, match="AccessDenied"):
        storage.erase("org/x/a")
    assert "v2" in fake.versions["org/x/a"]
    # The older, weaker delete still hides the object (quarantine, drafts), as before.
    storage.delete("org/x/a")
    assert fake.markers == ["org/x/a"]


def test_erase_on_a_bucket_without_versions(
    bucket: tuple[S3Storage, _VersionedBucket],
) -> None:
    storage, fake = bucket
    fake.status = None
    storage.erase("org/x/a")
    assert "org/x/a" not in fake.versions
