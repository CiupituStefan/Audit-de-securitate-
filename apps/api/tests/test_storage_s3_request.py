"""Sprint 06.2: the S3 upload request carries no ACL (runs without an S3 service).

The storage identity is granted no ACL-writing permission (with it, a compromised
application could make objects "public-read"); objects are private by default.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.core.config import get_settings
from app.services.storage import S3Storage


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
