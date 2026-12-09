"""Sprint 03 — antivirus quarantine, document download rules and encrypted storage."""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus
from app.core.config import get_settings
from app.db.base import utcnow
from app.models import AuditEvent, AuthorizationDocument, Notification
from app.services import antivirus, documents, lifecycle
from app.services.antivirus import ClamdScanner, ScanStatus
from app.services.storage import (
    Keyring,
    LocalStorage,
    RetentionActiveError,
    StorageAccessDeniedError,
    StorageIntegrityError,
    get_document_store,
    new_key,
)
from tests.fake_clamd import EICAR, FakeClamd
from tests.test_audits import (  # noqa: F401  (fixtures)
    PDF,
    Engagement,
    approve_scope,
    create_audit,
    draft_authorization,
    eng,
    make_asset,
    privileged,
)

INFECTED_PDF = b"%PDF-1.4\n1 0 obj<< /Length 68 >>stream\n" + EICAR + b"\nendstream endobj\n%%EOF\n"


def upload(eng: Engagement, aid: str, auth_id: str, data: bytes = PDF, name: str = "a.pdf"):  # type: ignore[no-untyped-def]
    return eng.lead.post(
        f"/audits/{aid}/authorizations/{auth_id}/documents",
        files={"file": (name, data, "application/pdf")},
    )


def _doc_path(aid: str, auth_id: str, did: str) -> str:
    return f"/audits/{aid}/authorizations/{auth_id}/documents/{did}"


@pytest.fixture
def scanner_down(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the scanner at a port where nothing listens."""
    dead = FakeClamd(mode="drop")  # bound then closed => connection refused
    port = dead.port
    dead.server_close()
    monkeypatch.setattr(get_settings(), "av_clamd_host", "127.0.0.1")
    monkeypatch.setattr(get_settings(), "av_clamd_port", port)


# ---------------------------------------------------------------------------
# Scanner client
# ---------------------------------------------------------------------------


def test_clamd_client_reports_clean_infected_and_errors() -> None:
    s = get_settings()
    scanner = ClamdScanner(s.av_clamd_host, s.av_clamd_port, 10)
    clean = scanner.scan(PDF)
    assert clean.status == ScanStatus.CLEAN and clean.engine
    infected = scanner.scan(INFECTED_PDF)
    assert infected.status == ScanStatus.INFECTED
    assert infected.signature and infected.signature.startswith("Eicar")

    garbage = FakeClamd(mode="garbage").start()
    try:
        r = ClamdScanner("127.0.0.1", garbage.port, 5).scan(PDF)
        assert r.status == ScanStatus.ERROR and r.error == "unexpected_reply"
    finally:
        garbage.shutdown()
        garbage.server_close()
    refused = ClamdScanner("127.0.0.1", 1, 2).scan(PDF)
    assert refused.status == ScanStatus.ERROR and refused.error == "unavailable"


def test_disabled_scanner_never_reports_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "av_backend", "disabled")
    r = antivirus.get_scanner().scan(PDF)
    assert r.status == ScanStatus.ERROR and r.error == "not_configured"


# ---------------------------------------------------------------------------
# Upload pipeline
# ---------------------------------------------------------------------------


def test_clean_upload_is_scanned_encrypted_and_downloadable(
    eng: Engagement, draft_authorization, db: Session
) -> None:  # type: ignore[no-untyped-def]
    aid, auth_id = draft_authorization
    r = upload(eng, aid, auth_id)
    assert r.status_code == 201, r.text
    doc = r.json()["documents"][0]
    assert doc["scan_status"] == "clean" and doc["scan_engine"] and doc["scanned_at"]
    row = db.get(AuthorizationDocument, uuid.UUID(doc["id"]))
    assert row is not None
    client_id = eng.client.id
    assert row.storage_key.startswith(f"org/{client_id}/documents/")
    assert row.retain_until is not None and row.retain_until > utcnow() + timedelta(days=3000)
    # Encrypted at rest: the stored bytes never contain the plaintext.
    stored = (Path(get_settings().storage_local_dir) / row.storage_key).read_bytes()
    assert PDF not in stored and stored.startswith(b"CAE1")
    d = eng.lead.get(_doc_path(aid, auth_id, doc["id"]) + "/download")
    assert d.status_code == 200 and d.content == PDF
    events = {e.action: e for e in db.scalars(select(AuditEvent))}
    scan = events["document.scan"]
    assert scan.details["result"] == "clean" and scan.details["engine"]


def test_infected_upload_is_deleted_and_reported(
    eng: Engagement, draft_authorization, db: Session
) -> None:  # type: ignore[no-untyped-def]
    aid, auth_id = draft_authorization
    doc = upload(eng, aid, auth_id, INFECTED_PDF).json()["documents"][0]
    assert doc["scan_status"] == "infected" and doc["scan_signature"].startswith("Eicar")
    row = db.get(AuthorizationDocument, uuid.UUID(doc["id"]))
    assert row is not None and row.purged_at is not None
    assert not get_document_store().exists(eng.client.id, row.storage_key)
    assert eng.lead.get(_doc_path(aid, auth_id, doc["id"]) + "/download").status_code == 410
    # An infected document never counts as evidence.
    r = eng.client_admin.post(f"/audits/{aid}/authorizations/{auth_id}/approve")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "authorization.document_required"
    # The lead auditor is notified (the uploader is the lead here: actor not excluded
    # because the scan has no acting user).
    kinds = [n.kind.value for n in db.scalars(select(Notification))]
    assert "document_infected" in kinds
    assert kinds.count("document_infected") == 1


def test_antivirus_unavailable_keeps_file_in_quarantine(
    eng: Engagement, draft_authorization, db: Session, scanner_down: None
) -> None:  # type: ignore[no-untyped-def]
    aid, auth_id = draft_authorization
    doc = upload(eng, aid, auth_id).json()["documents"][0]
    assert doc["scan_status"] == "error"
    row = db.get(AuthorizationDocument, uuid.UUID(doc["id"]))
    assert row is not None and row.storage_key.startswith(f"org/{eng.client.id}/quarantine/")
    assert row.scan_error == "unavailable"
    # Not downloadable, not usable for approval.
    r = eng.lead.get(_doc_path(aid, auth_id, doc["id"]) + "/download")
    assert r.status_code == 409 and r.json()["error"]["code"] == "document.scan_pending"
    r = eng.client_admin.post(f"/audits/{aid}/authorizations/{auth_id}/approve")
    assert r.json()["error"]["code"] == "authorization.document_required"
    # The background job keeps the error state while the scanner is down.
    assert row.id in documents.pending_documents(db)


def test_rescan_after_antivirus_recovers(
    eng: Engagement, draft_authorization, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    aid, auth_id = draft_authorization
    s = get_settings()
    good_port = s.av_clamd_port
    monkeypatch.setattr(s, "av_clamd_port", 1)
    doc = upload(eng, aid, auth_id).json()["documents"][0]
    assert doc["scan_status"] == "error"
    monkeypatch.setattr(s, "av_clamd_port", good_port)
    r = eng.lead.post(_doc_path(aid, auth_id, doc["id"]) + "/scan")
    assert r.status_code == 200, r.text
    assert r.json()["documents"][0]["scan_status"] == "clean"
    # Already clean: no further rescan.
    assert eng.lead.post(_doc_path(aid, auth_id, doc["id"]) + "/scan").status_code == 409
    row = db.get(AuthorizationDocument, uuid.UUID(doc["id"]))
    assert row is not None and row.scan_attempts == 2


def test_pending_document_cannot_be_downloaded(
    eng: Engagement, draft_authorization, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    aid, auth_id = draft_authorization
    monkeypatch.setattr(get_settings(), "av_scan_mode", "async")
    # Broker unavailable in tests is fine: the document simply stays pending.
    monkeypatch.setattr(documents, "schedule_scan", lambda *a, **k: None)
    doc = upload(eng, aid, auth_id).json()["documents"][0]
    assert doc["scan_status"] == "pending"
    r = eng.lead.get(_doc_path(aid, auth_id, doc["id"]) + "/download")
    assert r.status_code == 409
    denied = db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "authorization.document_download",
            AuditEvent.outcome == "denied",
        )
    ).all()
    assert denied and denied[0].details["scan_status"] == "pending"
    # The worker path scans it.
    documents.scan_document(db, uuid.UUID(doc["id"]))
    assert eng.lead.get(_doc_path(aid, auth_id, doc["id"]) + "/download").status_code == 200


def test_tampered_object_is_refused(eng: Engagement, draft_authorization, db: Session) -> None:  # type: ignore[no-untyped-def]
    aid, auth_id = draft_authorization
    doc = upload(eng, aid, auth_id).json()["documents"][0]
    row = db.get(AuthorizationDocument, uuid.UUID(doc["id"]))
    assert row is not None
    path = Path(get_settings().storage_local_dir) / row.storage_key
    blob = bytearray(path.read_bytes())
    blob[-5] ^= 0xFF
    os.chmod(path, 0o600)
    path.write_bytes(bytes(blob))
    r = eng.lead.get(_doc_path(aid, auth_id, doc["id"]) + "/download")
    assert r.status_code == 409 and r.json()["error"]["code"] == "document.unavailable"
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "document.integrity_failure"))


# ---------------------------------------------------------------------------
# Storage primitives
# ---------------------------------------------------------------------------


def test_storage_tenant_prefix_isolation_and_integrity(tmp_path: Path) -> None:
    from app.services.storage import DocumentStore

    store = DocumentStore(LocalStorage(str(tmp_path)), Keyring.from_settings())
    org_a, org_b = uuid.uuid4(), uuid.uuid4()
    key = new_key(org_a, "documents", "authorizations", "x")
    data = b"%PDF-1.4 secret letter"
    store.put(org_a, key, data, retain_until=None)
    assert store.get(org_a, key, sha256=hashlib.sha256(data).hexdigest()) == data
    # Another organisation can never address org A's objects.
    with pytest.raises(StorageAccessDeniedError):
        store.get(org_b, key)
    with pytest.raises(StorageAccessDeniedError):
        store.delete(org_b, key, retain_until=None, now=utcnow())
    with pytest.raises(StorageAccessDeniedError):
        store.get(org_a, f"org/{org_a}/../{org_b}/documents/x")
    # Wrong expected hash => integrity error.
    with pytest.raises(StorageIntegrityError):
        store.get(org_a, key, sha256="0" * 64)
    # The ciphertext is bound to its key: copying it under another key fails.
    other = new_key(org_a, "documents", "authorizations", "y")
    (tmp_path / other).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / other).write_bytes((tmp_path / key).read_bytes())
    with pytest.raises(StorageIntegrityError):
        store.get(org_a, other)


def test_retention_blocks_early_deletion(tmp_path: Path) -> None:
    from app.services.storage import DocumentStore

    store = DocumentStore(LocalStorage(str(tmp_path)), Keyring.from_settings())
    org = uuid.uuid4()
    key = new_key(org, "documents", "authorizations", "x")
    until = utcnow() + timedelta(days=10)
    store.put(org, key, b"%PDF-1.4 x", retain_until=until)
    with pytest.raises(RetentionActiveError):
        store.delete(org, key, retain_until=until, now=utcnow())
    assert store.exists(org, key)
    store.delete(org, key, retain_until=until, now=until + timedelta(seconds=1))
    assert not store.exists(org, key)


def test_key_rotation_keeps_old_objects_readable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import base64
    import json

    from pydantic import SecretStr

    from app.services.storage import DocumentStore

    s = get_settings()
    old_key = base64.urlsafe_b64encode(os.urandom(32)).decode()
    new_key_material = base64.urlsafe_b64encode(os.urandom(32)).decode()
    monkeypatch.setattr(s, "storage_encryption_key", SecretStr(old_key))
    monkeypatch.setattr(s, "storage_encryption_key_id", "k1")
    org = uuid.uuid4()
    key = new_key(org, "documents", "authorizations", "x")
    DocumentStore(LocalStorage(str(tmp_path)), Keyring.from_settings()).put(
        org, key, b"%PDF old", retain_until=None
    )
    monkeypatch.setattr(s, "storage_encryption_key", SecretStr(new_key_material))
    monkeypatch.setattr(s, "storage_encryption_key_id", "k2")
    monkeypatch.setattr(s, "storage_previous_keys", SecretStr(json.dumps({"k1": old_key})))
    rotated = DocumentStore(LocalStorage(str(tmp_path)), Keyring.from_settings())
    assert rotated.get(org, key) == b"%PDF old"
    # Without the previous key the object cannot be decrypted.
    monkeypatch.setattr(s, "storage_previous_keys", None)
    with pytest.raises(StorageIntegrityError):
        DocumentStore(LocalStorage(str(tmp_path)), Keyring.from_settings()).get(org, key)


def test_purge_job_respects_retention_and_active_authorizations(
    eng: Engagement, draft_authorization, db: Session
) -> None:  # type: ignore[no-untyped-def]
    aid, auth_id = draft_authorization
    doc = upload(eng, aid, auth_id).json()["documents"][0]
    row = db.get(AuthorizationDocument, uuid.UUID(doc["id"]))
    assert row is not None
    assert lifecycle.purge_expired_documents(db) == 0  # retention not over
    assert row.retain_until is not None
    purged = lifecycle.purge_expired_documents(db, now=row.retain_until + timedelta(days=1))
    assert purged == 1
    assert row.purged_at is not None and row.scan_status == DocumentScanStatus.CLEAN
    assert not get_document_store().exists(eng.client.id, row.storage_key)
