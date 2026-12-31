"""Sprint 23, the defects found first: settings of the earlier storage keys that nobody
noticed (R141-R143), and a missing file that nobody heard of (R144)."""

from __future__ import annotations

import base64
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from pydantic import SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models import (
    AuditAuthorization,
    AuditEvent,
    AuthorizationDocument,
    DataExportPart,
    LibraryDocumentVersion,
    OperationFile,
    ReportVersion,
    TechnicalEvidence,
)
from app.services.storage import (
    Keyring,
    LocalStorage,
    S3Storage,
    StorageError,
    StorageIntegrityError,
    StorageMissingError,
    StorageRefusedError,
    get_document_store,
)
from tests.conftest import LoggedIn
from tests.test_data_export import (  # noqa: F401
    ask,
    cloud,
    eng,
    error,
    methodology,
    privileged,
    rep,
    rich,
    sandbox,
)
from tests.test_data_export import path as export_path
from tests.test_key_hardening import _prod_settings
from tests.test_library import ready as library_document
from tests.test_library import share
from tests.test_operations import new_request

ROOT = Path(__file__).resolve().parents[3]


def key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


A, B = key(), key()


# --- the settings of the keys (R141-R143) -------------------------------------------------


@pytest.mark.parametrize("file", ["docker-compose.yml", "infra/pilot/compose.yml"])
def test_the_name_of_the_key_reaches_the_application(file: str) -> None:
    line = "CA_STORAGE_ENCRYPTION_KEY_ID: ${CA_STORAGE_ENCRYPTION_KEY_ID:-k1}"
    assert line in (ROOT / file).read_text()


def test_the_earlier_keys_reach_the_application() -> None:
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "CA_STORAGE_PREVIOUS_KEYS: ${CA_STORAGE_PREVIOUS_KEYS:-}" in compose
    # The pilot gives secrets as files: this one is read only when it exists.
    pilot = (ROOT / "infra/pilot/env-from-secrets.sh").read_text()
    assert re.search(
        r"if \[ -f /run/secrets/ca_storage_previous_keys \]; then\n\s+"
        r'export CA_STORAGE_PREVIOUS_KEYS="\$\(s ca_storage_previous_keys\)"\nfi',
        pilot,
    )


def test_every_setting_of_the_example_reaches_the_application() -> None:
    """What ``.env.example`` offers and Compose does not pass on is ignored in silence."""
    compose = (ROOT / "docker-compose.yml").read_text()
    offered = re.findall(r"^#? ?(CA_[A-Z0-9_]+)=", (ROOT / ".env.example").read_text(), re.M)
    assert "CA_STORAGE_PREVIOUS_KEYS" in offered
    assert [n for n in offered if "${" + n not in compose] == []


@pytest.mark.parametrize(
    ("previous", "message"),
    [
        ("k1=" + A, "must be a JSON object"),
        (json.dumps([A]), "must be a JSON object"),
        (json.dumps({"k0": {"key": A}}), "must be a JSON object"),
        (json.dumps({"k 0": A}), "a name has 1 to 32"),
        (json.dumps({"k1": A}), "repeats the name k1"),
        (f'{{"k0": "{A}", "k0": "{B}"}}', "gives the name k0 twice"),
        (json.dumps({"k0": A[:20]}), "named k0 must be a urlsafe"),
    ],
)
def test_production_refuses_wrong_earlier_keys(previous: str, message: str) -> None:
    with pytest.raises(ValidationError) as exc:
        _prod_settings(storage_previous_keys=previous)
    assert message in str(exc.value)
    assert A not in str(exc.value) and B not in str(exc.value) and A[:20] not in str(exc.value)


def test_production_refuses_one_key_under_two_names() -> None:
    good = _prod_settings(storage_previous_keys=json.dumps({"k0": A}))
    assert good.storage_previous_key_map() == {"k0": A}
    for empty in ("", "  ", "{}"):  # as Compose passes it when nothing is set
        assert _prod_settings(storage_previous_keys=empty).storage_previous_key_map() == {}
    for over in (
        {"storage_previous_keys": json.dumps({"k0": A, "k00": A})},
        {"storage_previous_keys": json.dumps({"k0": A}), "storage_encryption_key": A},
    ):
        with pytest.raises(ValidationError, match="reuses the value"):
            _prod_settings(**over)


def test_every_environment_wants_them_well_written() -> None:
    with pytest.raises(ValidationError, match="must be a JSON object"):
        Settings(environment="test", storage_previous_keys=SecretStr("not json"))


def test_the_store_never_ignores_an_earlier_key(monkeypatch: pytest.MonkeyPatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "storage_encryption_key", SecretStr(B))
    monkeypatch.setattr(s, "storage_previous_keys", SecretStr(json.dumps({"k1": A})))
    with pytest.raises(StorageError, match="repeats the name k1"):
        Keyring.from_settings()


# --- a file that is not there (R144) ------------------------------------------------------


class _Bucket:
    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def get_object(self, **_: Any) -> Any:
        raise self.exc


def _answer(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code}}, "GetObject")


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (_answer("NoSuchKey"), StorageMissingError),
        (_answer("AccessDenied"), StorageRefusedError),
        # About the store, not about the file.
        (_answer("SignatureDoesNotMatch"), ClientError),
        (_answer("NoSuchBucket"), ClientError),
        (_answer("SlowDown"), ClientError),
        (EndpointConnectionError(endpoint_url="http://s3"), EndpointConnectionError),
    ],
)
def test_what_the_store_says(
    answer: Exception, expected: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "s3_endpoint_url", "http://storage.invalid:8333")
    store = S3Storage()
    store.client = _Bucket(answer)
    with pytest.raises(expected):
        store.get("org/x/documents/a")


def _file(storage_key: str) -> Path:
    return Path(get_settings().storage_local_dir) / storage_key


def _failures(db: Session, target: Any) -> list[tuple[Any, ...]]:
    db.expire_all()
    rows = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.outcome == "failure", AuditEvent.target_id == str(target))
        .order_by(AuditEvent.id)
    )
    return [(e.action, e.details["error"], e.organization_id) for e in rows]


@pytest.mark.parametrize("damage", ["missing", "altered"])
def test_every_download_says_so_and_leaves_a_trace(rich: Any, db: Session, damage: str) -> None:  # noqa: F811
    e, aid = rich.e, uuid.UUID(rich.audit_id)
    firm, client = e.lead.user.memberships[0].organization_id, e.client.id
    export = ask(db, e.client_admin, e.client).json()
    d = library_document(e.client_admin, e.client.id, title="Other policy")
    shared = share(e.client_admin, d, rich.audit_id).json()["shares"][0]

    def one(model: Any, *where: Any) -> Any:
        row = db.scalar(select(model).where(*where).limit(1))
        assert row is not None, model
        return row

    mine = select(AuditAuthorization.id).where(AuditAuthorization.audit_id == aid)
    doc = one(
        AuthorizationDocument,
        AuthorizationDocument.scan_status == "clean",
        AuthorizationDocument.authorization_id.in_(mine),
    )
    answer = one(OperationFile, OperationFile.audit_id == aid, OperationFile.scan_status == "clean")
    evidence = one(TechnicalEvidence, TechnicalEvidence.audit_id == aid)
    report = one(
        ReportVersion, ReportVersion.audit_id == aid, ReportVersion.artifact_pdf_key.is_not(None)
    )
    lib = one(LibraryDocumentVersion, LibraryDocumentVersion.document_id == uuid.UUID(d["id"]))
    part = one(DataExportPart, DataExportPart.export_id == uuid.UUID(export["id"]))
    here = f"/audits/{rich.audit_id}"
    unavailable = "document.unavailable"
    trace = "document.integrity_failure"
    cases: list[tuple[LoggedIn, str, str, Any, str, str, uuid.UUID]] = [
        (
            e.lead,
            f"{here}/authorizations/{doc.authorization_id}/documents/{doc.id}/download",
            doc.storage_key,
            doc.id,
            unavailable,
            trace,
            firm,
        ),
        (
            e.lead,
            f"{here}/requests/{answer.owner_id}/files/{answer.id}/download",
            answer.storage_key,
            answer.id,
            unavailable,
            trace,
            firm,
        ),
        (
            e.lead,
            f"{here}/technical/evidence/{evidence.id}/raw",
            evidence.storage_key,
            evidence.id,
            unavailable if damage == "missing" else "technical.evidence_integrity_failed",
            trace,
            firm,
        ),
        (
            e.lead,
            f"{here}/reports/{report.report_id}/versions/{report.id}/render?format=pdf",
            report.artifact_pdf_key,
            report.id,
            "report.artifact_unavailable",
            "report.integrity_failure",
            firm,
        ),
        (
            e.client_admin,
            f"/library/documents/{d['id']}/versions/{lib.id}/download",
            lib.storage_key,
            lib.id,
            unavailable,
            trace,
            client,
        ),
        (
            e.client_admin,
            export_path(e.client, f"/{export['id']}/parts/1"),
            part.storage_key,
            export["id"],
            unavailable,
            "data_export.downloaded",
            client,
        ),
    ]
    expected = "StorageMissingError" if damage == "missing" else "StorageIntegrityError"
    for who, where, storage_key, target, code, action, organization in cases:
        file = _file(storage_key)
        raw = file.read_bytes()
        if damage == "missing":
            file.unlink()
        else:
            file.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        r = who.get(where)
        assert (r.status_code, error(r)) == (409, code), where
        assert _failures(db, target) == [(action, expected, organization)], where
        if file.exists():
            file.unlink()
        file.write_bytes(raw)
        assert who.get(where).status_code == 200, where

    # Used again from the library: nothing of the request stays, but the trace does.
    file = _file(lib.storage_key)
    file.unlink()
    r = e.lead.get(f"{here}/documents/{shared['id']}/download")
    assert (r.status_code, error(r)) == (409, unavailable)
    req = new_request(e, rich.audit_id, title="Policy please")
    before = db.scalars(select(OperationFile.id)).all()
    r = e.client_admin.post(
        f"{here}/requests/{req['id']}/files/from-library",
        json={"version": req["version"], "library_version_id": str(lib.id)},
    )
    assert (r.status_code, error(r)) == (409, unavailable), r.text
    assert db.scalars(select(OperationFile.id)).all() == before
    assert [o for _, _, o in _failures(db, lib.id)] == [client, firm, client]


def test_a_store_that_does_not_answer_is_not_a_missing_file(
    rich: Any,  # noqa: F811
    db: Session,
    app: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    e = rich.e
    mine = LibraryDocumentVersion.organization_id == e.client.id
    lib = db.scalar(select(LibraryDocumentVersion).where(mine).limit(1))
    assert lib is not None

    def silent(*_: Any, **__: Any) -> bytes:
        raise EndpointConnectionError(endpoint_url="http://secret-host:8333")

    monkeypatch.setattr(LocalStorage, "get", silent)
    r = e.client_admin.get(f"/library/documents/{lib.document_id}/versions/{lib.id}/download")
    assert (r.status_code, error(r)) == (503, "server.unavailable")
    assert r.headers["retry-after"] == "5" and "secret-host" not in r.text
    assert _failures(db, lib.id) == []


def test_missing_evidence_is_not_intact(rich: Any, db: Session) -> None:  # noqa: F811
    mine = TechnicalEvidence.audit_id == uuid.UUID(rich.audit_id)
    ev = db.scalar(select(TechnicalEvidence).where(mine).limit(1))
    assert ev is not None
    get_document_store().backend.delete(ev.storage_key)
    r = rich.e.lead.post(f"/audits/{rich.audit_id}/technical/evidence/{ev.id}/verify")
    assert r.status_code == 200 and r.json()["intact"] is False


def test_an_unknown_key_is_an_integrity_error(monkeypatch: pytest.MonkeyPatch) -> None:
    ring = Keyring("k1", {"k1": os.urandom(32)})
    blob = ring.encrypt(b"x", b"org/a")
    with pytest.raises(StorageIntegrityError, match="unknown storage key id"):
        Keyring("k2", {"k2": os.urandom(32)}).decrypt(blob, b"org/a")
