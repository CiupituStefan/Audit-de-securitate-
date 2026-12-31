"""The files an export takes along, with names that are safe on any computer.

Only files named by an answer of the client's own pages are ever looked up, and the row
is checked again to belong to the exported organisation. A file that cannot be given
(disposed of, not scanned, infected, missing, altered) is listed with the reason.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
import uuid
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    AuditAuthorization,
    AuthorizationDocument,
    LibraryDocumentVersion,
    OperationFile,
    ReportSignature,
    ReportVersion,
    VulnerabilityDocument,
)
from app.services.storage import DocumentStore, StorageIntegrityError, StorageMissingError

MAX_NAME = 120
_RESERVED = re.compile(r"^(con|prn|aux|nul|com\d|lpt\d)(\.|$)", re.IGNORECASE)
_FORBIDDEN = re.compile(r'[<>:"/\\|?*]')


class FileStatus(StrEnum):
    INCLUDED = "included"
    DISPOSED = "disposed"  # at the end of its retention period
    NOT_SCANNED = "not_scanned"  # in quarantine: no one can open it on the platform
    INFECTED = "infected"  # refused and removed by the antivirus scan
    MISSING = "missing"  # recorded, but its content is not in the store
    ALTERED = "altered"  # the content is not the one that was recorded


def safe_name(value: str, fallback: str = "file") -> str:
    """One path segment: no separators, no controls, no reserved name, not too long."""
    text = unicodedata.normalize("NFC", value)
    text = "".join(c for c in text if unicodedata.category(c)[0] != "C")
    text = _FORBIDDEN.sub("_", text).strip(" .")
    if not text or set(text) == {"_"}:
        text = fallback
    if _RESERVED.match(text):
        text = "_" + text
    stem, dot, ext = text.rpartition(".")
    if not dot or len(ext) > 10:
        stem, ext = text, ""
    while len(f"{stem}.{ext}".encode()) > MAX_NAME:
        stem = stem[:-1]
    return f"{stem.rstrip(' .')}.{ext}" if ext else stem.rstrip(" .")


@dataclass
class FileRef:
    kind: str
    id: str
    path: str
    name: str
    sha256: str | None
    size: int | None
    status: FileStatus
    storage_key: str | None = None
    text: str | None = None  # written by the export itself (a control list)

    def record(self) -> dict[str, Any]:
        return {
            "path": self.path if self.status == FileStatus.INCLUDED else None,
            "name": self.name,
            "status": self.status.value,
            "kind": self.kind,
            "id": self.id,
            "size_bytes": self.size,
            "sha256": self.sha256,
        }


def _status(data: dict[str, Any]) -> FileStatus:
    scan = data.get("scan_status", "clean")
    if scan == "infected":
        return FileStatus.INFECTED
    if data.get("disposed_at"):
        return FileStatus.DISPOSED
    return FileStatus.INCLUDED if scan == "clean" else FileStatus.NOT_SCANNED


class Files:
    def __init__(self) -> None:
        self._refs: dict[tuple[str, str], FileRef] = {}
        self._taken: set[str] = set()

    def __iter__(self) -> Iterator[FileRef]:
        return iter(self._refs.values())

    def __len__(self) -> int:
        return len(self._refs)

    def _path(self, folder: str, name: str) -> str:
        parts = ["files", *(safe_name(p, "folder") for p in folder.split("/"))]
        stem, dot, ext = name.rpartition(".")
        if not dot:
            stem, ext = name, ""
        n = 1
        while True:
            suffix = f" ({n})" if n > 1 else ""
            path = "/".join([*parts, f"{stem}{suffix}{dot}{ext}"])
            # Two names that differ only in case are one file on many computers.
            if path.casefold() not in self._taken:
                self._taken.add(path.casefold())
                return path
            n += 1

    def add(self, kind: str, data: dict[str, Any], folder: str) -> str | None:
        """Where the file will be in the archive; ``None`` when it cannot be given."""
        key = (kind, str(data["id"]))
        ref = self._refs.get(key)
        if ref is None:
            name = str(data["filename"])
            ref = FileRef(
                kind=kind,
                id=key[1],
                path=self._path(folder, safe_name(name)),
                name=name,
                sha256=data.get("sha256"),
                size=data.get("size_bytes"),
                status=_status(data),
            )
            self._refs[key] = ref
        return ref.path if ref.status == FileStatus.INCLUDED else None

    def add_text(self, kind: str, identifier: str, name: str, folder: str, text: str) -> str:
        data = text.encode()
        ref = FileRef(
            kind=kind,
            id=identifier,
            path=self._path(folder, safe_name(name)),
            name=name,
            sha256=hashlib.sha256(data).hexdigest(),
            size=len(data),
            status=FileStatus.INCLUDED,
            text=text,
        )
        self._refs[(kind, identifier)] = ref
        return ref.path

    def locate(self, db: Session, organization_id: uuid.UUID) -> None:
        """Find the stored content of every file that can be given.

        The organisation is part of each query, and the store refuses any key outside
        the organisation's prefix: a file of another client cannot be reached even if
        an answer named it."""
        for kind, stmt in _queries(organization_id).items():
            wanted = [
                r for r in self._refs.values() if r.kind == kind and r.status == FileStatus.INCLUDED
            ]
            keys: dict[str, tuple[str | None, str | None]] = {}
            for chunk in _chunks([uuid.UUID(r.id) for r in wanted]):
                for i, key, digest in db.execute(stmt[1].where(stmt[0].in_(chunk))):
                    keys[str(i)] = (key, digest)
            for ref in wanted:
                ref.storage_key, digest = keys.get(ref.id, (None, None))
                if ref.storage_key is None:
                    ref.status = FileStatus.MISSING
                else:
                    ref.sha256 = digest


def _chunks(ids: list[uuid.UUID], size: int = 1000) -> Iterable[list[uuid.UUID]]:
    return (ids[i : i + size] for i in range(0, len(ids), size))


def _queries(org: uuid.UUID) -> dict[str, tuple[Any, Any]]:
    auth, op, lib, vul, rep = (
        AuthorizationDocument,
        OperationFile,
        LibraryDocumentVersion,
        VulnerabilityDocument,
        ReportVersion,
    )
    return {
        "authorization": (
            auth.id,
            select(auth.id, auth.storage_key, auth.sha256)
            .join(AuditAuthorization, AuditAuthorization.id == auth.authorization_id)
            .where(AuditAuthorization.client_organization_id == org),
        ),
        "operation": (
            op.id,
            select(op.id, op.storage_key, op.sha256).where(op.client_organization_id == org),
        ),
        "library": (
            lib.id,
            select(lib.id, lib.storage_key, lib.sha256).where(lib.organization_id == org),
        ),
        "vulnerability": (
            vul.id,
            select(vul.id, vul.storage_key, vul.sha256).where(vul.organization_id == org),
        ),
        "report_pdf": (
            rep.id,
            select(rep.id, rep.artifact_pdf_key, rep.artifact_pdf_sha256).where(
                rep.organization_id == org
            ),
        ),
        "report_html": (
            rep.id,
            select(rep.id, rep.artifact_html_key, rep.artifact_html_sha256).where(
                rep.organization_id == org
            ),
        ),
        "report_signed": (
            ReportSignature.id,
            select(
                ReportSignature.id,
                ReportSignature.signed_document_key,
                ReportSignature.signed_document_sha256,
            )
            .join(rep, rep.id == ReportSignature.version_id)
            .where(rep.organization_id == org),
        ),
    }


def content(store: DocumentStore, organization_id: uuid.UUID, ref: FileRef) -> bytes | None:
    """The file, checked against the recorded sum; ``None`` when it cannot be given
    (``ref.status`` says why). A store that does not answer is an error, not a missing
    file: the export is tried again later."""
    if ref.text is not None:
        return ref.text.encode()
    if ref.status != FileStatus.INCLUDED or ref.storage_key is None:
        return None
    try:
        data = store.get(organization_id, ref.storage_key, sha256=ref.sha256)
    except StorageIntegrityError:
        ref.status = FileStatus.ALTERED
        return None
    except StorageMissingError:
        ref.status = FileStatus.MISSING
        return None
    ref.size = len(data)
    return data
