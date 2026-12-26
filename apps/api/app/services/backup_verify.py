"""R8: verification of a restored installation.

After a restore (database dump + object storage copy) every stored object the database
refers to is read back through the normal storage layer (decryption with the keyring,
tenant prefix check) and its SHA-256 compared with the value recorded in the database:
authorisation documents, technical evidence, report artefacts (HTML/PDF of every
version) and signed report documents. A signed or published report whose bytes do not
match is reported as such: it is never "repaired".

The report contains counts and the keys that failed; never document content.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.services.storage import DocumentStore, StorageError

# (label, query returning key, sha256, protected). "protected" objects (signed,
# published, approved artefacts) must exist: a missing one is a failure, not a warning.
SOURCES: list[tuple[str, str]] = [
    (
        "authorization_documents",
        "SELECT storage_key, sha256, true FROM authorization_documents WHERE purged_at IS NULL",
    ),
    (
        "technical_evidence",
        "SELECT storage_key, sha256, true FROM technical_evidence WHERE purged_at IS NULL",
    ),
    # Sprint 12: every table of stored files. A file without a clean scan may still move
    # out of quarantine or be deleted as infected while the backup runs.
    (
        "operation_files",
        "SELECT storage_key, sha256, scan_status::text = 'clean' FROM operation_files "
        "WHERE purged_at IS NULL",
    ),
    (
        "library_document_versions",
        "SELECT storage_key, sha256, scan_status::text = 'clean' "
        "FROM library_document_versions WHERE purged_at IS NULL",
    ),
    (
        "vulnerability_documents",
        "SELECT storage_key, sha256, scan_status::text = 'clean' FROM vulnerability_documents "
        "WHERE purged_at IS NULL",
    ),
    (
        "report_pdf",
        "SELECT artifact_pdf_key, artifact_pdf_sha256, status::text NOT IN "
        "('DRAFT', 'AUDITOR_REVIEW', 'REVIEWER_APPROVAL', 'SUPERSEDED') "
        "FROM report_versions WHERE artifact_pdf_key IS NOT NULL",
    ),
    (
        "report_html",
        "SELECT artifact_html_key, artifact_html_sha256, status::text NOT IN "
        "('DRAFT', 'AUDITOR_REVIEW', 'REVIEWER_APPROVAL', 'SUPERSEDED') "
        "FROM report_versions WHERE artifact_html_key IS NOT NULL",
    ),
    (
        "signed_reports",
        "SELECT signed_document_key, signed_document_sha256, true FROM report_signatures "
        "WHERE signed_document_key IS NOT NULL",
    ),
]


@dataclass
class SourceResult:
    checked: int = 0
    ok: int = 0
    mismatch: list[str] = field(default_factory=list)
    missing_protected: list[str] = field(default_factory=list)
    missing_other: int = 0


@dataclass
class VerifyReport:
    sources: dict[str, SourceResult] = field(default_factory=dict)
    database: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return all(not s.mismatch and not s.missing_protected for s in self.sources.values()) and (
            self.database.get("ok", False)
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "database": self.database,
            "sources": {
                name: {
                    "checked": s.checked,
                    "ok": s.ok,
                    "mismatch": s.mismatch,
                    "missing_protected": s.missing_protected,
                    "missing_other": s.missing_other,
                }
                for name, s in self.sources.items()
            },
        }


def _org(key: str) -> uuid.UUID:
    parts = key.split("/")
    if len(parts) < 3 or parts[0] != "org":
        raise StorageError("key without organisation prefix")
    return uuid.UUID(parts[1])


def verify(db: Session, store: DocumentStore, *, expected_revision: str | None) -> VerifyReport:
    report = VerifyReport()
    revision = db.scalar(text("SELECT version_num FROM alembic_version"))
    counts = {
        t: db.scalar(text(f"SELECT count(*) FROM {t}"))  # noqa: S608 - fixed table names
        for t in ("organizations", "users", "audits", "report_versions", "audit_events")
    }
    report.database = {
        "revision": revision,
        "expected_revision": expected_revision,
        "ok": expected_revision is None or revision == expected_revision,
        "rows": counts,
    }
    for label, sql in SOURCES:
        res = SourceResult()
        for key, sha256, protected in db.execute(text(sql)):
            res.checked += 1
            try:
                data = store.get(_org(key), key)
            except FileNotFoundError:
                data = None
            except StorageError as exc:
                if "not found" in str(exc).lower() or "nosuchkey" in str(exc).lower():
                    data = None
                else:
                    res.mismatch.append(f"{key}: {type(exc).__name__}")
                    continue
            except Exception as exc:  # decryption / backend errors
                res.mismatch.append(f"{key}: {type(exc).__name__}")
                continue
            if data is None:
                if protected:
                    res.missing_protected.append(key)
                else:
                    res.missing_other += 1
                continue
            if hashlib.sha256(data).hexdigest() == sha256:
                res.ok += 1
            else:
                res.mismatch.append(f"{key}: sha256 mismatch")
        report.sources[label] = res
    return report
