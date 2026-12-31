"""R8: verification of a restored installation.

After a restore (database dump + object storage copy) every stored object the database
refers to is read back through the normal storage layer (decryption with the keyring,
tenant prefix check) and its SHA-256 compared with the value recorded in the database:
authorisation documents, technical evidence, report artefacts (HTML/PDF of every
version), signed report documents and every other stored file. A signed or published
report whose bytes do not match is reported as such: it is never "repaired".

The report contains counts and the keys that failed; never document content.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.services.storage import DocumentStore, StorageMissingError
from app.services.stored_files.sources import SOURCES, files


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
    for source in SOURCES:
        res = SourceResult()
        for file in files(db, source):
            key = file.storage_key
            res.checked += 1
            try:
                data = store.get(file.tenant, key)
            except StorageMissingError:
                data = None
            except Exception as exc:  # decryption / backend errors
                res.mismatch.append(f"{key}: {type(exc).__name__}")
                continue
            if data is None:
                if file.protected:
                    res.missing_protected.append(key)
                else:
                    res.missing_other += 1
                continue
            if hashlib.sha256(data).hexdigest() == file.sha256:
                res.ok += 1
            else:
                res.mismatch.append(f"{key}: sha256 mismatch")
        report.sources[source.name] = res
    return report
