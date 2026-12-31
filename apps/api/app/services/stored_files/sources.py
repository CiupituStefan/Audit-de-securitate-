"""Every place of the database that names a stored file.

One list for the check after a restore, the nightly check and the replacement of the key, so
that no kind of file is forgotten by one of them. ``tests/test_stored_files.py`` compares it
with the schema: a new column that names a file has to be added here.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.orm import Session

PAGE = 500


@dataclass(frozen=True)
class Source:
    name: str
    table: str
    key: str  # SQL, the row being ``t``
    sha256: str
    here: str  # which rows have a file now
    # The organisation that is told when something is wrong: the client for what it gave,
    # the audit firm for its own work, drafts and internal files included.
    owner: str
    # A missing one makes a restore fail. The others are temporary, or still on their way.
    protected: str = "true"
    joins: str = ""
    # What tells the reader of the security log which file it is.
    audit: str = "a.id"
    filename: str = "NULL"
    column: str = ""  # the column of ``key``, when that is not one by itself

    def select(self, more: str = "") -> str:
        return (  # fixed text of this module, never a value
            f"SELECT '{self.name}' AS source, t.id AS row_id, {self.key} AS storage_key, "  # noqa: S608
            f"{self.sha256} AS sha256, {self.owner} AS organization_id, "
            f"{self.protected} AS protected, {self.audit} AS audit_id, "
            f"{self.filename}::text AS filename FROM {self.table} t {self.joins} "
            f"WHERE {self.here}{more}"
        )


_AUDIT = "JOIN audits a ON a.id = t.audit_id"
_VERSION = "JOIN report_versions v ON v.id = t.version_id JOIN audits a ON a.id = v.audit_id"
_FIRM = "a.provider_organization_id"
_CLEAN = "t.scan_status::text = 'clean'"
_FINAL = "t.status::text NOT IN ('DRAFT', 'AUDITOR_REVIEW', 'REVIEWER_APPROVAL', 'SUPERSEDED')"


def _whoever_gave_it(client: str) -> str:
    return f"CASE WHEN t.uploaded_side = 'client' THEN {client} ELSE {_FIRM} END"


SOURCES: tuple[Source, ...] = (
    Source(
        "authorization_documents",
        "authorization_documents",
        "t.storage_key",
        "t.sha256",
        "t.purged_at IS NULL",
        "z.client_organization_id",
        joins="JOIN audit_authorizations z ON z.id = t.authorization_id",
        audit="z.audit_id",
        filename="t.filename",
    ),
    Source(
        "technical_evidence",
        "technical_evidence",
        "t.storage_key",
        "t.sha256",
        "t.purged_at IS NULL",
        _FIRM,
        joins=_AUDIT,
    ),
    # A file without a clean scan may still move out of quarantine, or be deleted as
    # infected, while somebody looks.
    Source(
        "operation_files",
        "operation_files",
        "t.storage_key",
        "t.sha256",
        "t.purged_at IS NULL",
        _whoever_gave_it("t.client_organization_id"),
        _CLEAN,
        _AUDIT,
        filename="t.filename",
    ),
    Source(
        "library_document_versions",
        "library_document_versions",
        "t.storage_key",
        "t.sha256",
        "t.purged_at IS NULL",
        "t.organization_id",
        _CLEAN,
        audit="NULL::uuid",
        filename="t.filename",
    ),
    Source(
        "vulnerability_documents",
        "vulnerability_documents",
        "t.storage_key",
        "t.sha256",
        "t.purged_at IS NULL",
        _whoever_gave_it("t.organization_id"),
        _CLEAN,
        "JOIN vulnerability_matches m ON m.id = t.match_id JOIN audits a ON a.id = m.audit_id",
        filename="t.filename",
    ),
    Source(
        "report_pdf",
        "report_versions",
        "t.artifact_pdf_key",
        "t.artifact_pdf_sha256",
        "t.artifact_pdf_key IS NOT NULL",
        _FIRM,
        _FINAL,
        _AUDIT,
    ),
    Source(
        "report_html",
        "report_versions",
        "t.artifact_html_key",
        "t.artifact_html_sha256",
        "t.artifact_html_key IS NOT NULL",
        _FIRM,
        _FINAL,
        _AUDIT,
    ),
    Source(
        "signed_reports",
        "report_signatures",
        "t.signed_document_key",
        "t.signed_document_sha256",
        "t.signed_document_key IS NOT NULL",
        _FIRM,
        joins=_VERSION,
    ),
    # What the independent validator wrote about a signature.
    Source(
        "signature_validations",
        "report_signatures",
        "s.value->>'key'",
        "s.value->>'sha256'",
        "true",
        _FIRM,
        joins=f"{_VERSION} "
        "CROSS JOIN LATERAL jsonb_each(t.independent_validation->'stored_reports') s",
        column="independent_validation",
    ),
    # Renderings of drafts, for a few days. Those of a final version are its files above.
    Source(
        "draft_pdf",
        "report_render_jobs",
        "t.result_pdf_key",
        "t.result_pdf_sha256",
        "t.kind = 'draft' AND t.result_pdf_key IS NOT NULL AND t.purged_at IS NULL",
        _FIRM,
        "false",
        _VERSION,
    ),
    Source(
        "draft_html",
        "report_render_jobs",
        "t.result_html_key",
        "t.result_html_sha256",
        "t.kind = 'draft' AND t.result_html_key IS NOT NULL AND t.purged_at IS NULL",
        _FIRM,
        "false",
        _VERSION,
    ),
    # The row of a part is there before its content, until the export is ready.
    Source(
        "data_export_parts",
        "data_export_parts",
        "t.storage_key",
        "t.sha256",
        "t.erased_at IS NULL AND e.status = 'READY'",
        "t.organization_id",
        "false",
        "JOIN data_exports e ON e.id = t.export_id",
        audit="NULL::uuid",
    ),
)
BY_NAME = {s.name: s for s in SOURCES}

# Every file there is, for a query over all of them.
ALL_FILES = " UNION ALL ".join(s.select() for s in SOURCES)


@dataclass(frozen=True)
class StoredFile:
    source: str
    row_id: uuid.UUID
    storage_key: str
    sha256: str
    organization_id: uuid.UUID | None  # told when something is wrong
    protected: bool
    audit_id: uuid.UUID | None
    filename: str | None

    @property
    def tenant(self) -> uuid.UUID:
        """The organisation under whose prefix the content is."""
        return uuid.UUID(self.storage_key.split("/")[1])


def files(db: Session, source: Source) -> Iterator[StoredFile]:
    """All files of a source, a page of rows at a time. The caller may commit between
    two of them: nothing stays open."""
    after = uuid.UUID(int=0)
    while True:
        ids = list(
            db.scalars(
                text(
                    f"SELECT id FROM {source.table} WHERE id > :after ORDER BY id LIMIT {PAGE}"  # noqa: S608
                ),
                {"after": after},
            )
        )
        if not ids:
            return
        rows = db.execute(text(source.select(" AND t.id = ANY(:ids) ORDER BY t.id")), {"ids": ids})
        yield from [StoredFile(*r) for r in rows]
        after = ids[-1]


def again(db: Session, file: StoredFile, *, lock: bool = False) -> StoredFile | None:
    """The same file as the database has it now; ``None`` when it was moved, disposed of or
    replaced meanwhile. With ``lock``, whoever would do that waits for this transaction."""
    source = BY_NAME[file.source]
    if lock:
        db.execute(
            text(f"SELECT id FROM {source.table} WHERE id = :id FOR UPDATE"),  # noqa: S608
            {"id": file.row_id},
        )
    rows = db.execute(text(source.select(" AND t.id = :id")), {"id": file.row_id})
    return next(
        (f for f in (StoredFile(*r) for r in rows) if f.storage_key == file.storage_key), None
    )
