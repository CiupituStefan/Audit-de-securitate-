"""Which stored content may be disposed of, and when.

One definition, used three times: to build a list, to show what is coming, and again for
the single file at the moment it is deleted.

* The audit is closed (COMPLETED or CANCELLED, both final) and its closing date is known:
  ``audits.status_changed_at`` of a terminal audit. Without a date, never.
* The policy's period, counted from that date, has passed and so has the file's own
  ``retain_until``: a policy never shortens a promised date.
* No legal hold covers it.
* A library version belongs to the client and may serve several audits: every audit it
  was shared with must be closed, whoever ran it, and the period of each provider it was
  shared with must have passed. The current version of a document in use, and a version
  never shared, are left alone.
* Proof of a fix in the client's list (Sprint 16) is kept while the problem is not
  verified; the period starts when it is.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.audit_domain import TERMINAL_STATUSES, DocumentScanStatus
from app.core.library import DocStatus, label
from app.core.operations import FileOwnerKind
from app.core.retention import (
    LISTED,
    PolicyStatus,
    RetentionClass,
    add_months,
)
from app.core.vuln import CLIENT_VISIBLE
from app.models import (
    Audit,
    ClientFix,
    Conversation,
    LibraryDocument,
    LibraryDocumentVersion,
    LibraryEvent,
    LibraryShare,
    OperationFile,
    RetentionPolicy,
    TechnicalEvidence,
    VulnerabilityDocument,
    VulnerabilityMatch,
)
from app.services.retention import holds
from app.services.retention.policies import in_force, months

StoredFile = OperationFile | LibraryDocumentVersion | VulnerabilityDocument | TechnicalEvidence

MODELS: dict[RetentionClass, type[StoredFile]] = {
    RetentionClass.OPERATION_FILE: OperationFile,
    RetentionClass.LIBRARY_VERSION: LibraryDocumentVersion,
    RetentionClass.VULNERABILITY_DOCUMENT: VulnerabilityDocument,
    RetentionClass.EVIDENCE: TechnicalEvidence,
}


@dataclass(frozen=True)
class Candidate:
    kind: RetentionClass
    row: StoredFile
    client_id: uuid.UUID
    audit_id: uuid.UUID
    label: str
    stored_at: datetime
    period_from: datetime
    eligible_at: datetime
    held: bool
    client_visible: bool


def _hidden_from_client(
    db: Session, kind: RetentionClass, rows: list[StoredFile]
) -> set[uuid.UUID]:
    """Files the client could never open; their names stay with the provider."""
    ids = [r.id for r in rows]
    if kind == RetentionClass.EVIDENCE:
        return set(ids)
    if kind == RetentionClass.VULNERABILITY_DOCUMENT:
        stmt = (
            select(VulnerabilityDocument.id)
            .join(VulnerabilityMatch, VulnerabilityMatch.id == VulnerabilityDocument.match_id)
            .where(VulnerabilityMatch.status.not_in(list(CLIENT_VISIBLE)))
        )
        return set(db.scalars(stmt.where(VulnerabilityDocument.id.in_(ids))))
    return set(
        db.scalars(
            select(OperationFile.id)
            .join(Conversation, Conversation.id == OperationFile.owner_id)
            .where(
                OperationFile.owner_kind == FileOwnerKind.CONVERSATION,
                Conversation.internal.is_(True),
                OperationFile.id.in_(ids),
            )
        )
    )


def closed_on(audit: Audit) -> datetime | None:
    if audit.status not in TERMINAL_STATUSES or audit.status_changed_at is None:
        return None
    return audit.status_changed_at


def _problem_closed(db: Session, rows: list[StoredFile]) -> dict[uuid.UUID, datetime | None]:
    """For the proof of a fix: when the client's problem was verified, None while it is not."""
    ids = {
        r.id: r.owner_id
        for r in rows
        if isinstance(r, OperationFile) and r.owner_kind == FileOwnerKind.CLIENT_FIX
    }
    if not ids:
        return {}
    verified = dict(
        db.execute(
            select(ClientFix.id, ClientFix.verified_at).where(ClientFix.id.in_(set(ids.values())))
        ).all()
    )
    return {file_id: verified.get(entry_id) for file_id, entry_id in ids.items()}


def _due(base: datetime, period: int, promised: datetime | None) -> datetime:
    due = add_months(base, period)
    return max(due, promised) if promised is not None else due


def _of_audit(
    db: Session,
    kind: RetentionClass,
    provider_id: uuid.UUID,
    policy: RetentionPolicy,
    until: datetime,
    target_id: uuid.UUID | None,
    client_id: uuid.UUID | None,
) -> list[Candidate]:
    """The three classes that belong to one audit."""
    model: Any = MODELS[kind]
    period = months(policy, kind)
    stmt = select(model, Audit)
    if kind == RetentionClass.VULNERABILITY_DOCUMENT:
        stmt = stmt.join(VulnerabilityMatch, VulnerabilityMatch.id == model.match_id).join(
            Audit, Audit.id == VulnerabilityMatch.audit_id
        )
    else:
        stmt = stmt.join(Audit, Audit.id == model.audit_id)
    stmt = stmt.where(
        Audit.provider_organization_id == provider_id,
        Audit.status.in_(list(TERMINAL_STATUSES)),
        # A cheap first cut (calendar months are checked exactly below).
        Audit.status_changed_at <= add_months(until, -period) + timedelta(days=4),
        model.purged_at.is_(None),
        or_(model.retain_until.is_(None), model.retain_until <= until),
    )
    if kind != RetentionClass.EVIDENCE:
        stmt = stmt.where(model.scan_status == DocumentScanStatus.CLEAN)
    if target_id is not None:
        stmt = stmt.where(model.id == target_id)
    if client_id is not None:
        stmt = stmt.where(Audit.client_organization_id == client_id)
    pairs = db.execute(stmt).all()
    held = holds.index(db, {a.client_organization_id for _, a in pairs})
    hidden = _hidden_from_client(db, kind, [r for r, _ in pairs]) if pairs else set()
    problems = _problem_closed(db, [r for r, _ in pairs])
    out = []
    for row, audit in pairs:
        base = closed_on(audit)
        if base is None:
            continue
        if row.id in problems:
            verified = problems[row.id]
            if verified is None:
                continue
            base = max(base, verified)
        due = _due(base, period, row.retain_until)
        if due > until:
            continue
        evidence = kind == RetentionClass.EVIDENCE
        out.append(
            Candidate(
                kind=kind,
                row=row,
                client_id=audit.client_organization_id,
                audit_id=audit.id,
                label=(f"{row.check_type} · {row.target}" if evidence else row.filename)[:300],
                stored_at=row.received_at if evidence else row.uploaded_at,
                period_from=base,
                eligible_at=due,
                held=holds_cover(held, [audit]),
                client_visible=row.id not in hidden,
            )
        )
    return out


def holds_cover(held: holds.HoldIndex, audits: list[Audit]) -> bool:
    return any(held.covers(a) for a in audits)


def _library(
    db: Session,
    provider_id: uuid.UUID,
    until: datetime,
    target_id: uuid.UUID | None,
    client_id: uuid.UUID | None,
) -> list[Candidate]:
    v = LibraryDocumentVersion
    shared_here = (
        select(LibraryShare.version_id)
        .join(Audit, Audit.id == LibraryShare.audit_id)
        .where(
            Audit.provider_organization_id == provider_id,
            Audit.status.in_(list(TERMINAL_STATUSES)),
            LibraryShare.shared_at.is_not(None),
        )
    )
    stmt = (
        select(v, LibraryDocument)
        .join(LibraryDocument, LibraryDocument.id == v.document_id)
        .where(
            v.id.in_(shared_here),
            v.scan_status == DocumentScanStatus.CLEAN,
            v.purged_at.is_(None),
            or_(v.retain_until.is_(None), v.retain_until <= until),
        )
    )
    if target_id is not None:
        stmt = stmt.where(v.id == target_id)
    if client_id is not None:
        stmt = stmt.where(v.organization_id == client_id)
    pairs = db.execute(stmt).all()
    if not pairs:
        return []
    doc_ids = {d.id for _, d in pairs}
    clean: dict[uuid.UUID, list[LibraryDocumentVersion]] = {}
    for w in db.scalars(
        select(v)
        .where(v.document_id.in_(doc_ids), v.scan_status == DocumentScanStatus.CLEAN)
        .order_by(v.number)
    ):
        clean.setdefault(w.document_id, []).append(w)
    archived: dict[uuid.UUID, datetime] = {}
    for e in db.scalars(
        select(LibraryEvent)
        .where(
            LibraryEvent.document_id.in_(doc_ids),
            LibraryEvent.action == "status",
            LibraryEvent.to_status == DocStatus.ARCHIVED.value,
        )
        .order_by(LibraryEvent.created_at)
    ):
        if e.document_id is not None:
            archived[e.document_id] = e.created_at
    shares: dict[uuid.UUID, list[tuple[LibraryShare, Audit]]] = {}
    for s, a in db.execute(
        select(LibraryShare, Audit)
        .join(Audit, Audit.id == LibraryShare.audit_id)
        .where(LibraryShare.version_id.in_({w.id for w, _ in pairs}))
    ).all():
        shares.setdefault(s.version_id, []).append((s, a))
    policies = {
        p.organization_id: p
        for p in db.scalars(
            select(RetentionPolicy).where(
                RetentionPolicy.status == PolicyStatus.APPROVED,
                RetentionPolicy.organization_id.in_(
                    {a.provider_organization_id for rows in shares.values() for _, a in rows}
                ),
            )
        )
    }
    held = holds.index(db, {d.organization_id for _, d in pairs})
    out = []
    for w, d in pairs:
        later = [x for x in clean[d.id] if x.number > w.number]
        if later:
            left_use: datetime | None = later[0].scanned_at or later[0].uploaded_at
        else:
            left_use = archived.get(d.id) if d.status == DocStatus.ARCHIVED else None
        ends = [closed_on(a) for _, a in shares[w.id]]
        if left_use is None or None in ends:
            continue
        seen_by = {a.provider_organization_id for s, a in shares[w.id] if s.shared_at}
        if any(p not in policies for p in seen_by):
            continue
        base = max([left_use, *(e for e in ends if e is not None)])
        due = max(
            _due(base, months(policies[p], RetentionClass.LIBRARY_VERSION), w.retain_until)
            for p in seen_by
        )
        if due > until:
            continue
        own = max(
            (
                a
                for s, a in shares[w.id]
                if s.shared_at and a.provider_organization_id == provider_id
            ),
            key=lambda a: closed_on(a) or base,
        )
        out.append(
            Candidate(
                kind=RetentionClass.LIBRARY_VERSION,
                row=w,
                client_id=d.organization_id,
                audit_id=own.id,
                label=f"{label(d.number)} v{w.number} · {w.filename}"[:300],
                stored_at=w.uploaded_at,
                period_from=base,
                eligible_at=due,
                # A client-wide hold also keeps the client's library documents.
                held=d.organization_id in held.clients
                or holds_cover(held, [a for _, a in shares[w.id]]),
                client_visible=True,
            )
        )
    return out


def candidates(
    db: Session,
    provider_id: uuid.UUID,
    until: datetime,
    *,
    only: tuple[RetentionClass, uuid.UUID] | None = None,
    client_id: uuid.UUID | None = None,
) -> list[Candidate]:
    """Everything of ``provider_id`` whose period ends by ``until``, held or not, oldest
    first. Without an approved policy: nothing."""
    policy = in_force(db, provider_id)
    if policy is None:
        return []
    kinds = LISTED if only is None else (only[0],)
    target = only[1] if only else None
    out: list[Candidate] = []
    for kind in kinds:
        if kind == RetentionClass.LIBRARY_VERSION:
            out += _library(db, provider_id, until, target, client_id)
        else:
            out += _of_audit(db, kind, provider_id, policy, until, target, client_id)
    return sorted(out, key=lambda c: (c.eligible_at, str(c.row.id)))


def lock_target(db: Session, kind: RetentionClass, target_id: uuid.UUID) -> StoredFile | None:
    """Locks the file's row; for a library version its document first, in the same order
    as sharing and reactivating it."""
    model: Any = MODELS[kind]
    if kind == RetentionClass.LIBRARY_VERSION:
        doc_id = db.scalar(
            select(LibraryDocumentVersion.document_id).where(LibraryDocumentVersion.id == target_id)
        )
        db.scalar(
            select(LibraryDocument)
            .where(LibraryDocument.id == doc_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    row: StoredFile | None = db.scalar(
        select(model)
        .where(model.id == target_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return row


def storage_owner(row: StoredFile) -> uuid.UUID:
    """The organisation whose storage prefix holds the content: always the client."""
    return row.client_organization_id if isinstance(row, OperationFile) else row.organization_id
