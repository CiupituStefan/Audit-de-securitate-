"""The client document library (Sprint 10): documents, versions and shares.

* A library belongs to a client organisation. Members with ``document:manage``
  (organisation administrators, client administrators, client users) create documents
  and upload versions. A **restricted** document is visible only to the client's
  administrators, its owner and its creator.
* A document is DRAFT until it is made ACTIVE (which needs a clean version); ARCHIVED
  hides it from lists, and it can be restored. Nothing is ever deleted.
* A version is shared with one audit of the same client organisation. The share
  freezes that version. Administrators (``document:share``) and the document's owner
  may share; a restricted document waits for a **second** administrator (four eyes).
  A share can be revoked while the audit is open; revocation withdraws the evidence
  links made from it.
* Nothing here sets a compliance status, a risk level, a finding status or a verdict.
"""

from __future__ import annotations

import uuid
from datetime import date
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import TERMINAL_STATUSES, DocumentScanStatus, NotificationKind, TeamRole
from app.core.library import (
    DOC_TRANSITIONS,
    NOTE_MIN,
    OPEN_SHARE,
    TEXT_MAX,
    TITLE_MAX,
    TITLE_MIN,
    Classification,
    DocStatus,
    ShareStatus,
    clean_tags,
    label,
)
from app.core.rbac import OrganizationKind, Permission, Role, has_permission
from app.core.risks import SourceKind
from app.db.base import utcnow
from app.models import (
    Audit,
    LibraryDocument,
    LibraryDocumentVersion,
    LibraryEvent,
    LibraryEvidenceLink,
    LibraryShare,
    Organization,
    RiskSource,
    User,
)
from app.services import notifications
from app.services.operations.common import check_version, clean_text, client_member, err

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT
FORBIDDEN = status.HTTP_403_FORBIDDEN


def link(doc: LibraryDocument) -> str:
    return f"/app/documents/{doc.id}"


# ---------------------------------------------------------------------------
# Access
# ---------------------------------------------------------------------------


def library_role(db: Session, auth: Any, org_id: uuid.UUID) -> Role | None:
    """The caller's role in ``org_id`` when it is a client organisation whose library
    they may use (``document:manage``); otherwise ``None`` (callers answer 404)."""
    from app.services.engagement_access import active_role_in

    role = active_role_in(auth, org_id)
    if role is None or not has_permission(role, Permission.DOCUMENT_MANAGE):
        return None
    org = db.get(Organization, org_id)
    if org is None or org.kind != OrganizationKind.CLIENT or not org.is_active:
        return None
    return role


def is_admin(role: Role | None) -> bool:
    return role is not None and has_permission(role, Permission.DOCUMENT_SHARE)


def can_see(doc: LibraryDocument, role: Role | None, user_id: uuid.UUID) -> bool:
    if role is None:
        return False
    if doc.classification != Classification.RESTRICTED:
        return True
    return is_admin(role) or user_id in (doc.owner_user_id, doc.created_by_user_id)


def can_share(doc: LibraryDocument, role: Role | None, user_id: uuid.UUID) -> bool:
    return is_admin(role) or (role is not None and doc.owner_user_id == user_id)


def library_orgs(db: Session, auth: Any) -> list[uuid.UUID]:
    out = []
    for m in auth.memberships:
        if library_role(db, auth, m.organization_id) is not None:
            out.append(m.organization_id)
    return out


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------


def event(
    db: Session,
    org_id: uuid.UUID,
    action: str,
    actor: uuid.UUID | None,
    side: str,
    *,
    doc: LibraryDocument | None = None,
    share: LibraryShare | None = None,
    audit_id: uuid.UUID | None = None,
    from_status: str | None = None,
    to_status: str | None = None,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        LibraryEvent(
            organization_id=org_id,
            document_id=doc.id if doc else (share.document_id if share else None),
            share_id=share.id if share else None,
            audit_id=audit_id or (share.audit_id if share else None),
            action=action,
            actor_user_id=actor,
            actor_side=side,
            from_status=from_status,
            to_status=to_status,
            note=note,
            details=details or {},
        )
    )


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------


def _title(value: Any) -> str:
    t = " ".join(str(value or "").split())
    if not TITLE_MIN <= len(t) <= TITLE_MAX:
        raise err("library.invalid_title", UNPROCESSABLE)
    return t


def _bounded(value: str | None, field: str) -> str | None:
    v = clean_text(value)
    if v is not None and len(v) > TEXT_MAX:
        raise err("library.text_too_long", UNPROCESSABLE, where=field)
    return v


def _check_dates(review: date | None, expiry: date | None) -> None:
    if review and expiry and review > expiry:
        raise err("library.review_after_expiry", UNPROCESSABLE)


def clean_fields(db: Session, org_id: uuid.UUID, values: dict[str, Any]) -> dict[str, Any]:
    out = dict(values)
    if "title" in out:
        out["title"] = _title(out["title"])
    if "description" in out:
        out["description"] = _bounded(out["description"], "description")
    if "tags" in out:
        tags = clean_tags(out["tags"])
        if tags is None:
            raise err("library.invalid_tags", UNPROCESSABLE)
        out["tags"] = tags
    if (
        out.get("owner_user_id") is not None
        and client_member(db, org_id, out["owner_user_id"]) is None
    ):
        raise err("library.invalid_owner", UNPROCESSABLE)
    return out


def create(
    db: Session,
    org_id: uuid.UUID,
    actor: uuid.UUID,
    values: dict[str, Any],
    idempotency_key: str | None,
) -> tuple[LibraryDocument, bool]:
    """Returns ``(document, created)``; a repeated ``Idempotency-Key`` returns the first."""
    if idempotency_key:
        db.execute(
            select(
                func.pg_advisory_xact_lock(
                    func.hashtextextended(f"idem:lib:{org_id}:{actor}:{idempotency_key}", 0)
                )
            )
        )
        existing = db.scalar(
            select(LibraryDocument).where(
                LibraryDocument.organization_id == org_id,
                LibraryDocument.created_by_user_id == actor,
                LibraryDocument.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing, False
    values = clean_fields(db, org_id, {"tags": [], **values})
    _check_dates(values.get("review_date"), values.get("expiry_date"))
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"libnum:{org_id}", 0))))
    number = (
        db.scalar(
            select(func.max(LibraryDocument.number)).where(
                LibraryDocument.organization_id == org_id
            )
        )
        or 0
    ) + 1
    doc = LibraryDocument(
        organization_id=org_id,
        number=number,
        created_by_user_id=actor,
        idempotency_key=idempotency_key,
        status=DocStatus.DRAFT,
        **values,
    )
    if doc.owner_user_id is None:
        doc.owner_user_id = actor
    db.add(doc)
    db.flush()
    event(db, org_id, "created", actor, "client", doc=doc, to_status=doc.status.value)
    return doc, True


EDITABLE = (
    "title",
    "description",
    "doc_type",
    "classification",
    "owner_user_id",
    "tags",
    "review_date",
    "expiry_date",
)


def update(
    db: Session,
    doc: LibraryDocument,
    actor: uuid.UUID,
    expected: int,
    values: dict[str, Any],
) -> LibraryDocument:
    check_version(doc.version, expected)
    if doc.status == DocStatus.ARCHIVED:
        raise err("library.archived")
    values = clean_fields(db, doc.organization_id, values)
    if "owner_user_id" in values and values["owner_user_id"] is None:
        raise err("library.invalid_owner", UNPROCESSABLE)
    review = values.get("review_date", doc.review_date)
    expiry = values.get("expiry_date", doc.expiry_date)
    _check_dates(review, expiry)
    changed = {}
    for k in EDITABLE:
        if k in values and getattr(doc, k) != values[k]:
            old = getattr(doc, k)
            changed[k] = {"from": _plain(old), "to": _plain(values[k])}
            setattr(doc, k, values[k])
    if changed:
        doc.version += 1
        # Text fields are not copied to the history (they may hold internal detail).
        details = {k: v for k, v in changed.items() if k not in ("title", "description", "tags")}
        event(
            db,
            doc.organization_id,
            "updated",
            actor,
            "client",
            doc=doc,
            details={"fields": sorted(changed), **details},
        )
    db.flush()
    return doc


def hand_over(db: Session, doc: LibraryDocument, to: uuid.UUID | None, actor: uuid.UUID) -> None:
    """The assignee left (Sprint 19): the item goes to a colleague, or to nobody."""
    details = {
        "fields": ["owner_user_id"],
        "owner_user_id": {"from": _plain(doc.owner_user_id), "to": _plain(to)},
    }
    doc.owner_user_id = to
    doc.version += 1
    event(db, doc.organization_id, "handover", actor, "client", doc=doc, details=details)
    db.flush()


def _plain(v: Any) -> Any:
    if isinstance(v, (uuid.UUID, date)):
        return str(v)
    if hasattr(v, "value"):
        return v.value
    return v


def versions(db: Session, doc: LibraryDocument) -> list[LibraryDocumentVersion]:
    return list(
        db.scalars(
            select(LibraryDocumentVersion)
            .where(LibraryDocumentVersion.document_id == doc.id)
            .order_by(LibraryDocumentVersion.number.desc())
        )
    )


def current_version(db: Session, doc: LibraryDocument) -> LibraryDocumentVersion | None:
    """The latest CLEAN version."""
    return db.scalar(
        select(LibraryDocumentVersion)
        .where(
            LibraryDocumentVersion.document_id == doc.id,
            LibraryDocumentVersion.scan_status == DocumentScanStatus.CLEAN,
        )
        .order_by(LibraryDocumentVersion.number.desc())
        .limit(1)
    )


def ensure_uploadable(doc: LibraryDocument) -> None:
    if doc.status == DocStatus.ARCHIVED:
        raise err("library.archived")


def version_added(
    db: Session, doc: LibraryDocument, actor: uuid.UUID, v: LibraryDocumentVersion
) -> None:
    doc.version += 1
    event(
        db,
        doc.organization_id,
        "version_uploaded",
        actor,
        "client",
        doc=doc,
        details={
            "version": v.number,
            "filename": v.filename,
            "sha256": v.sha256,
            "size_bytes": v.size_bytes,
        },
    )


def transition(
    db: Session,
    doc: LibraryDocument,
    actor: uuid.UUID,
    expected: int,
    target: DocStatus,
    note: str | None,
) -> LibraryDocument:
    check_version(doc.version, expected)
    if target not in DOC_TRANSITIONS[doc.status]:
        raise err("library.invalid_transition", current=doc.status.value, target=target.value)
    current = current_version(db, doc)
    if target == DocStatus.ACTIVE and (current is None or current.purged_at is not None):
        raise err("library.no_clean_version")
    previous = doc.status
    doc.status = target
    doc.version += 1
    event(
        db,
        doc.organization_id,
        "status",
        actor,
        "client",
        doc=doc,
        from_status=previous.value,
        to_status=target.value,
        note=_bounded(note, "note"),
    )
    db.flush()
    return doc


# ---------------------------------------------------------------------------
# Shares
# ---------------------------------------------------------------------------


def open_share(db: Session, audit_id: uuid.UUID, version_id: uuid.UUID) -> LibraryShare | None:
    return db.scalar(
        select(LibraryShare).where(
            LibraryShare.audit_id == audit_id,
            LibraryShare.version_id == version_id,
            LibraryShare.status.in_(OPEN_SHARE),
        )
    )


def admins(db: Session, org_id: uuid.UUID) -> list[User]:
    return notifications.org_users_with(db, org_id, Permission.DOCUMENT_SHARE)


def _notify_shared(db: Session, audit: Audit, doc: LibraryDocument, share: LibraryShare) -> None:
    notifications.notify(
        db,
        notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR]),
        NotificationKind.DOCUMENT_SHARED,
        dedupe_key=f"document_shared:{share.id}",
        audit_id=audit.id,
        params={"reference": audit.reference, "document": label(doc.number), "title": doc.title},
        link=f"/app/audits/{audit.id}/documents",
    )


def share(
    db: Session,
    doc: LibraryDocument,
    v: LibraryDocumentVersion,
    audit: Audit,
    actor: uuid.UUID,
    role: Role | None,
    note: str | None,
    *,
    origin: str = "library",
) -> LibraryShare:
    if not can_share(doc, role, actor):
        raise err("library.cannot_share", FORBIDDEN)
    if doc.status != DocStatus.ACTIVE:
        raise err("library.not_active")
    if v.document_id != doc.id or v.scan_status != DocumentScanStatus.CLEAN:
        raise err("library.version_not_clean")
    if audit.client_organization_id != doc.organization_id:
        raise err("library.invalid_audit", UNPROCESSABLE)
    if audit.status in TERMINAL_STATUSES:
        raise err("audit.closed")
    db.execute(
        select(func.pg_advisory_xact_lock(func.hashtextextended(f"libshare:{audit.id}:{v.id}", 0)))
    )
    # Sprint 12: a disposal in progress holds this row; read what it left behind.
    db.refresh(v, attribute_names=["purged_at"], with_for_update={"read": True})
    if v.purged_at is not None:
        raise err("document.disposed")
    if open_share(db, audit.id, v.id) is not None:
        raise err("library.already_shared")
    restricted = doc.classification == Classification.RESTRICTED
    now = utcnow()
    row = LibraryShare(
        document_id=doc.id,
        version_id=v.id,
        organization_id=doc.organization_id,
        audit_id=audit.id,
        status=ShareStatus.PENDING_APPROVAL if restricted else ShareStatus.ACTIVE,
        classification=doc.classification,
        note=_bounded(note, "note"),
        origin=origin,
        requested_by_user_id=actor,
        requested_at=now,
        shared_at=None if restricted else now,
    )
    db.add(row)
    db.flush()
    event(
        db,
        doc.organization_id,
        "share_requested" if restricted else "shared",
        actor,
        "client",
        doc=doc,
        share=row,
        to_status=row.status.value,
        details={"audit_reference": audit.reference, "version": v.number, "origin": origin},
    )
    if restricted:
        notifications.notify(
            db,
            admins(db, doc.organization_id),
            NotificationKind.DOCUMENT_SHARE_APPROVAL,
            dedupe_key=f"document_share_approval:{row.id}",
            audit_id=audit.id,
            params={
                "reference": audit.reference,
                "document": label(doc.number),
                "title": doc.title,
            },
            link=link(doc),
            actor_id=actor,
        )
    else:
        _notify_shared(db, audit, doc, row)
    return row


def decide(
    db: Session,
    s: LibraryShare,
    doc: LibraryDocument,
    audit: Audit,
    actor: uuid.UUID,
    role: Role | None,
    *,
    approve: bool,
    note: str | None,
) -> LibraryShare:
    if not is_admin(role):
        raise err("library.cannot_approve", FORBIDDEN)
    if s.status != ShareStatus.PENDING_APPROVAL:
        raise err("library.not_pending")
    if actor == s.requested_by_user_id:
        raise err("library.four_eyes", FORBIDDEN)
    note = clean_text(note)
    if not approve and (note is None or len(note) < NOTE_MIN):
        raise err("library.note_required", UNPROCESSABLE)
    if approve and audit.status in TERMINAL_STATUSES:
        raise err("audit.closed")
    now = utcnow()
    s.status = ShareStatus.ACTIVE if approve else ShareStatus.REJECTED
    s.decided_by_user_id = actor
    s.decided_at = now
    s.decision_note = _bounded(note, "note")
    if approve:
        s.shared_at = now
    s.version += 1
    event(
        db,
        doc.organization_id,
        "share_approved" if approve else "share_rejected",
        actor,
        "client",
        doc=doc,
        share=s,
        from_status=ShareStatus.PENDING_APPROVAL.value,
        to_status=s.status.value,
        note=s.decision_note,
    )
    requester = db.get(User, s.requested_by_user_id) if s.requested_by_user_id else None
    notifications.notify(
        db,
        [requester] if requester else [],
        NotificationKind.DOCUMENT_SHARE_DECIDED,
        dedupe_key=f"document_share_decided:{s.id}",
        audit_id=audit.id,
        params={
            "reference": audit.reference,
            "document": label(doc.number),
            "decision": s.status.value,
        },
        link=link(doc),
        actor_id=actor,
    )
    if approve:
        _notify_shared(db, audit, doc, s)
    db.flush()
    return s


def revoke(
    db: Session,
    s: LibraryShare,
    doc: LibraryDocument,
    audit: Audit,
    actor: uuid.UUID,
    role: Role | None,
    expected: int | None,
    note: str | None,
) -> LibraryShare:
    check_version(s.version, expected)
    if not (can_share(doc, role, actor) or actor == s.requested_by_user_id):
        raise err("library.cannot_share", FORBIDDEN)
    if s.status not in OPEN_SHARE:
        raise err("library.not_open")
    if audit.status in TERMINAL_STATUSES:
        raise err("audit.closed")
    note = clean_text(note)
    if note is None or len(note) < NOTE_MIN:
        raise err("library.note_required", UNPROCESSABLE)
    now = utcnow()
    previous = s.status
    s.status = ShareStatus.REVOKED
    s.revoked_by_user_id = actor
    s.revoked_at = now
    s.revoke_note = _bounded(note, "note")
    s.version += 1
    # The evidence made from this share is withdrawn (the rows stay, marked removed).
    links = db.scalars(
        select(LibraryEvidenceLink).where(
            LibraryEvidenceLink.share_id == s.id, LibraryEvidenceLink.removed_at.is_(None)
        )
    ).all()
    for ln in links:
        ln.removed_at = now
        ln.removed_by_user_id = actor
    sources = db.scalars(
        select(RiskSource).where(
            RiskSource.audit_id == s.audit_id,
            RiskSource.kind == SourceKind.DOCUMENT,
            RiskSource.source_id == s.id,
            RiskSource.removed_at.is_(None),
        )
    ).all()
    for src in sources:
        src.removed_at = now
        src.removed_by_user_id = actor
    event(
        db,
        doc.organization_id,
        "share_revoked",
        actor,
        "client",
        doc=doc,
        share=s,
        from_status=previous.value,
        to_status=s.status.value,
        note=s.revoke_note,
        details={"links_withdrawn": len(links), "risk_sources_withdrawn": len(sources)},
    )
    db.flush()
    return s


def shares_of(db: Session, doc: LibraryDocument) -> list[LibraryShare]:
    return list(
        db.scalars(
            select(LibraryShare)
            .where(LibraryShare.document_id == doc.id)
            .order_by(LibraryShare.requested_at.desc())
        )
    )


def pending_approvals(db: Session, org_id: uuid.UUID, actor: uuid.UUID) -> int:
    """Restricted shares waiting for an administrator other than their requester."""
    return int(
        db.scalar(
            select(func.count())
            .select_from(LibraryShare)
            .where(
                LibraryShare.organization_id == org_id,
                LibraryShare.status == ShareStatus.PENDING_APPROVAL,
                LibraryShare.requested_by_user_id.is_distinct_from(actor),
            )
        )
        or 0
    )


def shareable_audits(db: Session, org_id: uuid.UUID) -> list[Audit]:
    return list(
        db.scalars(
            select(Audit)
            .where(
                Audit.client_organization_id == org_id,
                Audit.status.not_in(TERMINAL_STATUSES),
            )
            .order_by(Audit.created_at.desc())
        )
    )
