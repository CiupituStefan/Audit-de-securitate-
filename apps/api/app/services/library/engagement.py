"""The library inside an audit (Sprint 10): shared versions, reviews, evidence links,
reuse in requests and questionnaires, report section, dashboards and reminders.

* The provider sees only versions shared with the audit and made ACTIVE (never a
  pending or rejected share, never the rest of the library). A revoked share stays
  listed without its file.
* A **restricted** version is downloadable on the provider side only by the audit's
  lead auditor and its reviewers (team roles), and every download is audited.
* Reviews (``document:review``) are append-only; the client sees the status and the
  note, never the internal note.
* Evidence links (compliance control, finding, vulnerability; risks through the risk
  register's sources) are information only: no code path here changes their target.
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import (
    TERMINAL_STATUSES,
    DocumentScanStatus,
    NotificationKind,
    TeamRole,
)
from app.core.errors import not_found
from app.core.library import (
    DUE_WITHIN_DAYS,
    NOTE_MIN,
    REMIND_WITHIN_DAYS,
    TEXT_MAX,
    Classification,
    DocStatus,
    LinkKind,
    ReviewStatus,
    ShareStatus,
    label,
)
from app.core.rbac import Permission, has_permission
from app.db.base import utcnow
from app.models import (
    Audit,
    LibraryDocument,
    LibraryDocumentVersion,
    LibraryEvidenceLink,
    LibraryReview,
    LibraryShare,
    TechnicalFinding,
    User,
    Vulnerability,
    VulnerabilityMatch,
)
from app.services import notifications
from app.services.compliance import lists
from app.services.engagement_access import AuditAccess, team_role_of
from app.services.library import documents as lib
from app.services.operations.common import clean_text, err

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT
PROVIDER_VISIBLE = (ShareStatus.ACTIVE, ShareStatus.REVOKED)
_FRAMEWORK_MAX = 32
_CONTROL_MAX = 40


def doc_of(db: Session, s: LibraryShare) -> LibraryDocument:
    d = db.get(LibraryDocument, s.document_id)
    assert d is not None
    return d


def version_of(db: Session, s: LibraryShare) -> LibraryDocumentVersion:
    v = db.get(LibraryDocumentVersion, s.version_id)
    assert v is not None
    return v


def visible_shares(db: Session, access: AuditAccess) -> list[LibraryShare]:
    stmt = select(LibraryShare).where(
        LibraryShare.audit_id == access.audit.id,
        LibraryShare.organization_id == access.audit.client_organization_id,
    )
    if access.side != "client":
        stmt = stmt.where(
            LibraryShare.status.in_(PROVIDER_VISIBLE), LibraryShare.shared_at.is_not(None)
        )
    rows = list(db.scalars(stmt.order_by(LibraryShare.requested_at)))
    if access.side == "client":
        role = access.client_role
        rows = [s for s in rows if lib.can_see(doc_of(db, s), role, access.auth.user.id)]
    return rows


def load_share(
    db: Session, access: AuditAccess, share_id: uuid.UUID, *, lock: bool = False
) -> LibraryShare:
    stmt = select(LibraryShare).where(
        LibraryShare.id == share_id,
        LibraryShare.audit_id == access.audit.id,
        LibraryShare.organization_id == access.audit.client_organization_id,
    )
    if lock:
        stmt = stmt.with_for_update()
    s = db.scalar(stmt)
    if s is None:
        raise not_found()
    if access.side == "client":
        if not lib.can_see(doc_of(db, s), access.client_role, access.auth.user.id):
            raise not_found()
    elif s.status not in PROVIDER_VISIBLE or s.shared_at is None:
        raise not_found()
    return s


def may_download(db: Session, access: AuditAccess, s: LibraryShare) -> bool:
    if access.side == "client":
        return True  # load_share already applied the library's visibility rule
    if s.status != ShareStatus.ACTIVE:
        return False
    if s.classification != Classification.RESTRICTED:
        return True
    user_id = access.auth.user.id
    if user_id == access.audit.lead_auditor_id:
        return True
    return team_role_of(db, access.audit.id, user_id) in (TeamRole.LEAD_AUDITOR, TeamRole.REVIEWER)


def reviews_of(db: Session, share_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[LibraryReview]]:
    out: dict[uuid.UUID, list[LibraryReview]] = {sid: [] for sid in share_ids}
    if not share_ids:
        return out
    for r in db.scalars(
        select(LibraryReview)
        .where(LibraryReview.share_id.in_(share_ids))
        .order_by(LibraryReview.reviewed_at, LibraryReview.id)
    ):
        out[r.share_id].append(r)
    return out


def links_of(db: Session, share_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[LibraryEvidenceLink]]:
    out: dict[uuid.UUID, list[LibraryEvidenceLink]] = {sid: [] for sid in share_ids}
    if not share_ids:
        return out
    for ln in db.scalars(
        select(LibraryEvidenceLink)
        .where(
            LibraryEvidenceLink.share_id.in_(share_ids), LibraryEvidenceLink.removed_at.is_(None)
        )
        .order_by(LibraryEvidenceLink.added_at)
    ):
        out[ln.share_id].append(ln)
    return out


def _require_active(s: LibraryShare, audit: Audit) -> None:
    if s.status != ShareStatus.ACTIVE:
        raise err("library.share_not_active")
    if audit.status in TERMINAL_STATUSES:
        raise err("audit.closed")


def _bounded(value: str | None) -> str | None:
    v = clean_text(value)
    if v is not None and len(v) > TEXT_MAX:
        raise err("library.text_too_long", UNPROCESSABLE, where="note")
    return v


# ---------------------------------------------------------------------------
# Reviews
# ---------------------------------------------------------------------------


def review(
    db: Session,
    audit: Audit,
    s: LibraryShare,
    actor: uuid.UUID,
    review_status: ReviewStatus,
    note: str | None,
    internal_note: str | None,
) -> LibraryReview:
    _require_active(s, audit)
    note = _bounded(note)
    if review_status != ReviewStatus.ACCEPTED and (note is None or len(note) < NOTE_MIN):
        raise err("library.note_required", UNPROCESSABLE)
    row = LibraryReview(
        share_id=s.id,
        audit_id=s.audit_id,
        organization_id=s.organization_id,
        status=review_status,
        note=note,
        internal_note=_bounded(internal_note),
        reviewed_by_user_id=actor,
        reviewed_at=utcnow(),
    )
    db.add(row)
    db.flush()
    lib.event(
        db,
        s.organization_id,
        "reviewed",
        actor,
        "provider",
        share=s,
        to_status=review_status.value,
    )
    return row


# ---------------------------------------------------------------------------
# Evidence links
# ---------------------------------------------------------------------------


def _target_label(
    db: Session,
    audit: Audit,
    kind: LinkKind,
    target_id: uuid.UUID | None,
    framework: str | None,
    control_id: str | None,
) -> tuple[str, str]:
    """Validates the target (it must belong to this audit); returns (key, label)."""
    if kind == LinkKind.COMPLIANCE:
        fw = (framework or "").strip()[:_FRAMEWORK_MAX]
        cid = (control_id or "").strip()[:_CONTROL_MAX]
        if not fw or not cid or not lists.known_control(db, audit, fw, cid):
            raise err("library.invalid_target", UNPROCESSABLE)
        return f"{fw}:{cid}", f"{fw} {cid}"
    if target_id is None:
        raise err("library.invalid_target", UNPROCESSABLE)
    if kind == LinkKind.FINDING:
        f = db.scalar(
            select(TechnicalFinding).where(
                TechnicalFinding.id == target_id,
                TechnicalFinding.audit_id == audit.id,
                TechnicalFinding.organization_id == audit.client_organization_id,
            )
        )
        if f is None:
            raise err("library.invalid_target", UNPROCESSABLE)
        return str(f.id), f"{f.external_title or f.rule_id} — {f.target}"[:300]
    m = db.scalar(
        select(VulnerabilityMatch).where(
            VulnerabilityMatch.id == target_id,
            VulnerabilityMatch.audit_id == audit.id,
            VulnerabilityMatch.organization_id == audit.client_organization_id,
        )
    )
    if m is None:
        raise err("library.invalid_target", UNPROCESSABLE)
    vuln = db.get(Vulnerability, m.vulnerability_id)
    return str(m.id), (vuln.cve_id if vuln else "CVE")


def add_link(
    db: Session,
    audit: Audit,
    s: LibraryShare,
    actor: uuid.UUID,
    kind: LinkKind,
    *,
    target_id: uuid.UUID | None,
    framework: str | None,
    control_id: str | None,
    note: str | None,
) -> LibraryEvidenceLink:
    _require_active(s, audit)
    key, text = _target_label(db, audit, kind, target_id, framework, control_id)
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"liblink:{s.id}", 0))))
    exists = db.scalar(
        select(LibraryEvidenceLink).where(
            LibraryEvidenceLink.share_id == s.id,
            LibraryEvidenceLink.kind == kind,
            LibraryEvidenceLink.target_key == key,
            LibraryEvidenceLink.removed_at.is_(None),
        )
    )
    if exists is not None:
        raise err("library.link_exists")
    compliance = kind == LinkKind.COMPLIANCE
    row = LibraryEvidenceLink(
        share_id=s.id,
        audit_id=s.audit_id,
        organization_id=s.organization_id,
        kind=kind,
        target_id=None if compliance else target_id,
        framework=key.split(":", 1)[0] if compliance else None,
        control_id=key.split(":", 1)[1] if compliance else None,
        target_key=key,
        label=text,
        note=_bounded(note),
        added_by_user_id=actor,
    )
    db.add(row)
    db.flush()
    # Evidence only: the target (assessment, finding, vulnerability) is not touched.
    lib.event(
        db,
        s.organization_id,
        "link_added",
        actor,
        "provider",
        share=s,
        details={"kind": kind.value, "target": key, "label": text},
    )
    return row


def remove_link(
    db: Session, s: LibraryShare, ln: LibraryEvidenceLink, actor: uuid.UUID
) -> LibraryEvidenceLink:
    if ln.removed_at is not None:
        raise err("library.link_removed")
    ln.removed_at = utcnow()
    ln.removed_by_user_id = actor
    lib.event(
        db,
        s.organization_id,
        "link_removed",
        actor,
        "provider",
        share=s,
        details={"kind": ln.kind.value, "target": ln.target_key},
    )
    db.flush()
    return ln


def links_for_target(
    db: Session,
    audit: Audit,
    kind: LinkKind,
    *,
    target_id: uuid.UUID | None = None,
    framework: str | None = None,
    control_id: str | None = None,
) -> list[tuple[LibraryEvidenceLink, LibraryShare]]:
    key = (
        f"{framework}:{control_id}"
        if kind == LinkKind.COMPLIANCE
        else (str(target_id) if target_id else "")
    )
    rows = db.execute(
        select(LibraryEvidenceLink, LibraryShare)
        .join(LibraryShare, LibraryShare.id == LibraryEvidenceLink.share_id)
        .where(
            LibraryEvidenceLink.audit_id == audit.id,
            LibraryEvidenceLink.kind == kind,
            LibraryEvidenceLink.target_key == key,
            LibraryEvidenceLink.removed_at.is_(None),
            LibraryShare.status == ShareStatus.ACTIVE,
        )
        .order_by(LibraryEvidenceLink.added_at)
    ).all()
    return [(ln, s) for ln, s in rows]


def share_label(db: Session, audit: Audit, share_id: uuid.UUID) -> str | None:
    """Label of an ACTIVE share of this audit (risk sources), else ``None``."""
    s = db.scalar(
        select(LibraryShare).where(
            LibraryShare.id == share_id,
            LibraryShare.audit_id == audit.id,
            LibraryShare.organization_id == audit.client_organization_id,
            LibraryShare.status == ShareStatus.ACTIVE,
        )
    )
    if s is None:
        return None
    d, v = doc_of(db, s), version_of(db, s)
    return f"{label(d.number)} v{v.number} — {d.title}"[:300]


# ---------------------------------------------------------------------------
# Reuse in requests and questionnaires
# ---------------------------------------------------------------------------


def reusable_versions(db: Session, access: AuditAccess) -> list[dict[str, Any]]:
    """Library versions the client may answer with in this audit: the latest clean
    version of each visible ACTIVE document. A restricted one is usable only once an
    active share of that exact version exists; others are shared on use (which needs
    the right to share them)."""
    audit = access.audit
    role = access.client_role
    user_id = access.auth.user.id
    out = []
    docs = db.scalars(
        select(LibraryDocument)
        .where(
            LibraryDocument.organization_id == audit.client_organization_id,
            LibraryDocument.status == DocStatus.ACTIVE,
        )
        .order_by(LibraryDocument.number)
    )
    for d in docs:
        if not lib.can_see(d, role, user_id):
            continue
        v = lib.current_version(db, d)
        if v is None:
            continue
        existing = lib.open_share(db, audit.id, v.id)
        shared = existing is not None and existing.status == ShareStatus.ACTIVE
        if d.classification == Classification.RESTRICTED:
            usable = shared
        else:
            usable = shared or lib.can_share(d, role, user_id)
        out.append({"document": d, "version": v, "shared": shared, "usable": usable})
    return out


def share_for_reuse(
    db: Session, access: AuditAccess, version_id: uuid.UUID, origin: str
) -> tuple[LibraryDocument, LibraryDocumentVersion, LibraryShare]:
    """The ACTIVE share through which a library version answers a request or a
    question; creates it when allowed (never for a restricted document)."""
    audit = access.audit
    v = db.scalar(
        select(LibraryDocumentVersion).where(
            LibraryDocumentVersion.id == version_id,
            LibraryDocumentVersion.organization_id == audit.client_organization_id,
        )
    )
    d = db.get(LibraryDocument, v.document_id) if v is not None else None
    if v is None or d is None or not lib.can_see(d, access.client_role, access.auth.user.id):
        raise not_found()
    if d.status != DocStatus.ACTIVE or v.scan_status != DocumentScanStatus.CLEAN:
        raise err("library.version_not_clean")
    if v.purged_at is not None:
        raise err("document.disposed")
    existing = lib.open_share(db, audit.id, v.id)
    if existing is not None and existing.status == ShareStatus.ACTIVE:
        return d, v, existing
    if d.classification == Classification.RESTRICTED:
        raise err("library.restricted_needs_share")
    s = lib.share(db, d, v, audit, access.auth.user.id, access.client_role, None, origin=origin)
    return d, v, s


# ---------------------------------------------------------------------------
# Report, dashboards, reminders
# ---------------------------------------------------------------------------


def snapshot_section(db: Session, audit: Audit) -> list[dict[str, Any]]:
    """Documents the audit relied on: ACTIVE shares (metadata and hash, never content,
    never internal notes)."""
    shares = list(
        db.scalars(
            select(LibraryShare)
            .where(LibraryShare.audit_id == audit.id, LibraryShare.status == ShareStatus.ACTIVE)
            .order_by(LibraryShare.shared_at, LibraryShare.id)
        )
    )
    revs = reviews_of(db, [s.id for s in shares])
    out = []
    for s in shares:
        d, v = doc_of(db, s), version_of(db, s)
        latest = revs[s.id][-1] if revs[s.id] else None
        out.append(
            {
                "reference": label(d.number),
                "title": d.title,
                "doc_type": d.doc_type.value,
                "classification": s.classification.value,
                "version": v.number,
                "filename": v.filename,
                "sha256": v.sha256,
                "shared_at": s.shared_at.isoformat() if s.shared_at else None,
                "expiry_date": d.expiry_date.isoformat() if d.expiry_date else None,
                "review_status": latest.status.value if latest else None,
            }
        )
    out.sort(key=lambda r: (r["reference"], r["version"]))
    return out


def client_counters(
    db: Session, org_ids: list[uuid.UUID], user_id: uuid.UUID, today: date
) -> dict[str, int]:
    """Visible ACTIVE documents whose review or expiry date is near, and restricted
    shares waiting for this administrator."""
    if not org_ids:
        return {"documents_to_review": 0, "documents_expiring": 0, "document_approvals": 0}
    horizon = today + timedelta(days=DUE_WITHIN_DAYS)
    review = expiring = approvals = 0
    for org_id in org_ids:
        docs = db.scalars(
            select(LibraryDocument).where(
                LibraryDocument.organization_id == org_id,
                LibraryDocument.status == DocStatus.ACTIVE,
            )
        ).all()
        role = _role_of(db, org_id, user_id)
        if role is None or not has_permission(role, Permission.DOCUMENT_MANAGE):
            continue
        for d in docs:
            if not lib.can_see(d, role, user_id):
                continue
            if d.review_date and d.review_date <= horizon:
                review += 1
            if d.expiry_date and d.expiry_date <= horizon:
                expiring += 1
        if lib.is_admin(role):
            approvals += lib.pending_approvals(db, org_id, user_id)
    return {
        "documents_to_review": review,
        "documents_expiring": expiring,
        "document_approvals": approvals,
    }


def _role_of(db: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> Any:
    from app.models import Membership

    return db.scalar(
        select(Membership.role).where(
            Membership.organization_id == org_id,
            Membership.user_id == user_id,
            Membership.is_active.is_(True),
        )
    )


def unreviewed_for_audits(db: Session, ids: list[uuid.UUID]) -> int:
    """ACTIVE shares of these audits that the team has not reviewed yet."""
    if not ids:
        return 0
    reviewed = select(LibraryReview.share_id)
    return int(
        db.scalar(
            select(func.count())
            .select_from(LibraryShare)
            .where(
                LibraryShare.audit_id.in_(ids),
                LibraryShare.status == ShareStatus.ACTIVE,
                LibraryShare.id.not_in(reviewed),
            )
        )
        or 0
    )


def due_reminders(db: Session, today: date) -> int:
    """Once per date: the owner of an ACTIVE document is reminded when its review or
    expiry date is within ``REMIND_WITHIN_DAYS``; the lead of an open audit is told
    when a shared version's document has expired."""
    sent = 0
    horizon = today + timedelta(days=REMIND_WITHIN_DAYS)
    docs = db.scalars(
        select(LibraryDocument).where(
            LibraryDocument.status == DocStatus.ACTIVE,
            (LibraryDocument.review_date <= horizon) | (LibraryDocument.expiry_date <= horizon),
        )
    ).all()
    for d in docs:
        owner = db.get(User, d.owner_user_id) if d.owner_user_id else None
        if owner is not None and not notifications.with_access(
            db, [owner.id], audit_id=None, organization_id=d.organization_id
        ):
            owner = None
        # Nobody owns it, or the owner left (R105): those who manage the library are told.
        to = [owner] if owner else lib.admins(db, d.organization_id)
        for kind, when in (
            (NotificationKind.DOCUMENT_REVIEW_DUE, d.review_date),
            (NotificationKind.DOCUMENT_EXPIRING, d.expiry_date),
        ):
            if when is None or when > horizon:
                continue
            sent += notifications.notify(
                db,
                to,
                kind,
                dedupe_key=f"{kind.value}:{d.id}:{when.isoformat()}",
                params={"document": label(d.number), "title": d.title, "date": when.isoformat()},
                organization_id=d.organization_id,
                link=lib.link(d),
            )
    expired = db.execute(
        select(LibraryShare, LibraryDocument, Audit)
        .join(LibraryDocument, LibraryDocument.id == LibraryShare.document_id)
        .join(Audit, Audit.id == LibraryShare.audit_id)
        .where(
            LibraryShare.status == ShareStatus.ACTIVE,
            LibraryDocument.expiry_date.is_not(None),
            LibraryDocument.expiry_date < today,
            Audit.status.not_in(TERMINAL_STATUSES),
        )
    ).all()
    for s, d, audit in expired:
        assert d.expiry_date is not None
        sent += notifications.notify(
            db,
            notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR]),
            NotificationKind.DOCUMENT_SHARE_EXPIRED,
            dedupe_key=f"document_share_expired:{s.id}:{d.expiry_date.isoformat()}",
            audit_id=audit.id,
            params={
                "reference": audit.reference,
                "document": label(d.number),
                "date": d.expiry_date.isoformat(),
            },
            link=f"/app/audits/{audit.id}/documents",
        )
    return sent
