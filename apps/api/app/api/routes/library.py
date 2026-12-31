"""Client document library API (Sprint 10).

Library (``library_router``): organisation-level, client side only. Every endpoint
resolves the caller's role in the document's client organisation
(:func:`app.services.library.documents.library_role`); anyone else gets 404. Restricted
documents are visible only to the client's administrators, the owner and the creator.

In an audit (``router``): every endpoint loads the audit through ``load_audit_access``
(404 for outsiders). The provider sees only shared versions; reviewing and linking need
``document:review`` (team-gated); restricted files are downloadable on the provider side
only by the lead auditor and the reviewers. Nothing here changes a compliance status, a
risk level, a finding or the verdict.
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, File, Form, Request, Response, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import DownloadLimit, UploadLimit, WriteLimit
from app.api.routes.operations import _client_view, _history_out, _log, _writable
from app.core.audit_domain import DocumentScanStatus
from app.core.errors import AppError, not_found
from app.core.library import (
    DUE_WITHIN_DAYS,
    OPEN_SHARE,
    DocStatus,
    LinkKind,
    ShareStatus,
    label,
)
from app.core.rbac import Permission, Role
from app.core.retention import disposed_at
from app.core.risks import SourceKind
from app.models import (
    Audit,
    LibraryDocument,
    LibraryDocumentVersion,
    LibraryEvent,
    LibraryEvidenceLink,
    LibraryReview,
    LibraryShare,
    RiskSource,
)
from app.schemas.audits import UserRef
from app.schemas.library import (
    AuditOption,
    DocumentCreate,
    DocumentDetail,
    DocumentOut,
    DocumentTransition,
    DocumentUpdate,
    LinkIn,
    LinkOut,
    PendingApprovalOut,
    ReusableOut,
    ReviewIn,
    ReviewOut,
    SharedDocumentOut,
    ShareDecisionIn,
    ShareIn,
    ShareRevokeIn,
    ShareSummary,
    TargetLinkOut,
    VersionOut,
)
from app.schemas.operations import HistoryOut
from app.services import audits as svc
from app.services.audit import record_event
from app.services.engagement_access import AuditAccess, load_audit_access
from app.services.library import documents as lib
from app.services.library import engagement as eng
from app.services.library import files as lib_files
from app.services.operations.common import idempotency_key
from app.services.risks import register as reg_svc
from app.services.uploads import read_validated_upload

library_router = APIRouter(tags=["library"], dependencies=[WriteLimit])
router = APIRouter(prefix="/audits/{audit_id}", tags=["library"], dependencies=[WriteLimit])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ref(refs: dict[uuid.UUID, UserRef], uid: uuid.UUID | None) -> UserRef | None:
    return refs.get(uid) if uid else None


def _org_log(
    db: Session,
    auth: Any,
    ctx: Ctx,
    org_id: uuid.UUID,
    action: str,
    target_type: str,
    target_id: uuid.UUID,
    details: dict[str, Any] | None = None,
    outcome: str = "success",
) -> None:
    record_event(
        db,
        action=action,
        outcome=outcome,  # type: ignore[arg-type]
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        organization_id=org_id,
        target_type=target_type,
        target_id=target_id,
        details=details or {},
    )


def _role_or_404(db: Session, auth: Any, org_id: uuid.UUID) -> Role:
    role = lib.library_role(db, auth, org_id)
    if role is None:
        raise not_found()
    return role


def _doc(
    db: Session, auth: Any, document_id: uuid.UUID, *, lock: bool = False
) -> tuple[LibraryDocument, Role]:
    stmt = select(LibraryDocument).where(
        LibraryDocument.id == document_id,
        LibraryDocument.organization_id.in_(lib.library_orgs(db, auth)),
    )
    if lock:
        stmt = stmt.with_for_update()
    doc = db.scalar(stmt)
    if doc is None:
        raise not_found()
    role = _role_or_404(db, auth, doc.organization_id)
    if not lib.can_see(doc, role, auth.user.id):
        raise not_found()
    return doc, role


def _version_out(v: LibraryDocumentVersion, refs: dict[uuid.UUID, UserRef]) -> VersionOut:
    return VersionOut(
        id=v.id,
        number=v.number,
        filename=v.filename,
        content_type=v.content_type,
        size_bytes=v.size_bytes,
        sha256=v.sha256,
        note=v.note,
        uploaded_by=_ref(refs, v.uploaded_by_user_id),
        uploaded_at=v.uploaded_at,
        scan_status=v.scan_status.value,
        disposed_at=disposed_at(v),
    )


def _flags(doc: LibraryDocument) -> tuple[bool, bool]:
    horizon = date.today() + timedelta(days=DUE_WITHIN_DAYS)
    active = doc.status == DocStatus.ACTIVE
    return (
        active and doc.review_date is not None and doc.review_date <= horizon,
        active and doc.expiry_date is not None and doc.expiry_date <= horizon,
    )


def _docs_out(db: Session, docs: list[LibraryDocument]) -> list[DocumentOut]:
    ids = [d.id for d in docs]
    latest: dict[uuid.UUID, LibraryDocumentVersion] = {}
    numbers: dict[uuid.UUID, int] = {}
    open_counts: dict[uuid.UUID, int] = {}
    if ids:
        for v in db.scalars(
            select(LibraryDocumentVersion)
            .where(LibraryDocumentVersion.document_id.in_(ids))
            .order_by(LibraryDocumentVersion.number)
        ):
            numbers[v.document_id] = v.number
            if v.scan_status == DocumentScanStatus.CLEAN:
                latest[v.document_id] = v
        for doc_id, n in db.execute(
            select(LibraryShare.document_id, func.count())
            .where(LibraryShare.document_id.in_(ids), LibraryShare.status.in_(OPEN_SHARE))
            .group_by(LibraryShare.document_id)
        ):
            open_counts[doc_id] = int(n)
    refs = svc.user_refs(
        db,
        [d.owner_user_id for d in docs]
        + [d.created_by_user_id for d in docs]
        + [v.uploaded_by_user_id for v in latest.values()],
    )
    out = []
    for d in docs:
        due, expiring = _flags(d)
        cur = latest.get(d.id)
        out.append(
            DocumentOut(
                id=d.id,
                organization_id=d.organization_id,
                reference=label(d.number),
                title=d.title,
                description=d.description,
                doc_type=d.doc_type,
                classification=d.classification,
                owner=_ref(refs, d.owner_user_id),
                tags=list(d.tags or []),
                review_date=d.review_date,
                expiry_date=d.expiry_date,
                review_due=due,
                expiring=expiring,
                status=d.status,
                version=d.version,
                current_version=_version_out(cur, refs) if cur else None,
                latest_version_number=numbers.get(d.id),
                open_shares=open_counts.get(d.id, 0),
                created_by=_ref(refs, d.created_by_user_id),
                created_at=d.created_at,
                updated_at=d.updated_at,
            )
        )
    return out


def _share_summaries(
    db: Session, shares: list[LibraryShare], role: Role | None, actor: uuid.UUID
) -> list[ShareSummary]:
    refs = svc.user_refs(
        db,
        [s.requested_by_user_id for s in shares] + [s.decided_by_user_id for s in shares],
    )
    out = []
    for s in shares:
        audit = db.get(Audit, s.audit_id)
        v = db.get(LibraryDocumentVersion, s.version_id)
        doc = db.get(LibraryDocument, s.document_id)
        assert audit is not None and v is not None and doc is not None
        out.append(
            ShareSummary(
                id=s.id,
                audit_id=s.audit_id,
                audit_reference=audit.reference,
                version_number=v.number,
                status=s.status,
                origin=s.origin,
                note=s.note,
                requested_by=_ref(refs, s.requested_by_user_id),
                requested_at=s.requested_at,
                decided_by=_ref(refs, s.decided_by_user_id),
                decided_at=s.decided_at,
                decision_note=s.decision_note,
                shared_at=s.shared_at,
                revoked_at=s.revoked_at,
                revoke_note=s.revoke_note,
                version=s.version,
                can_decide=(
                    s.status == ShareStatus.PENDING_APPROVAL
                    and lib.is_admin(role)
                    and s.requested_by_user_id != actor
                ),
                can_revoke=s.status in OPEN_SHARE
                and (lib.can_share(doc, role, actor) or s.requested_by_user_id == actor),
            )
        )
    return out


def _detail(db: Session, doc: LibraryDocument, role: Role, actor: uuid.UUID) -> DocumentDetail:
    base = _docs_out(db, [doc])[0]
    versions = lib.versions(db, doc)
    refs = svc.user_refs(db, [v.uploaded_by_user_id for v in versions])
    return DocumentDetail(
        **base.model_dump(),
        versions=[_version_out(v, refs) for v in versions],
        shares=_share_summaries(db, lib.shares_of(db, doc), role, actor),
        can_share=lib.can_share(doc, role, actor),
        can_edit=doc.status != DocStatus.ARCHIVED,
    )


def _download(data: bytes, filename: str, content_type: str) -> Response:
    return Response(
        content=data,
        media_type=content_type,
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}",
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


def _must_be_clean(v: LibraryDocumentVersion) -> None:
    if v.scan_status == DocumentScanStatus.INFECTED:
        raise AppError("document.infected", status.HTTP_410_GONE)
    if v.purged_at is not None:
        raise AppError("document.disposed", status.HTTP_410_GONE)
    if v.scan_status != DocumentScanStatus.CLEAN:
        raise AppError("document.scan_pending", status.HTTP_409_CONFLICT)


# ---------------------------------------------------------------------------
# Library
# ---------------------------------------------------------------------------


@library_router.get("/organizations/{org_id}/library/documents", response_model=list[DocumentOut])
def list_documents(
    org_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    include_archived: bool = False,
    q: str | None = None,
) -> list[DocumentOut]:
    role = _role_or_404(db, auth, org_id)
    stmt = select(LibraryDocument).where(LibraryDocument.organization_id == org_id)
    if not include_archived:
        stmt = stmt.where(LibraryDocument.status != DocStatus.ARCHIVED)
    if q:
        stmt = stmt.where(LibraryDocument.title.ilike(f"%{q[:100]}%"))
    docs = [
        d
        for d in db.scalars(stmt.order_by(LibraryDocument.number))
        if lib.can_see(d, role, auth.user.id)
    ]
    return _docs_out(db, docs)


@library_router.post(
    "/organizations/{org_id}/library/documents",
    response_model=DocumentDetail,
    status_code=status.HTTP_201_CREATED,
)
def create_document(
    org_id: uuid.UUID,
    body: DocumentCreate,
    request: Request,
    response: Response,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> DocumentDetail:
    role = _role_or_404(db, auth, org_id)
    doc, created = lib.create(db, org_id, auth.user.id, body.model_dump(), idempotency_key(request))
    if created:
        _org_log(db, auth, ctx, org_id, "library.create", "library_document", doc.id)
    else:
        response.status_code = status.HTTP_200_OK
    db.commit()
    return _detail(db, doc, role, auth.user.id)


@library_router.get(
    "/organizations/{org_id}/library/shareable-audits", response_model=list[AuditOption]
)
def shareable_audits(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[AuditOption]:
    _role_or_404(db, auth, org_id)
    return [
        AuditOption(id=a.id, reference=a.reference, title=a.title, status=a.status.value)
        for a in lib.shareable_audits(db, org_id)
    ]


@library_router.get(
    "/organizations/{org_id}/library/pending-approvals", response_model=list[PendingApprovalOut]
)
def pending_approvals(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[PendingApprovalOut]:
    role = _role_or_404(db, auth, org_id)
    if not lib.is_admin(role):
        return []
    shares = list(
        db.scalars(
            select(LibraryShare)
            .where(
                LibraryShare.organization_id == org_id,
                LibraryShare.status == ShareStatus.PENDING_APPROVAL,
            )
            .order_by(LibraryShare.requested_at)
        )
    )
    out = []
    for s, summary in zip(shares, _share_summaries(db, shares, role, auth.user.id), strict=True):
        doc = db.get(LibraryDocument, s.document_id)
        assert doc is not None
        out.append(
            PendingApprovalOut(
                share=summary, document_id=doc.id, reference=label(doc.number), title=doc.title
            )
        )
    return out


@library_router.get("/library/documents/{document_id}", response_model=DocumentDetail)
def get_document(document_id: uuid.UUID, auth: CurrentAuth, db: DB) -> DocumentDetail:
    doc, role = _doc(db, auth, document_id)
    return _detail(db, doc, role, auth.user.id)


@library_router.patch("/library/documents/{document_id}", response_model=DocumentDetail)
def update_document(
    document_id: uuid.UUID, body: DocumentUpdate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> DocumentDetail:
    doc, role = _doc(db, auth, document_id, lock=True)
    values = body.model_dump(exclude_unset=True)
    expected = values.pop("version")
    for required in ("title", "doc_type", "classification"):
        if required in values and values[required] is None:
            raise AppError("library.field_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    lib.update(db, doc, auth.user.id, expected, values)
    _org_log(
        db,
        auth,
        ctx,
        doc.organization_id,
        "library.update",
        "library_document",
        doc.id,
        {"fields": sorted(values)},
    )
    db.commit()
    return _detail(db, doc, role, auth.user.id)


@library_router.post("/library/documents/{document_id}/status", response_model=DocumentDetail)
def transition_document(
    document_id: uuid.UUID, body: DocumentTransition, auth: CurrentAuth, db: DB, ctx: Ctx
) -> DocumentDetail:
    doc, role = _doc(db, auth, document_id, lock=True)
    lib.transition(db, doc, auth.user.id, body.version, body.status, body.note)
    _org_log(
        db,
        auth,
        ctx,
        doc.organization_id,
        "library.status",
        "library_document",
        doc.id,
        {"status": body.status.value},
    )
    db.commit()
    return _detail(db, doc, role, auth.user.id)


@library_router.post(
    "/library/documents/{document_id}/versions",
    response_model=DocumentDetail,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
async def upload_version(
    document_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    file: Annotated[UploadFile, File(...)],
    note: Annotated[str | None, Form(max_length=2000)] = None,
    version: Annotated[int | None, Form(ge=1)] = None,
) -> DocumentDetail:
    """A new immutable version: validated (real type, size, PDF active content, SHA-256),
    quarantined and scanned like every other upload."""
    doc, role = _doc(db, auth, document_id, lock=True)
    if version is not None and version != doc.version:
        raise AppError(
            "operations.stale_version",
            status.HTTP_409_CONFLICT,
            current=str(doc.version),
            expected=str(version),
        )
    lib.ensure_uploadable(doc)
    upload = await read_validated_upload(file)
    v = lib_files.store(
        db,
        doc,
        upload,
        auth.user.id,
        note=(note or "").strip() or None,
        declared_type=file.content_type,
        request_id=ctx.request_id,
    )
    lib.version_added(db, doc, auth.user.id, v)
    _org_log(
        db,
        auth,
        ctx,
        doc.organization_id,
        "library.upload",
        "library_document_version",
        v.id,
        {
            "document_id": str(doc.id),
            "version": v.number,
            "filename": v.filename,
            "sha256": v.sha256,
            "size_bytes": v.size_bytes,
        },
    )
    db.commit()
    lib_files.schedule_scan(db, v.id, ctx)
    db.commit()
    db.refresh(doc)
    return _detail(db, doc, role, auth.user.id)


@library_router.get(
    "/library/documents/{document_id}/versions/{version_id}/download",
    dependencies=[DownloadLimit],
)
def download_version(
    document_id: uuid.UUID, version_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> Response:
    doc, _ = _doc(db, auth, document_id)
    v = db.scalar(
        select(LibraryDocumentVersion).where(
            LibraryDocumentVersion.id == version_id,
            LibraryDocumentVersion.document_id == doc.id,
        )
    )
    if v is None:
        raise not_found()
    try:
        _must_be_clean(v)
    except AppError:
        _org_log(
            db,
            auth,
            ctx,
            doc.organization_id,
            "library.download",
            "library_document_version",
            v.id,
            {"scan_status": v.scan_status.value},
            "denied",
        )
        db.commit()
        raise
    data = lib_files.read(db, v, actor=auth.user, organization_id=doc.organization_id, ctx=ctx)
    _org_log(
        db, auth, ctx, doc.organization_id, "library.download", "library_document_version", v.id
    )
    db.commit()
    return _download(data, v.filename, v.content_type)


@library_router.get("/library/documents/{document_id}/history", response_model=list[HistoryOut])
def document_history(document_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[HistoryOut]:
    doc, _ = _doc(db, auth, document_id)
    rows = list(
        db.scalars(
            select(LibraryEvent)
            .where(LibraryEvent.document_id == doc.id)
            .order_by(LibraryEvent.created_at, LibraryEvent.id)
        )
    )
    return _history_out(db, rows)


@library_router.post(
    "/library/documents/{document_id}/shares",
    response_model=DocumentDetail,
    status_code=status.HTTP_201_CREATED,
)
def share_document(
    document_id: uuid.UUID, body: ShareIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> DocumentDetail:
    doc, role = _doc(db, auth, document_id, lock=True)
    # The caller must see the audit as its client (404 otherwise).
    access = load_audit_access(db, auth, body.audit_id)
    if access.side != "client" or access.audit.client_organization_id != doc.organization_id:
        raise not_found()
    _writable(access)
    v = db.scalar(
        select(LibraryDocumentVersion).where(
            LibraryDocumentVersion.id == body.version_id,
            LibraryDocumentVersion.document_id == doc.id,
        )
    )
    if v is None:
        raise not_found()
    s = lib.share(db, doc, v, access.audit, auth.user.id, role, body.note)
    _log(
        db,
        access,
        ctx,
        "library.share",
        "library_share",
        s.id,
        {"document_id": str(doc.id), "version": v.number, "status": s.status.value},
    )
    db.commit()
    return _detail(db, doc, role, auth.user.id)


def _share_for_doc(
    db: Session, auth: Any, share_id: uuid.UUID
) -> tuple[LibraryShare, LibraryDocument, Role, Audit]:
    s = db.scalar(
        select(LibraryShare)
        .where(
            LibraryShare.id == share_id,
            LibraryShare.organization_id.in_(lib.library_orgs(db, auth)),
        )
        .with_for_update()
    )
    if s is None:
        raise not_found()
    doc, role = _doc(db, auth, s.document_id)
    audit = db.get(Audit, s.audit_id)
    assert audit is not None
    return s, doc, role, audit


@library_router.post("/library/shares/{share_id}/decision", response_model=DocumentDetail)
def decide_share(
    share_id: uuid.UUID, body: ShareDecisionIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> DocumentDetail:
    s, doc, role, audit = _share_for_doc(db, auth, share_id)
    lib.decide(
        db, s, doc, audit, auth.user.id, role, approve=body.decision == "approve", note=body.note
    )
    _org_log(
        db,
        auth,
        ctx,
        doc.organization_id,
        "library.share_decision",
        "library_share",
        s.id,
        {"decision": body.decision, "audit_id": str(audit.id)},
    )
    db.commit()
    return _detail(db, doc, role, auth.user.id)


@library_router.post("/library/shares/{share_id}/revoke", response_model=DocumentDetail)
def revoke_share(
    share_id: uuid.UUID, body: ShareRevokeIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> DocumentDetail:
    s, doc, role, audit = _share_for_doc(db, auth, share_id)
    lib.revoke(db, s, doc, audit, auth.user.id, role, body.version, body.note)
    _org_log(
        db,
        auth,
        ctx,
        doc.organization_id,
        "library.share_revoke",
        "library_share",
        s.id,
        {"audit_id": str(audit.id)},
    )
    db.commit()
    return _detail(db, doc, role, auth.user.id)


# ---------------------------------------------------------------------------
# In an audit
# ---------------------------------------------------------------------------


def _link_out(ln: LibraryEvidenceLink | RiskSource, refs: dict[uuid.UUID, UserRef]) -> LinkOut:
    if isinstance(ln, RiskSource):
        return LinkOut(
            id=ln.id,
            kind="risk",
            target_id=ln.risk_id,
            framework=None,
            control_id=None,
            label=ln.label,
            note=ln.note,
            added_by=_ref(refs, ln.added_by_user_id),
            added_at=ln.added_at,
        )
    return LinkOut(
        id=ln.id,
        kind=ln.kind.value,
        target_id=ln.target_id,
        framework=ln.framework,
        control_id=ln.control_id,
        label=ln.label,
        note=ln.note,
        added_by=_ref(refs, ln.added_by_user_id),
        added_at=ln.added_at,
    )


def _review_out(r: LibraryReview, refs: dict[uuid.UUID, UserRef], client: bool) -> ReviewOut:
    return ReviewOut(
        id=r.id,
        status=r.status,
        note=r.note,
        internal_note=None if client else r.internal_note,
        reviewed_by=None if client else _ref(refs, r.reviewed_by_user_id),
        reviewed_at=r.reviewed_at,
    )


def _risk_labels(db: Session, sources: list[RiskSource]) -> dict[uuid.UUID, str]:
    from app.models import AuditRisk

    ids = list({s.risk_id for s in sources})
    if not ids:
        return {}
    return {
        r.id: f"{reg_svc.label(r)} — {r.title}"[:300]
        for r in db.scalars(select(AuditRisk).where(AuditRisk.id.in_(ids)))
    }


def _shared_out(
    db: Session, access: AuditAccess, shares: list[LibraryShare]
) -> list[SharedDocumentOut]:
    client = _client_view(access)
    ids = [s.id for s in shares]
    revs = eng.reviews_of(db, ids)
    links = eng.links_of(db, ids) if not client else {i: [] for i in ids}
    sources: dict[uuid.UUID, list[RiskSource]] = {i: [] for i in ids}
    if ids and not client:
        for src in db.scalars(
            select(RiskSource).where(
                RiskSource.audit_id == access.audit.id,
                RiskSource.kind == SourceKind.DOCUMENT,
                RiskSource.source_id.in_(ids),
                RiskSource.removed_at.is_(None),
            )
        ):
            sources[src.source_id].append(src)
    risk_labels = _risk_labels(db, [x for v in sources.values() for x in v])
    user_ids: list[uuid.UUID | None] = []
    for i in ids:
        user_ids += [r.reviewed_by_user_id for r in revs[i]]
        user_ids += [ln.added_by_user_id for ln in links[i]]
        user_ids += [x.added_by_user_id for x in sources[i]]
    versions = {s.id: eng.version_of(db, s) for s in shares}
    user_ids += [v.uploaded_by_user_id for v in versions.values()]
    refs = svc.user_refs(db, user_ids)
    today = date.today()
    out = []
    for s in shares:
        d, v = eng.doc_of(db, s), versions[s.id]
        reviews = [_review_out(r, refs, client) for r in revs[s.id]]
        risk_links = []
        for src in sources[s.id]:
            ln = _link_out(src, refs)
            ln.label = risk_labels.get(src.risk_id, ln.label)
            risk_links.append(ln)
        out.append(
            SharedDocumentOut(
                id=s.id,
                document_id=d.id,
                reference=label(d.number),
                title=d.title,
                description=d.description,
                doc_type=d.doc_type,
                classification=s.classification,
                expiry_date=d.expiry_date,
                expired=d.expiry_date is not None and d.expiry_date < today,
                version=_version_out(v, refs),
                status=s.status,
                origin=s.origin,
                shared_at=s.shared_at,
                requested_at=s.requested_at,
                revoked_at=s.revoked_at,
                revoke_note=s.revoke_note,
                decision_note=s.decision_note if client else None,
                reviews=reviews,
                latest_review=reviews[-1] if reviews else None,
                links=[_link_out(ln, refs) for ln in links[s.id]],
                risk_sources=risk_links,
                can_download=eng.may_download(db, access, s),
            )
        )
    return out


@router.get("/documents", response_model=list[SharedDocumentOut])
def list_shared(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[SharedDocumentOut]:
    access = load_audit_access(db, auth, audit_id)
    return _shared_out(db, access, eng.visible_shares(db, access))


@router.get("/documents/reusable", response_model=list[ReusableOut])
def reusable(audit_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx) -> list[ReusableOut]:
    """Library versions the client may answer a request or a question with."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.DOCUMENT_MANAGE, db, ctx)
    return [
        ReusableOut(
            version_id=r["version"].id,
            document_id=r["document"].id,
            reference=label(r["document"].number),
            title=r["document"].title,
            classification=r["document"].classification,
            version_number=r["version"].number,
            filename=r["version"].filename,
            shared=r["shared"],
            usable=r["usable"],
        )
        for r in eng.reusable_versions(db, access)
    ]


@router.get("/documents/links", response_model=list[TargetLinkOut])
def target_links(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    kind: LinkKind,
    target_id: uuid.UUID | None = None,
    framework: str | None = None,
    control_id: str | None = None,
) -> list[TargetLinkOut]:
    """Shared documents linked to a compliance control, a finding or a vulnerability
    (provider side)."""
    access = load_audit_access(db, auth, audit_id)
    if _client_view(access):
        raise not_found()
    rows = eng.links_for_target(
        db,
        access.audit,
        kind,
        target_id=target_id,
        framework=(framework or "")[:32],
        control_id=(control_id or "")[:40],
    )
    revs = eng.reviews_of(db, [s.id for _, s in rows])
    refs = svc.user_refs(db, [ln.added_by_user_id for ln, _ in rows])
    out = []
    for ln, s in rows:
        d, v = eng.doc_of(db, s), eng.version_of(db, s)
        latest = revs[s.id][-1] if revs[s.id] else None
        out.append(
            TargetLinkOut(
                link=_link_out(ln, refs),
                share_id=s.id,
                reference=label(d.number),
                title=d.title,
                version_number=v.number,
                review_status=latest.status if latest else None,
            )
        )
    return out


@router.get("/documents/{share_id}/download", dependencies=[DownloadLimit])
def download_shared(
    audit_id: uuid.UUID, share_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> Response:
    access = load_audit_access(db, auth, audit_id)
    s = eng.load_share(db, access, share_id)
    v = eng.version_of(db, s)
    details = {
        "share_id": str(s.id),
        "version": v.number,
        "classification": s.classification.value,
    }
    if not eng.may_download(db, access, s):
        _log(db, access, ctx, "library.audit_download", "library_share", s.id, details, "denied")
        db.commit()
        raise AppError("library.download_restricted", status.HTTP_403_FORBIDDEN)
    _must_be_clean(v)
    data = lib_files.read(
        db,
        v,
        actor=auth.user,
        organization_id=access.acting_organization_id,
        ctx=ctx,
        audit_id=access.audit.id,
    )
    _log(db, access, ctx, "library.audit_download", "library_share", s.id, details)
    db.commit()
    return _download(data, v.filename, v.content_type)


@router.post(
    "/documents/{share_id}/reviews",
    response_model=SharedDocumentOut,
    status_code=status.HTTP_201_CREATED,
)
def review_shared(
    audit_id: uuid.UUID, share_id: uuid.UUID, body: ReviewIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> SharedDocumentOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.DOCUMENT_REVIEW, db, ctx)
    _writable(access)
    s = eng.load_share(db, access, share_id, lock=True)
    eng.review(db, access.audit, s, auth.user.id, body.status, body.note, body.internal_note)
    _log(db, access, ctx, "library.review", "library_share", s.id, {"status": body.status.value})
    db.commit()
    return _shared_out(db, access, [s])[0]


@router.post(
    "/documents/{share_id}/links",
    response_model=SharedDocumentOut,
    status_code=status.HTTP_201_CREATED,
)
def link_shared(
    audit_id: uuid.UUID, share_id: uuid.UUID, body: LinkIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> SharedDocumentOut:
    """Show a shared version as evidence next to a target. The target is not changed."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.DOCUMENT_REVIEW, db, ctx)
    _writable(access)
    s = eng.load_share(db, access, share_id, lock=True)
    if body.kind == "risk":
        # Risks keep their evidence in the risk register's sources.
        access.require(Permission.RISK_MANAGE, db, ctx)
        if body.target_id is None:
            raise AppError("library.invalid_target", status.HTTP_422_UNPROCESSABLE_CONTENT)
        from app.models import AuditRisk

        reg = reg_svc.register_of(db, access.audit, lock=True)
        risk = (
            db.scalar(
                select(AuditRisk)
                .where(
                    AuditRisk.id == body.target_id,
                    AuditRisk.register_id == reg.id,
                    AuditRisk.audit_id == access.audit.id,
                )
                .with_for_update()
            )
            if reg is not None
            else None
        )
        if reg is None or risk is None:
            raise AppError("library.invalid_target", status.HTTP_422_UNPROCESSABLE_CONTENT)
        if s.status != ShareStatus.ACTIVE:
            raise AppError("library.share_not_active", status.HTTP_409_CONFLICT)
        src = reg_svc.add_source(
            db, access.audit, reg, risk, auth.user.id, SourceKind.DOCUMENT, s.id, body.note
        )
        target: dict[str, str] = {"risk_id": str(risk.id), "source_id": str(src.id)}
    else:
        ln = eng.add_link(
            db,
            access.audit,
            s,
            auth.user.id,
            LinkKind(body.kind),
            target_id=body.target_id,
            framework=body.framework,
            control_id=body.control_id,
            note=body.note,
        )
        target = {"target": ln.target_key}
    _log(db, access, ctx, "library.link", "library_share", s.id, {"kind": body.kind, **target})
    db.commit()
    return _shared_out(db, access, [s])[0]


@router.post("/documents/{share_id}/links/{link_id}/remove", response_model=SharedDocumentOut)
def unlink_shared(
    audit_id: uuid.UUID,
    share_id: uuid.UUID,
    link_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> SharedDocumentOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.DOCUMENT_REVIEW, db, ctx)
    _writable(access)
    s = eng.load_share(db, access, share_id, lock=True)
    ln = db.scalar(
        select(LibraryEvidenceLink)
        .where(LibraryEvidenceLink.id == link_id, LibraryEvidenceLink.share_id == s.id)
        .with_for_update()
    )
    if ln is None:
        raise not_found()
    eng.remove_link(db, s, ln, auth.user.id)
    _log(db, access, ctx, "library.unlink", "library_share", s.id, {"link_id": str(ln.id)})
    db.commit()
    return _shared_out(db, access, [s])[0]
