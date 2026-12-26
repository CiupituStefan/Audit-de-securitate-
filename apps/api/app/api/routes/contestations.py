"""Formal contestation of findings (Sprint 11, R51).

Every endpoint loads the audit through ``load_audit_access`` (404 outside the two
organisations). The client never receives internal notes or the names of the team
members who responded or decided.
"""

from __future__ import annotations

import uuid
from datetime import date
from typing import Annotated, Any

from fastapi import APIRouter, File, Form, Query, Request, Response, UploadFile, status

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import DownloadLimit, UploadLimit, WriteLimit
from app.api.routes.operations import _files_out, file_response
from app.core.audit_domain import TERMINAL_STATUSES
from app.core.contestations import (
    CHANGES,
    OPEN_CONTEST,
    ContestStatus,
    TargetKind,
    label,
)
from app.core.errors import not_found
from app.core.operations import FileOwnerKind
from app.core.rbac import Permission
from app.core.technical import CLIENT_VISIBLE_FINDINGS
from app.core.vuln import CLIENT_VISIBLE
from app.models import (
    FindingContestation,
    LibraryShare,
    OperationFile,
    TechnicalFinding,
    VulnerabilityMatch,
)
from app.schemas.contestations import (
    ContestationCreate,
    ContestationDecide,
    ContestationDetail,
    ContestationDocumentOut,
    ContestationExtend,
    ContestationNote,
    ContestationOut,
    ContestationRespond,
    EvidenceFromLibrary,
)
from app.schemas.operations import HistoryOut, OperationFileOut
from app.services import audits as svc
from app.services import contestations as cts
from app.services.engagement_access import AuditAccess, load_audit_access
from app.services.operations import files as op_files
from app.services.operations import remediation as rem_ops
from app.services.operations.common import idempotency_key
from app.services.uploads import read_validated_upload

router = APIRouter(
    prefix="/audits/{audit_id}/contestations", tags=["contestations"], dependencies=[WriteLimit]
)


# --- output ---------------------------------------------------------------------------


def _client_view(access: AuditAccess) -> bool:
    return access.provider_role is None


def _overdue(c: FindingContestation, today: date) -> bool:
    if c.status == ContestStatus.RESPONDED:
        return c.decision_due_on is not None and c.decision_due_on < today
    return c.status in OPEN_CONTEST and c.response_due_on < today


def _summary(c: FindingContestation, refs: dict[uuid.UUID, Any]) -> dict[str, Any]:
    return {
        "id": c.id,
        "audit_id": c.audit_id,
        "label": label(c.number),
        "target_kind": c.target_kind,
        "target_id": c.finding_id or c.match_id,
        "target_label": c.target_label,
        "target_status": c.target_status,
        "grounds": c.grounds,
        "status": c.status,
        "created_by": refs.get(c.created_by_user_id) if c.created_by_user_id else None,
        "created_at": c.created_at,
        "response_due_on": c.response_due_on,
        "decision_due_on": c.decision_due_on,
        "overdue": _overdue(c, date.today()),
        "decided_at": c.decided_at,
        "withdrawn_at": c.withdrawn_at,
        "version": c.version,
    }


def _current(db: DB, c: FindingContestation, client: bool) -> tuple[str | None, str | None]:
    if c.finding_id is not None:
        f = db.get(TechnicalFinding, c.finding_id)
        if f is None or (client and f.status not in CLIENT_VISIBLE_FINDINGS):
            return None, None
        return f.status.value, f.severity.value
    m = db.get(VulnerabilityMatch, c.match_id)
    if m is None or (client and m.status not in CLIENT_VISIBLE):
        return None, None
    rem = rem_ops.for_match(db, m.id)
    return m.status.value, rem.priority.value if rem else None


def _allowed(db: DB, access: AuditAccess, c: FindingContestation) -> list[str]:
    """UI hints; every endpoint checks again."""
    if c.status not in OPEN_CONTEST or access.audit.status in TERMINAL_STATUSES:
        return []
    waiting_team = c.status in (ContestStatus.OPEN, ContestStatus.MORE_INFO)
    out: list[str] = []
    if cts.is_author_side(access, c):
        out.append("withdraw")
        if waiting_team:
            out.append("add_evidence")
        if c.status == ContestStatus.MORE_INFO:
            out.append("reply")
    if waiting_team and access.can(Permission.FINDING_CONTEST_RESPOND):
        out.append("respond")
        if c.status == ContestStatus.OPEN and c.info_requested_at is None:
            out.append("request_info")
    if (
        c.status == ContestStatus.RESPONDED
        and access.can(Permission.FINDING_CONTEST_DECIDE)
        and not cts.four_eyes_conflict(db, c, access.auth.user.id)
    ):
        out.append("decide")
    if access.auth.user.id == access.audit.lead_auditor_id and access.can(
        Permission.FINDING_CONTEST_RESPOND
    ):
        extended = c.response_extended if waiting_team else c.decision_extended
        if not extended:
            out.append("extend")
    return out


def _detail(db: DB, access: AuditAccess, c: FindingContestation) -> ContestationDetail:
    client = _client_view(access)
    events = cts.history(db, c)
    refs = svc.user_refs(
        db,
        [
            c.created_by_user_id,
            c.responded_by_user_id,
            c.decided_by_user_id,
            *(e.actor_user_id for e in events),
        ],
    )

    def team(uid: uuid.UUID | None) -> Any:
        return None if client or uid is None else refs.get(uid)

    docs = []
    for d in cts.documents_of(db, c):
        share = db.get(LibraryShare, d.share_id)
        assert share is not None
        doc, v = cts.document_versions(db, share)
        docs.append(
            ContestationDocumentOut(
                id=d.id,
                share_id=share.id,
                reference=f"DOC-{doc.number:03d}",
                title=doc.title,
                version=v.number,
                filename=v.filename,
                sha256=v.sha256,
                classification=share.classification.value,
                share_status=share.status.value,
                added_at=d.added_at,
            )
        )
    current_status, current_level = _current(db, c, client)
    return ContestationDetail(
        **_summary(c, refs),
        statement=c.statement,
        proposed_outcome=c.proposed_outcome,
        response_extended=c.response_extended,
        decision_extended=c.decision_extended,
        info_note=c.info_note,
        info_requested_at=c.info_requested_at,
        info_reply=c.info_reply,
        info_replied_at=c.info_replied_at,
        response=c.response,
        responded_at=c.responded_at,
        decision_note=c.decision_note,
        change=c.change,
        withdraw_note=c.withdraw_note,
        responded_by=team(c.responded_by_user_id),
        decided_by=team(c.decided_by_user_id),
        response_internal_note=None if client else c.response_internal_note,
        decision_internal_note=None if client else c.decision_internal_note,
        current_status=current_status,
        current_level=current_level,
        files=_files_out(db, op_files.owned(db, c.audit_id, FileOwnerKind.CONTESTATION, c.id)),
        documents=docs,
        history=[
            HistoryOut(
                id=e.id,
                action=e.action,
                # The client sees "the audit team", not who.
                actor=(
                    team(e.actor_user_id)
                    if e.actor_side == "provider"
                    else refs.get(e.actor_user_id)
                    if e.actor_user_id
                    else None
                ),
                actor_side=e.actor_side,
                from_status=e.from_status,
                to_status=e.to_status,
                note=e.note,
                details=e.details or {},
                created_at=e.created_at,
            )
            for e in events
        ],
        allowed_actions=_allowed(db, access, c),
        changes=sorted(CHANGES[c.target_kind], key=lambda k: k.value),
    )


def _log(
    db: DB,
    access: AuditAccess,
    ctx: Ctx,
    action: str,
    c: FindingContestation,
    **details: Any,
) -> None:
    svc.log_audit_event(
        db,
        access,
        f"contestation.{action}",
        ctx,
        target_type="contestation",
        target_id=c.id,
        details={"contestation": label(c.number), "status": c.status.value, **details},
    )


# --- endpoints ------------------------------------------------------------------------


@router.get("", response_model=list[ContestationOut])
def list_contestations(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    status_filter: Annotated[list[ContestStatus] | None, Query(alias="status")] = None,
) -> list[ContestationOut]:
    access = load_audit_access(db, auth, audit_id)
    rows = cts.listing(db, access, status_filter)
    refs = svc.user_refs(db, [c.created_by_user_id for c in rows])
    return [ContestationOut(**_summary(c, refs)) for c in rows]


@router.post("", response_model=ContestationDetail, status_code=status.HTTP_201_CREATED)
def open_contestation(
    audit_id: uuid.UUID,
    body: ContestationCreate,
    request: Request,
    response: Response,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ContestationDetail:
    access = load_audit_access(db, auth, audit_id)
    c, created = cts.open_contestation(
        db,
        access,
        ctx,
        kind=body.target_kind,
        target_id=body.target_id,
        grounds=body.grounds,
        statement=body.statement,
        proposed_outcome=body.proposed_outcome,
        idempotency_key=idempotency_key(request),
    )
    if created:
        _log(
            db,
            access,
            ctx,
            "open",
            c,
            target_kind=c.target_kind.value,
            target=str(body.target_id),
            grounds=c.grounds.value,
        )
        db.commit()
    else:
        response.status_code = status.HTTP_200_OK
    return _detail(db, access, c)


@router.get("/{contestation_id}", response_model=ContestationDetail)
def get_contestation(
    audit_id: uuid.UUID, contestation_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> ContestationDetail:
    access = load_audit_access(db, auth, audit_id)
    return _detail(db, access, cts.load(db, access, contestation_id))


@router.post(
    "/{contestation_id}/files",
    response_model=OperationFileOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
async def upload_evidence(
    audit_id: uuid.UUID,
    contestation_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    file: UploadFile = File(...),
    description: Annotated[str | None, Form(max_length=2000)] = None,
) -> OperationFileOut:
    """Client evidence: validated, quarantined and scanned like every upload."""
    access = load_audit_access(db, auth, audit_id)
    c = cts.load(db, access, contestation_id, lock=True)
    cts.require_evidence_allowed(db, access, c, ctx)
    upload = await read_validated_upload(file)
    row = op_files.store_in_quarantine(
        db,
        access.audit,
        FileOwnerKind.CONTESTATION,
        c.id,
        upload,
        auth.user.id,
        "client",
        description=description,
        declared_type=file.content_type,
        request_id=ctx.request_id,
    )
    cts.record_upload(db, c, row)
    _log(db, access, ctx, "upload", c, file_id=str(row.id), sha256=row.sha256)
    db.commit()
    op_files.schedule_scan(db, row.id, ctx)
    db.commit()
    db.refresh(row)
    return _files_out(db, [row])[0]


@router.get("/{contestation_id}/files/{file_id}/download", dependencies=[DownloadLimit])
def download_evidence(
    audit_id: uuid.UUID,
    contestation_id: uuid.UUID,
    file_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Response:
    access = load_audit_access(db, auth, audit_id)
    c = cts.load(db, access, contestation_id)
    row = db.get(OperationFile, file_id)
    if (
        row is None
        or row.owner_kind != FileOwnerKind.CONTESTATION
        or row.owner_id != c.id
        or row.client_organization_id != access.audit.client_organization_id
    ):
        raise not_found()
    return file_response(db, access, ctx, row, "contestation.download")


@router.post(
    "/{contestation_id}/documents",
    response_model=ContestationDetail,
    status_code=status.HTTP_201_CREATED,
)
def add_library_document(
    audit_id: uuid.UUID,
    contestation_id: uuid.UUID,
    body: EvidenceFromLibrary,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ContestationDetail:
    """Cite a client library version; it is shared with the audit (library rules)."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.DOCUMENT_MANAGE, db, ctx)
    c = cts.load(db, access, contestation_id, lock=True)
    row = cts.add_document(db, access, c, body.library_version_id, ctx)
    _log(db, access, ctx, "cite_document", c, share_id=str(row.share_id))
    db.commit()
    return _detail(db, access, c)


@router.post("/{contestation_id}/reply", response_model=ContestationDetail)
def reply_contestation(
    audit_id: uuid.UUID,
    contestation_id: uuid.UUID,
    body: ContestationNote,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ContestationDetail:
    access = load_audit_access(db, auth, audit_id)
    c = cts.load(db, access, contestation_id, lock=True)
    cts.reply(db, access, c, ctx, body.note, body.version)
    _log(db, access, ctx, "reply", c)
    db.commit()
    return _detail(db, access, c)


@router.post("/{contestation_id}/withdraw", response_model=ContestationDetail)
def withdraw_contestation(
    audit_id: uuid.UUID,
    contestation_id: uuid.UUID,
    body: ContestationNote,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ContestationDetail:
    access = load_audit_access(db, auth, audit_id)
    c = cts.load(db, access, contestation_id, lock=True)
    cts.withdraw(db, access, c, ctx, body.note, body.version)
    _log(db, access, ctx, "withdraw", c)
    db.commit()
    return _detail(db, access, c)


@router.post("/{contestation_id}/request-info", response_model=ContestationDetail)
def request_info(
    audit_id: uuid.UUID,
    contestation_id: uuid.UUID,
    body: ContestationNote,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ContestationDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_CONTEST_RESPOND, db, ctx)
    c = cts.load(db, access, contestation_id, lock=True)
    cts.request_info(db, access.audit, c, auth.user.id, body.note, body.version)
    _log(db, access, ctx, "request_info", c)
    db.commit()
    return _detail(db, access, c)


@router.post("/{contestation_id}/respond", response_model=ContestationDetail)
def respond_contestation(
    audit_id: uuid.UUID,
    contestation_id: uuid.UUID,
    body: ContestationRespond,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ContestationDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_CONTEST_RESPOND, db, ctx)
    c = cts.load(db, access, contestation_id, lock=True)
    cts.respond(
        db,
        access.audit,
        c,
        auth.user.id,
        response=body.response,
        internal_note=body.internal_note,
        version=body.version,
    )
    _log(db, access, ctx, "respond", c)
    db.commit()
    return _detail(db, access, c)


@router.post("/{contestation_id}/extend", response_model=ContestationDetail)
def extend_deadline(
    audit_id: uuid.UUID,
    contestation_id: uuid.UUID,
    body: ContestationExtend,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ContestationDetail:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_CONTEST_RESPOND, db, ctx)
    c = cts.load(db, access, contestation_id, lock=True)
    cts.extend(
        db,
        access,
        c,
        stage=body.stage,
        until=body.until,
        note=body.note,
        version=body.version,
    )
    _log(db, access, ctx, "extend", c, stage=body.stage.value, until=body.until.isoformat())
    db.commit()
    return _detail(db, access, c)


@router.post("/{contestation_id}/decide", response_model=ContestationDetail)
def decide_contestation(
    audit_id: uuid.UUID,
    contestation_id: uuid.UUID,
    body: ContestationDecide,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ContestationDetail:
    """The independent reviewer's final decision; an upheld one applies its change in
    the same transaction."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.FINDING_CONTEST_DECIDE, db, ctx)
    c = cts.load(db, access, contestation_id, lock=True)
    change = None
    if body.change is not None:
        change = cts.Change(
            kind=body.change.kind,
            severity=body.change.severity,
            priority=body.change.priority,
            exception=body.change.exception.model_dump() if body.change.exception else None,
        )
    cts.decide(
        db,
        access.audit,
        c,
        auth.user.id,
        outcome=ContestStatus(body.outcome),
        note=body.note,
        internal_note=body.internal_note,
        change=change,
        version=body.version,
    )
    if c.target_kind == TargetKind.FINDING and c.change is not None:
        # The finding has no history table: its changes are kept in the audit log.
        svc.log_audit_event(
            db,
            access,
            "technical.finding_contested_change",
            ctx,
            target_type="technical_finding",
            target_id=c.finding_id,
            details={"contestation": label(c.number), **c.change},
        )
    _log(db, access, ctx, "decide", c, change=c.change)
    db.commit()
    return _detail(db, access, c)
