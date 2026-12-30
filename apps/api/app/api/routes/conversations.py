"""Contextual conversations API (Sprint 07). Only the two organisations of the audit
take part; internal conversations are provider-only; messages are immutable."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, File, Form, Query, Request, Response, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import DownloadLimit, UploadLimit, WriteLimit
from app.api.routes.operations import _files_out, file_response
from app.core.errors import not_found
from app.core.operations import ConversationSubject, FileOwnerKind
from app.core.rbac import Permission
from app.models import Conversation, Message, OperationFile
from app.schemas.audits import Page
from app.schemas.operations import (
    ConversationOpen,
    ConversationOut,
    MessageCreate,
    MessageOut,
    OperationFileOut,
    ReceiptCreate,
    ReceiptOut,
    SubjectOption,
)
from app.services import audits as svc
from app.services.engagement_access import AuditAccess, load_audit_access
from app.services.operations import conversations as conv_ops
from app.services.operations import files as op_files
from app.services.operations.common import idempotency_key

router = APIRouter(
    prefix="/audits/{audit_id}/conversations", tags=["conversations"], dependencies=[WriteLimit]
)


def _conv(db: Session, access: AuditAccess, conversation_id: uuid.UUID) -> Conversation:
    c = db.get(Conversation, conversation_id)
    if (
        c is None
        or c.audit_id != access.audit.id
        or c.client_organization_id != access.audit.client_organization_id
        or not conv_ops.visible(c, access.side)
    ):
        raise not_found()
    if access.side == "client" and not conv_ops.client_may_see_subject(
        db, c.subject_type, c.subject_id
    ):
        raise not_found()
    return c


def _conv_out(db: Session, rows: list[Conversation], user_id: uuid.UUID) -> list[ConversationOut]:
    return [
        ConversationOut(
            id=c.id,
            audit_id=c.audit_id,
            subject_type=c.subject_type,
            subject_id=c.subject_id,
            title=c.title,
            internal=c.internal,
            created_at=c.created_at,
            last_message_at=c.last_message_at,
            unread=conv_ops.unread_count(db, c, user_id),
        )
        for c in rows
    ]


def _messages_out(db: Session, rows: list[Message]) -> list[MessageOut]:
    receipts = conv_ops.receipts(db, [m.id for m in rows])
    file_ids = [uuid.UUID(f) for m in rows for f in (m.attachment_ids or [])]
    files = {
        f.id: f
        for f in (
            db.scalars(select(OperationFile).where(OperationFile.id.in_(file_ids)))
            if file_ids
            else []
        )
    }
    refs = svc.user_refs(
        db,
        [m.author_user_id for m in rows] + [r.user_id for lst in receipts.values() for r in lst],
    )
    out = []
    for m in rows:
        attached = [files[uuid.UUID(f)] for f in m.attachment_ids or [] if uuid.UUID(f) in files]
        out.append(
            MessageOut(
                id=m.id,
                author=refs.get(m.author_user_id) if m.author_user_id else None,
                author_side=m.author_side,
                body=m.body,
                attachments=_files_out(db, attached),
                requires_ack=m.requires_ack,
                created_at=m.created_at,
                receipts=[
                    ReceiptOut(
                        user=refs.get(r.user_id) if r.user_id else None,
                        kind=r.kind,
                        created_at=r.created_at,
                    )
                    for r in receipts[m.id]
                ],
            )
        )
    return out


@router.get("", response_model=list[ConversationOut])
def list_conversations(
    audit_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    subject_type: ConversationSubject | None = None,
    subject_id: uuid.UUID | None = None,
) -> list[ConversationOut]:
    access = load_audit_access(db, auth, audit_id)
    stmt = select(Conversation).where(
        Conversation.audit_id == access.audit.id,
        Conversation.client_organization_id == access.audit.client_organization_id,
    )
    if access.side == "client":
        stmt = stmt.where(Conversation.internal.is_(False))
    if subject_type:
        stmt = stmt.where(Conversation.subject_type == subject_type)
    if subject_id:
        stmt = stmt.where(Conversation.subject_id == subject_id)
    rows = list(
        db.scalars(
            stmt.order_by(
                Conversation.last_message_at.desc().nulls_last(), Conversation.created_at.desc()
            ).limit(200)
        )
    )
    if access.side == "client":
        rows = [
            c for c in rows if conv_ops.client_may_see_subject(db, c.subject_type, c.subject_id)
        ]
    return _conv_out(db, rows, auth.user.id)


@router.get("/subjects", response_model=list[SubjectOption])
def conversation_subjects(
    audit_id: uuid.UUID, auth: CurrentAuth, db: DB, subject_type: ConversationSubject
) -> list[SubjectOption]:
    """What a conversation can be opened on, for the subject picker: only subjects of
    this audit that the caller may see."""
    access = load_audit_access(db, auth, audit_id)
    return [
        SubjectOption(id=i, label=label)
        for i, label in conv_ops.subject_options(db, access.audit, subject_type, access.side)
    ]


@router.post("", response_model=ConversationOut)
def open_conversation(
    audit_id: uuid.UUID,
    body: ConversationOpen,
    response: Response,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> ConversationOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.MESSAGE_POST, db, ctx)
    svc.ensure_not_terminal(access.audit)
    conv, created = conv_ops.open_conversation(
        db,
        access.audit,
        auth.user.id,
        access.side,
        subject=body.subject_type,
        subject_id=body.subject_id,
        title=body.title,
        internal=body.internal,
    )
    if created:
        svc.log_audit_event(
            db,
            access,
            "conversation.open",
            ctx,
            target_type="conversation",
            target_id=conv.id,
            details={"subject_type": conv.subject_type.value, "internal": conv.internal},
        )
        response.status_code = status.HTTP_201_CREATED
    db.commit()
    return _conv_out(db, [conv], auth.user.id)[0]


@router.get("/{conversation_id}/messages", response_model=Page[MessageOut])
def list_messages(
    audit_id: uuid.UUID,
    conversation_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 50,
) -> Page[MessageOut]:
    access = load_audit_access(db, auth, audit_id)
    conv = _conv(db, access, conversation_id)
    stmt = select(Message).where(Message.conversation_id == conv.id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(Message.created_at, Message.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return Page[MessageOut](
        items=_messages_out(db, rows), total=total, page=page, page_size=page_size
    )


@router.post(
    "/{conversation_id}/messages", response_model=MessageOut, status_code=status.HTTP_201_CREATED
)
def post_message(
    audit_id: uuid.UUID,
    conversation_id: uuid.UUID,
    body: MessageCreate,
    request: Request,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> MessageOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.MESSAGE_POST, db, ctx)
    svc.ensure_not_terminal(access.audit)
    conv = _conv(db, access, conversation_id)
    msg, created = conv_ops.post_message(
        db,
        access.audit,
        conv,
        auth.user.id,
        access.side,
        body=body.body,
        attachment_ids=body.attachment_ids,
        requires_ack=body.requires_ack,
        idempotency_key=idempotency_key(request),
    )
    if created:
        svc.log_audit_event(
            db,
            access,
            "conversation.message",
            ctx,
            target_type="message",
            target_id=msg.id,
            details={
                "conversation_id": str(conv.id),
                "attachments": len(msg.attachment_ids or []),
                "length": len(msg.body),
            },
        )
        db.commit()
    return _messages_out(db, [msg])[0]


@router.post(
    "/{conversation_id}/attachments",
    response_model=OperationFileOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
async def upload_attachment(
    audit_id: uuid.UUID,
    conversation_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    file: UploadFile = File(...),
    description: Annotated[str | None, Form(max_length=2000)] = None,
) -> OperationFileOut:
    """Upload first (validated, quarantined, scanned), then reference the file in a
    message once it is CLEAN."""
    from app.services.uploads import read_validated_upload

    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.MESSAGE_POST, db, ctx)
    svc.ensure_not_terminal(access.audit)
    conv = _conv(db, access, conversation_id)
    upload = await read_validated_upload(file)
    row = op_files.store_in_quarantine(
        db,
        access.audit,
        FileOwnerKind.CONVERSATION,
        conv.id,
        upload,
        auth.user.id,
        access.side,
        description=description,
        declared_type=file.content_type,
        request_id=ctx.request_id,
    )
    svc.log_audit_event(
        db,
        access,
        "conversation.upload",
        ctx,
        target_type="operation_file",
        target_id=row.id,
        details={
            "conversation_id": str(conv.id),
            "filename": row.filename,
            "sha256": row.sha256,
            "size_bytes": row.size_bytes,
        },
    )
    db.commit()
    op_files.schedule_scan(db, row.id, ctx)
    db.commit()
    db.refresh(row)
    return _files_out(db, [row])[0]


@router.get("/{conversation_id}/attachments/{file_id}/download", dependencies=[DownloadLimit])
def download_attachment(
    audit_id: uuid.UUID,
    conversation_id: uuid.UUID,
    file_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Response:
    access = load_audit_access(db, auth, audit_id)
    conv = _conv(db, access, conversation_id)
    row = db.get(OperationFile, file_id)
    if (
        row is None
        or row.owner_kind != FileOwnerKind.CONVERSATION
        or row.owner_id != conv.id
        or (row.attached_message_id is None and row.uploaded_by_user_id != auth.user.id)
    ):
        raise not_found()
    return file_response(
        db, access, ctx, row, "conversation.download", client_may_see=not conv.internal
    )


@router.post(
    "/{conversation_id}/messages/{message_id}/receipts", status_code=status.HTTP_204_NO_CONTENT
)
def add_receipt(
    audit_id: uuid.UUID,
    conversation_id: uuid.UUID,
    message_id: uuid.UUID,
    body: ReceiptCreate,
    auth: CurrentAuth,
    db: DB,
) -> Response:
    """Read / acknowledged. Allowed to anyone who can see the conversation (the
    read-only platform administrator excepted: receipts are participants' records)."""
    access = load_audit_access(db, auth, audit_id)
    conv = _conv(db, access, conversation_id)
    if access.side == "platform":
        raise not_found()
    msg = db.get(Message, message_id)
    if msg is None or msg.conversation_id != conv.id:
        raise not_found()
    conv_ops.receipt(db, msg, auth.user.id, body.kind)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
