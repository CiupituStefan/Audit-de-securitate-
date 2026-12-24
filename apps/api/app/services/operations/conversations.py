"""Contextual communication (Sprint 07).

A conversation belongs to one audit and one subject of that audit (the audit itself, a
finding, a vulnerability match, a document request, a remediation, a report or a task).
Only the audit's two organisations take part: there is no public chat and no
messaging between other tenants.

* Internal conversations are provider-only; findings and tasks are always internal.
  Client users never see an internal conversation (404).
* Messages are immutable (append-only table + trigger); corrections are new messages.
* Attachments go through the operation-files pipeline (antivirus, type, SHA-256) and
  only CLEAN files of the same conversation, uploaded by the author, can be attached.
* Read and acknowledged receipts are inserted once per user and kind.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus, NotificationKind
from app.core.operations import (
    MAX_MESSAGE_LENGTH,
    PROVIDER_ONLY_SUBJECTS,
    ConversationSubject,
    FileOwnerKind,
    ReceiptKind,
)
from app.core.rbac import Permission
from app.core.reports import VersionStatus
from app.core.vuln import CLIENT_VISIBLE
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditTask,
    Conversation,
    DocumentRequest,
    Message,
    MessageReceipt,
    OperationFile,
    Remediation,
    Report,
    ReportVersion,
    TechnicalFinding,
    User,
    Vulnerability,
    VulnerabilityMatch,
)
from app.services import notifications
from app.services.operations import team as team_ops
from app.services.operations.common import err, lock_idempotency


def subject_belongs(
    db: Session, audit: Audit, subject: ConversationSubject, subject_id: uuid.UUID
) -> bool:
    """The subject exists and belongs to this audit (no cross-audit / cross-tenant)."""
    if subject == ConversationSubject.AUDIT:
        return subject_id == audit.id
    model: Any = {
        ConversationSubject.FINDING: TechnicalFinding,
        ConversationSubject.VULNERABILITY: VulnerabilityMatch,
        ConversationSubject.DOCUMENT_REQUEST: DocumentRequest,
        ConversationSubject.REPORT: Report,
        ConversationSubject.TASK: AuditTask,
    }.get(subject)
    if model is not None:
        row = db.get(model, subject_id)
        return row is not None and row.audit_id == audit.id
    if subject == ConversationSubject.REMEDIATION:
        rem = db.get(Remediation, subject_id)
        if rem is None:
            return False
        match = db.get(VulnerabilityMatch, rem.match_id)
        return match is not None and match.audit_id == audit.id
    return False


def client_may_see_subject(
    db: Session, subject: ConversationSubject, subject_id: uuid.UUID
) -> bool:
    if subject in PROVIDER_ONLY_SUBJECTS:
        return False
    if subject == ConversationSubject.REPORT:
        # Clients see reports only once a version is published.
        return (
            db.scalar(
                select(ReportVersion.id).where(
                    ReportVersion.report_id == subject_id,
                    ReportVersion.status == VersionStatus.PUBLISHED,
                )
            )
            is not None
        )
    if subject == ConversationSubject.TASK:
        task = db.get(AuditTask, subject_id)
        return task is not None and task.client_visible
    if subject in (ConversationSubject.VULNERABILITY, ConversationSubject.REMEDIATION):
        # Only matches a human auditor confirmed are visible to the client.
        match_id = subject_id
        if subject == ConversationSubject.REMEDIATION:
            rem = db.get(Remediation, subject_id)
            if rem is None:
                return False
            match_id = rem.match_id
        match = db.get(VulnerabilityMatch, match_id)
        return match is not None and match.status in CLIENT_VISIBLE
    return True


def subject_options(
    db: Session, audit: Audit, subject: ConversationSubject, side: str
) -> list[tuple[uuid.UUID, str]]:
    """Subjects of this audit a conversation can be opened on, as (id, label), with the
    same visibility rules as ``open_conversation`` (most recent first, at most 200)."""
    if side == "client" and subject in PROVIDER_ONLY_SUBJECTS:
        return []
    out: list[tuple[uuid.UUID, str]] = []
    if subject == ConversationSubject.AUDIT:
        return [(audit.id, audit.title)]
    if subject == ConversationSubject.FINDING:
        for f in db.scalars(
            select(TechnicalFinding)
            .where(TechnicalFinding.audit_id == audit.id)
            .order_by(TechnicalFinding.last_seen_at.desc())
            .limit(200)
        ):
            out.append((f.id, f"{f.severity} · {f.external_title or f.rule_id} · {f.target}"))
    elif subject in (ConversationSubject.VULNERABILITY, ConversationSubject.REMEDIATION):
        stmt = (
            select(VulnerabilityMatch, Vulnerability.cve_id)
            .join(Vulnerability, Vulnerability.id == VulnerabilityMatch.vulnerability_id)
            .where(VulnerabilityMatch.audit_id == audit.id)
        )
        if side == "client":
            stmt = stmt.where(VulnerabilityMatch.status.in_(CLIENT_VISIBLE))
        if subject == ConversationSubject.REMEDIATION:
            rows = db.execute(
                stmt.add_columns(Remediation.id)
                .join(Remediation, Remediation.match_id == VulnerabilityMatch.id)
                .order_by(VulnerabilityMatch.matched_at.desc())
                .limit(200)
            ).all()
            out = [(rid, f"{cve} · {m.product} {m.version}") for m, cve, rid in rows]
        else:
            rows2 = db.execute(stmt.order_by(VulnerabilityMatch.matched_at.desc()).limit(200)).all()
            out = [(m.id, f"{cve} · {m.product} {m.version}") for m, cve in rows2]
    elif subject == ConversationSubject.DOCUMENT_REQUEST:
        for r in db.scalars(
            select(DocumentRequest)
            .where(DocumentRequest.audit_id == audit.id)
            .order_by(DocumentRequest.number.desc())
            .limit(200)
        ):
            out.append((r.id, f"REQ-{r.number:03d} · {r.title}"))
    elif subject == ConversationSubject.TASK:
        for t in db.scalars(
            select(AuditTask)
            .where(AuditTask.audit_id == audit.id)
            .order_by(AuditTask.created_at.desc())
            .limit(200)
        ):
            out.append((t.id, t.title))
    elif subject == ConversationSubject.REPORT:
        stmt3 = select(Report).where(Report.audit_id == audit.id)
        if side == "client":
            published = select(ReportVersion.report_id).where(
                ReportVersion.status == VersionStatus.PUBLISHED
            )
            stmt3 = stmt3.where(Report.id.in_(published))
        for rep in db.scalars(stmt3.order_by(Report.created_at.desc()).limit(200)):
            out.append((rep.id, f"{rep.kind} · {rep.created_at:%Y-%m-%d}"))
    return out


def open_conversation(
    db: Session,
    audit: Audit,
    actor: uuid.UUID,
    side: str,
    *,
    subject: ConversationSubject,
    subject_id: uuid.UUID,
    title: str,
    internal: bool,
) -> tuple[Conversation, bool]:
    if subject in PROVIDER_ONLY_SUBJECTS:
        internal = True
    if side != "provider" and internal:
        raise err("auth.forbidden", status.HTTP_403_FORBIDDEN)
    if not subject_belongs(db, audit, subject, subject_id):
        raise err("conversation.invalid_subject", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if side == "client" and not client_may_see_subject(db, subject, subject_id):
        raise err("conversation.invalid_subject", status.HTTP_422_UNPROCESSABLE_CONTENT)
    inserted = db.scalar(
        insert(Conversation)
        .values(
            id=uuid.uuid4(),
            audit_id=audit.id,
            client_organization_id=audit.client_organization_id,
            subject_type=subject,
            subject_id=subject_id,
            title=title,
            internal=internal,
            created_by_user_id=actor,
        )
        .on_conflict_do_nothing(constraint="uq_conversations_subject")
        .returning(Conversation.id)
    )
    row = db.scalar(
        select(Conversation).where(
            Conversation.audit_id == audit.id,
            Conversation.subject_type == subject,
            Conversation.subject_id == subject_id,
            Conversation.internal.is_(internal),
        )
    )
    assert row is not None
    return row, inserted is not None


def visible(conv: Conversation, side: str) -> bool:
    return side in ("provider", "platform") or not conv.internal


def _recipients(db: Session, audit: Audit, conv: Conversation) -> list[User]:
    users = [m.user for m in team_ops.active_members(db, audit.id)]
    if not conv.internal:
        users += notifications.org_users_with(
            db, audit.client_organization_id, Permission.MESSAGE_POST
        )
    return users


def post_message(
    db: Session,
    audit: Audit,
    conv: Conversation,
    author: uuid.UUID,
    side: str,
    *,
    body: str,
    attachment_ids: list[uuid.UUID],
    requires_ack: bool,
    idempotency_key: str | None,
) -> tuple[Message, bool]:
    if idempotency_key:
        lock_idempotency(db, conv.id, author, idempotency_key)
        existing = db.scalar(
            select(Message).where(
                Message.conversation_id == conv.id,
                Message.author_user_id == author,
                Message.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing, False
    body = body.strip()
    if not body or len(body) > MAX_MESSAGE_LENGTH:
        raise err("conversation.invalid_body", status.HTTP_422_UNPROCESSABLE_CONTENT)
    files: list[OperationFile] = []
    for fid in dict.fromkeys(attachment_ids):
        f = db.get(OperationFile, fid, with_for_update=True)
        if (
            f is None
            or f.owner_kind != FileOwnerKind.CONVERSATION
            or f.owner_id != conv.id
            or f.uploaded_by_user_id != author
            or f.attached_message_id is not None
        ):
            raise err("conversation.invalid_attachment", status.HTTP_422_UNPROCESSABLE_CONTENT)
        if f.scan_status != DocumentScanStatus.CLEAN:
            raise err("document.scan_pending")
        files.append(f)
    msg = Message(
        conversation_id=conv.id,
        audit_id=audit.id,
        author_user_id=author,
        author_side=side,
        body=body,
        attachment_ids=[str(f.id) for f in files],
        requires_ack=requires_ack,
        idempotency_key=idempotency_key,
    )
    db.add(msg)
    db.flush()
    for f in files:
        f.attached_message_id = msg.id
    conv.last_message_at = msg.created_at or utcnow()
    db.flush()
    notifications.notify(
        db,
        _recipients(db, audit, conv),
        NotificationKind.MESSAGE_RECEIVED,
        dedupe_key=f"message_received:{msg.id}",
        audit_id=audit.id,
        params={"reference": audit.reference, "title": conv.title},
        link=f"/app/audits/{audit.id}/operations?tab=messages&conversation={conv.id}",
        actor_id=author,
    )
    return msg, True


def receipt(db: Session, message: Message, user_id: uuid.UUID, kind: ReceiptKind) -> None:
    kinds = [kind] if kind == ReceiptKind.READ else [ReceiptKind.READ, kind]
    for k in kinds:
        db.execute(
            insert(MessageReceipt)
            .values(id=uuid.uuid4(), message_id=message.id, user_id=user_id, kind=k)
            .on_conflict_do_nothing(constraint="uq_message_receipts")
        )


def receipts(db: Session, message_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[MessageReceipt]]:
    out: dict[uuid.UUID, list[MessageReceipt]] = {m: [] for m in message_ids}
    if not message_ids:
        return out
    for r in db.scalars(select(MessageReceipt).where(MessageReceipt.message_id.in_(message_ids))):
        out[r.message_id].append(r)
    return out


def unread_count(db: Session, conv: Conversation, user_id: uuid.UUID) -> int:
    read = select(MessageReceipt.message_id).where(
        MessageReceipt.user_id == user_id, MessageReceipt.kind == ReceiptKind.READ
    )
    return (
        db.scalar(
            select(func.count())
            .select_from(Message)
            .where(
                Message.conversation_id == conv.id,
                Message.author_user_id != user_id,
                Message.id.not_in(read),
            )
        )
        or 0
    )
