"""Client document / clarification / evidence requests (Sprint 07).

Workflow (:data:`REQUEST_TRANSITIONS`):

    OPEN ──client answers──▶ CLIENT_RESPONDED ──auditor──▶ UNDER_REVIEW ──▶ ACCEPTED
      │                          ▲  (more files)                   └────▶ REJECTED ─┐
      └──due date passed──▶ EXPIRED ──auditor reopens──▶ OPEN                       │
                                ▲──────────────── due date passed ◀────────────────┘
                                                  (client may answer again)

* The auditor side (``request:manage``) creates, reviews and decides; the client side
  (``request:respond``) answers and uploads. Neither side can do the other's step.
* ACCEPTED needs a CLEAN file (document / evidence) or a written answer
  (clarification). Accepting or rejecting evidence never changes a risk score, a
  finding, a vulnerability status or the audit's verdict.
* Every change is appended to ``document_request_events``.
"""

from __future__ import annotations

import uuid
from datetime import date
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus, NotificationKind, TeamRole
from app.core.operations import (
    REQUEST_ANSWERABLE,
    REQUEST_TRANSITIONS,
    FileOwnerKind,
    RequestKind,
    RequestStatus,
)
from app.core.rbac import Permission
from app.db.base import utcnow
from app.models import (
    Audit,
    DocumentRequest,
    DocumentRequestEvent,
    OperationFile,
    User,
    VulnerabilityMatch,
)
from app.services import notifications
from app.services.operations.common import check_version, client_member, err, lock_idempotency


def _event(
    db: Session,
    req: DocumentRequest,
    action: str,
    actor: uuid.UUID | None,
    side: str,
    *,
    from_status: RequestStatus | None = None,
    to_status: RequestStatus | None = None,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        DocumentRequestEvent(
            request_id=req.id,
            action=action,
            actor_user_id=actor,
            actor_side=side,
            from_status=from_status.value if from_status else None,
            to_status=to_status.value if to_status else None,
            note=note,
            details=details or {},
        )
    )


def _move(
    db: Session,
    req: DocumentRequest,
    target: RequestStatus,
    actor: uuid.UUID | None,
    side: str,
    *,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    current = req.status
    if target not in REQUEST_TRANSITIONS[current]:
        raise err("request.invalid_transition", current=current.value, target=target.value)
    req.status = target
    req.version += 1
    _event(
        db,
        req,
        "status",
        actor,
        side,
        from_status=current,
        to_status=target,
        note=note,
        details=details,
    )


def label(req: DocumentRequest) -> str:
    return f"REQ-{req.number:03d}"


def respondents(db: Session, audit: Audit, req: DocumentRequest) -> list[User]:
    if req.assignee_user_id and (
        u := client_member(db, audit.client_organization_id, req.assignee_user_id)
    ):
        return [u]
    return notifications.org_users_with(
        db, audit.client_organization_id, Permission.REQUEST_RESPOND
    )


def _team(db: Session, audit: Audit, req: DocumentRequest) -> list[User]:
    users = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
    if req.created_by_user_id and (creator := db.get(User, req.created_by_user_id)):
        users.append(creator)
    return users


def _params(audit: Audit, req: DocumentRequest) -> dict[str, str]:
    return {
        "reference": audit.reference,
        "request": label(req),
        "title": req.title,
        "due": req.due_date.isoformat(),
    }


def _link(audit: Audit) -> str:
    return f"/app/audits/{audit.id}/operations?tab=requests"


def create(
    db: Session,
    audit: Audit,
    actor: uuid.UUID,
    *,
    kind: RequestKind,
    title: str,
    description: str | None,
    due_date: date,
    assignee_user_id: uuid.UUID | None,
    match_id: uuid.UUID | None,
    idempotency_key: str | None,
) -> tuple[DocumentRequest, bool]:
    if idempotency_key:
        lock_idempotency(db, audit.id, actor, idempotency_key)
        existing = db.scalar(
            select(DocumentRequest).where(
                DocumentRequest.audit_id == audit.id,
                DocumentRequest.created_by_user_id == actor,
                DocumentRequest.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing, False
    if due_date < date.today():
        raise err("request.due_in_past", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if (
        assignee_user_id is not None
        and client_member(db, audit.client_organization_id, assignee_user_id) is None
    ):
        raise err("request.invalid_assignee", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if match_id is not None:
        match = db.get(VulnerabilityMatch, match_id)
        if match is None or match.audit_id != audit.id:
            raise err("request.invalid_link", status.HTTP_422_UNPROCESSABLE_CONTENT)
    # Numbering per audit, serialised by a transaction lock on the audit.
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"req:{audit.id}", 0))))
    number = (
        db.scalar(
            select(func.max(DocumentRequest.number)).where(DocumentRequest.audit_id == audit.id)
        )
        or 0
    ) + 1
    req = DocumentRequest(
        audit_id=audit.id,
        client_organization_id=audit.client_organization_id,
        number=number,
        kind=kind,
        title=title,
        description=description,
        due_date=due_date,
        status=RequestStatus.OPEN,
        assignee_user_id=assignee_user_id,
        match_id=match_id,
        version=1,
        idempotency_key=idempotency_key,
        created_by_user_id=actor,
    )
    db.add(req)
    db.flush()
    _event(
        db,
        req,
        "create",
        actor,
        "provider",
        to_status=RequestStatus.OPEN,
        details={"kind": kind.value, "due_date": due_date.isoformat()},
    )
    notifications.notify(
        db,
        respondents(db, audit, req),
        NotificationKind.DOCUMENT_REQUESTED,
        dedupe_key=f"document_requested:{req.id}",
        audit_id=audit.id,
        params=_params(audit, req),
        link=_link(audit),
        actor_id=actor,
    )
    return req, True


def _require_answerable(req: DocumentRequest) -> None:
    if req.status not in REQUEST_ANSWERABLE:
        raise err("request.not_answerable", status=req.status.value)


def respond(
    db: Session,
    audit: Audit,
    req: DocumentRequest,
    actor: uuid.UUID,
    *,
    text: str | None,
    file: OperationFile | None,
    expected_version: int | None,
) -> DocumentRequest:
    """A client answer: written text and / or an uploaded file."""
    check_version(req.version, expected_version)
    _require_answerable(req)
    details: dict[str, Any] = {}
    if text:
        req.response_text = text
        details["text_length"] = len(text)
    if file is not None:
        details.update(
            {
                "file_id": str(file.id),
                "filename": file.filename,
                "version": file.version,
                "sha256": file.sha256,
            }
        )
    req.responded_at = utcnow()
    req.responded_by_user_id = actor
    _move(db, req, RequestStatus.CLIENT_RESPONDED, actor, "client", details=details)
    db.flush()
    notifications.notify(
        db,
        _team(db, audit, req),
        NotificationKind.DOCUMENT_RECEIVED,
        dedupe_key=f"document_received:{req.id}:{req.version}",
        audit_id=audit.id,
        params=_params(audit, req),
        link=_link(audit),
        actor_id=actor,
    )
    return req


def start_review(
    db: Session, req: DocumentRequest, actor: uuid.UUID, expected_version: int | None
) -> DocumentRequest:
    check_version(req.version, expected_version)
    _move(db, req, RequestStatus.UNDER_REVIEW, actor, "provider")
    db.flush()
    return req


def _clean_files(db: Session, req: DocumentRequest) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(OperationFile)
            .where(
                OperationFile.owner_kind == FileOwnerKind.DOCUMENT_REQUEST,
                OperationFile.owner_id == req.id,
                OperationFile.scan_status == DocumentScanStatus.CLEAN,
            )
        )
        or 0
    )


def decide(
    db: Session,
    audit: Audit,
    req: DocumentRequest,
    actor: uuid.UUID,
    *,
    accept: bool,
    note: str | None,
    expected_version: int | None,
) -> DocumentRequest:
    check_version(req.version, expected_version)
    note = (note or "").strip() or None
    if req.status != RequestStatus.UNDER_REVIEW:
        raise err(
            "request.invalid_transition",
            current=req.status.value,
            target=(RequestStatus.ACCEPTED if accept else RequestStatus.REJECTED).value,
        )
    if accept:
        if req.kind == RequestKind.CLARIFICATION:
            if not req.response_text:
                raise err("request.answer_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
        elif _clean_files(db, req) == 0:
            raise err("request.clean_file_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    elif not note:
        raise err("request.reason_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    req.decision_note = note
    req.decided_at = utcnow()
    req.decided_by_user_id = actor
    _move(
        db,
        req,
        RequestStatus.ACCEPTED if accept else RequestStatus.REJECTED,
        actor,
        "provider",
        note=note,
    )
    db.flush()
    if not accept:
        notifications.notify(
            db,
            respondents(db, audit, req),
            NotificationKind.EVIDENCE_REJECTED,
            dedupe_key=f"evidence_rejected:{req.id}:{req.version}",
            audit_id=audit.id,
            params=_params(audit, req),
            link=_link(audit),
            actor_id=actor,
        )
    return req


def hand_over(db: Session, req: DocumentRequest, to: uuid.UUID | None, actor: uuid.UUID) -> None:
    """The assignee left (Sprint 19): the item goes to a colleague, or to nobody."""
    details = {"from": str(req.assignee_user_id), "to": str(to) if to else None}
    req.assignee_user_id = to
    req.version += 1
    _event(db, req, "handover", actor, "client", details=details)
    db.flush()


def reopen(
    db: Session,
    audit: Audit,
    req: DocumentRequest,
    actor: uuid.UUID,
    *,
    due_date: date,
    note: str | None,
    expected_version: int | None,
) -> DocumentRequest:
    check_version(req.version, expected_version)
    if due_date < date.today():
        raise err("request.due_in_past", status.HTTP_422_UNPROCESSABLE_CONTENT)
    old = req.due_date
    req.due_date = due_date
    req.due_notified_on = None
    _move(
        db,
        req,
        RequestStatus.OPEN,
        actor,
        "provider",
        note=(note or "").strip() or None,
        details={"due_date": {"from": old.isoformat(), "to": due_date.isoformat()}},
    )
    db.flush()
    notifications.notify(
        db,
        respondents(db, audit, req),
        NotificationKind.DOCUMENT_REQUESTED,
        dedupe_key=f"document_requested:{req.id}:{req.version}",
        audit_id=audit.id,
        params=_params(audit, req),
        link=_link(audit),
        actor_id=actor,
    )
    return req


def expire(db: Session, req: DocumentRequest) -> bool:
    """Called by the daily maintenance when the due date has passed."""
    if RequestStatus.EXPIRED not in REQUEST_TRANSITIONS[req.status]:
        return False
    _move(db, req, RequestStatus.EXPIRED, None, "system", note="due date passed")
    return True


def history(db: Session, request_id: uuid.UUID) -> list[DocumentRequestEvent]:
    return list(
        db.scalars(
            select(DocumentRequestEvent)
            .where(DocumentRequestEvent.request_id == request_id)
            .order_by(DocumentRequestEvent.created_at, DocumentRequestEvent.id)
        )
    )
