"""Audit tasks (Sprint 07).

* Created, assigned, edited and cancelled by holders of ``task:manage`` (lead
  auditor); assignees with ``task:work`` move *their own* tasks through the workflow.
* Status changes follow :data:`TASK_TRANSITIONS`; BLOCKED / CANCELLED need a reason.
  A task waiting for review is closed (DONE) by a manager other than its assignee.
* Every change is appended to ``audit_task_events``. Optimistic concurrency (``version``)
  refuses stale edits instead of overwriting them.
* A task is operational only: closing it never confirms, closes or validates a finding,
  a vulnerability or a report. Nothing here writes to those tables.
"""

from __future__ import annotations

import uuid
from datetime import date
from typing import Any

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.operations import (
    TASK_NOTE_REQUIRED,
    TASK_TERMINAL,
    TASK_TRANSITIONS,
    TaskPriority,
    TaskStatus,
)
from app.db.base import utcnow
from app.models import Audit, AuditTask, AuditTaskEvent, DocumentRequest, TechnicalEvidence, User
from app.services import notifications
from app.services.operations import team as team_ops
from app.services.operations.common import check_version, err, lock_idempotency


def _event(
    db: Session,
    task: AuditTask,
    action: str,
    actor: uuid.UUID | None,
    *,
    from_status: TaskStatus | None = None,
    to_status: TaskStatus | None = None,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditTaskEvent(
            task_id=task.id,
            action=action,
            actor_user_id=actor,
            actor_side="provider",
            from_status=from_status.value if from_status else None,
            to_status=to_status.value if to_status else None,
            note=note,
            details=details or {},
        )
    )


def _check_assignee(db: Session, audit: Audit, user_id: uuid.UUID | None) -> User | None:
    if user_id is None:
        return None
    if not team_ops.is_working_member(db, audit.id, user_id):
        raise err("task.invalid_assignee", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return db.get(User, user_id)


def _check_links(
    db: Session, audit: Audit, evidence_id: uuid.UUID | None, request_id: uuid.UUID | None
) -> None:
    if evidence_id is not None:
        ev = db.get(TechnicalEvidence, evidence_id)
        if ev is None or ev.audit_id != audit.id:
            raise err("task.invalid_link", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if request_id is not None:
        req = db.get(DocumentRequest, request_id)
        if req is None or req.audit_id != audit.id:
            raise err("task.invalid_link", status.HTTP_422_UNPROCESSABLE_CONTENT)


def _notify_assignee(
    db: Session, audit: Audit, task: AuditTask, user: User | None, actor: uuid.UUID
) -> None:
    if user is None:
        return
    notifications.notify(
        db,
        [user],
        NotificationKind.TASK_ASSIGNED,
        dedupe_key=f"task_assigned:{task.id}:{user.id}:{task.version}",
        audit_id=audit.id,
        params={"reference": audit.reference, "title": task.title},
        link=f"/app/audits/{audit.id}/operations?tab=tasks",
        actor_id=actor,
    )


def create(
    db: Session,
    audit: Audit,
    actor: uuid.UUID,
    *,
    title: str,
    description: str | None,
    assignee_user_id: uuid.UUID | None,
    priority: TaskPriority,
    due_date: date | None,
    client_visible: bool,
    technical_evidence_id: uuid.UUID | None,
    document_request_id: uuid.UUID | None,
    idempotency_key: str | None,
) -> tuple[AuditTask, bool]:
    if idempotency_key:
        lock_idempotency(db, audit.id, actor, idempotency_key)
        existing = db.scalar(
            select(AuditTask).where(
                AuditTask.audit_id == audit.id,
                AuditTask.created_by_user_id == actor,
                AuditTask.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing, False
    user = _check_assignee(db, audit, assignee_user_id)
    _check_links(db, audit, technical_evidence_id, document_request_id)
    task = AuditTask(
        audit_id=audit.id,
        client_organization_id=audit.client_organization_id,
        title=title,
        description=description,
        assignee_user_id=user.id if user else None,
        priority=priority,
        due_date=due_date,
        status=TaskStatus.TODO,
        client_visible=client_visible,
        technical_evidence_id=technical_evidence_id,
        document_request_id=document_request_id,
        version=1,
        idempotency_key=idempotency_key,
        created_by_user_id=actor,
    )
    db.add(task)
    db.flush()
    _event(
        db,
        task,
        "create",
        actor,
        to_status=TaskStatus.TODO,
        details={
            "assignee": str(task.assignee_user_id) if task.assignee_user_id else None,
            "priority": priority.value,
            "due_date": due_date.isoformat() if due_date else None,
        },
    )
    _notify_assignee(db, audit, task, user, actor)
    return task, True


def update(
    db: Session,
    audit: Audit,
    task: AuditTask,
    actor: uuid.UUID,
    *,
    fields: dict[str, Any],
    expected_version: int | None,
) -> AuditTask:
    check_version(task.version, expected_version)
    if task.status in TASK_TERMINAL:
        raise err("task.closed")
    changes: dict[str, Any] = {}
    new_assignee: User | None = None
    if "assignee_user_id" in fields and fields["assignee_user_id"] != task.assignee_user_id:
        new_assignee = _check_assignee(db, audit, fields["assignee_user_id"])
    if "technical_evidence_id" in fields or "document_request_id" in fields:
        _check_links(
            db,
            audit,
            fields.get("technical_evidence_id", task.technical_evidence_id),
            fields.get("document_request_id", task.document_request_id),
        )
    for name, value in fields.items():
        old = getattr(task, name)
        if old != value:
            changes[name] = {
                "from": old.isoformat() if isinstance(old, date) else str(old) if old else None,
                "to": value.isoformat()
                if isinstance(value, date)
                else str(value)
                if value
                else None,
            }
            setattr(task, name, value)
    if not changes:
        return task
    task.version += 1
    if "due_date" in changes:
        task.due_notified_on = None
    _event(db, task, "update", actor, details=changes)
    db.flush()
    if new_assignee is not None:
        _notify_assignee(db, audit, task, new_assignee, actor)
    return task


def hand_over(db: Session, task: AuditTask, to: uuid.UUID | None, actor: uuid.UUID) -> None:
    """The assignee left (Sprint 19): the item goes to a colleague, or to nobody."""
    details = {
        "assignee_user_id": {
            "from": str(task.assignee_user_id),
            "to": str(to) if to else None,
        }
    }
    task.assignee_user_id = to
    task.version += 1
    _event(db, task, "handover", actor, details=details)
    db.flush()


def transition(
    db: Session,
    audit: Audit,
    task: AuditTask,
    actor: uuid.UUID,
    *,
    target: TaskStatus,
    note: str | None,
    expected_version: int | None,
    can_manage: bool,
) -> AuditTask:
    check_version(task.version, expected_version)
    current = task.status
    if target not in TASK_TRANSITIONS[current]:
        raise err("task.invalid_transition", current=current.value, target=target.value)
    is_assignee = task.assignee_user_id == actor
    if not can_manage:
        # task:work only: the actor's own task, never a cancellation.
        if not is_assignee or target == TaskStatus.CANCELLED:
            raise err("auth.forbidden", status.HTTP_403_FORBIDDEN)
        if current == TaskStatus.WAITING_REVIEW and target == TaskStatus.DONE:
            raise err("task.review_by_other", status.HTTP_403_FORBIDDEN)
    if current == TaskStatus.WAITING_REVIEW and target == TaskStatus.DONE and is_assignee:
        # The reviewer of a task is not its assignee.
        raise err("task.review_by_other", status.HTTP_403_FORBIDDEN)
    note = (note or "").strip() or None
    if target in TASK_NOTE_REQUIRED and not note:
        raise err("task.reason_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    task.status = target
    task.status_note = note
    task.version += 1
    if target == TaskStatus.DONE:
        task.completed_at = utcnow()
    _event(db, task, "status", actor, from_status=current, to_status=target, note=note)
    db.flush()
    return task


def history(db: Session, task_id: uuid.UUID) -> list[AuditTaskEvent]:
    return list(
        db.scalars(
            select(AuditTaskEvent)
            .where(AuditTaskEvent.task_id == task_id)
            .order_by(AuditTaskEvent.created_at, AuditTaskEvent.id)
        )
    )
