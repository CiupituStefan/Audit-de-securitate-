"""Questionnaires inside an audit (Sprint 08).

Workflow (:data:`QUESTIONNAIRE_TRANSITIONS`)::

    DRAFT ─send─▶ SENT ─first answer─▶ IN_PROGRESS ─client submits─▶ SUBMITTED
                                         ▲                               │ first review
                                         │ (edit, resubmit)              ▼
                                      RETURNED ◀──more information── UNDER_REVIEW ─▶ COMPLETED
    (any non-terminal status) ──provider cancels──▶ CANCELLED

* The provider side (``questionnaire:manage``, team-gated) creates, sends, reviews,
  returns, completes and cancels; the client side (``questionnaire:answer``) answers,
  uploads evidence and submits. Neither side can do the other's step.
* Answers are validated on the server against the question type and the conditions;
  an answer to a hidden question is refused, and an answer whose question becomes
  hidden is cleared (recorded in the history). Editing an answer clears its review.
* Every change, answers included, is appended to ``questionnaire_events``.
* Client answers inform the auditor; nothing here sets a compliance status, a risk
  score, a finding or the audit's verdict.
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus, NotificationKind, TeamRole
from app.core.operations import FileOwnerKind, RequestKind
from app.core.questionnaires import (
    CLIENT_EDITABLE,
    QUESTIONNAIRE_TRANSITIONS,
    REPORTABLE_Q,
    AnswerError,
    AnswerReview,
    QuestionnaireStatus,
    QuestionType,
    TemplateVersionStatus,
    is_answered,
    normalize_answer,
    visibility,
)
from app.core.rbac import Permission
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditQuestionnaire,
    OperationFile,
    QuestionnaireAnswer,
    QuestionnaireControlLink,
    QuestionnaireEvent,
    QuestionnaireTemplateVersion,
    User,
)
from app.services import notifications
from app.services.operations import requests as req_ops
from app.services.operations.common import check_version, client_member, err, lock_idempotency
from app.services.questionnaires import templates as tpl

MIN_NOTE = 5


def label(q: AuditQuestionnaire) -> str:
    return f"QST-{q.number:03d}"


def _event(
    db: Session,
    q: AuditQuestionnaire,
    action: str,
    actor: uuid.UUID | None,
    side: str,
    *,
    question_key: str | None = None,
    from_status: QuestionnaireStatus | None = None,
    to_status: QuestionnaireStatus | None = None,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        QuestionnaireEvent(
            questionnaire_id=q.id,
            question_key=question_key,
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
    q: AuditQuestionnaire,
    target: QuestionnaireStatus,
    actor: uuid.UUID | None,
    side: str,
    *,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    current = q.status
    if target not in QUESTIONNAIRE_TRANSITIONS[current]:
        raise err("questionnaire.invalid_transition", current=current.value, target=target.value)
    q.status = target
    q.version += 1
    _event(
        db,
        q,
        "status",
        actor,
        side,
        from_status=current,
        to_status=target,
        note=note,
        details=details,
    )


# --- recipients and links ----------------------------------------------------------------


def respondents(db: Session, audit: Audit, q: AuditQuestionnaire) -> list[User]:
    if q.assignee_user_id and (
        u := client_member(db, audit.client_organization_id, q.assignee_user_id)
    ):
        return [u]
    return notifications.org_users_with(
        db, audit.client_organization_id, Permission.QUESTIONNAIRE_ANSWER
    )


def _team(db: Session, audit: Audit, q: AuditQuestionnaire) -> list[User]:
    users = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
    if q.created_by_user_id and (creator := db.get(User, q.created_by_user_id)):
        users.append(creator)
    return users


def link(audit: Audit) -> str:
    return f"/app/audits/{audit.id}/operations?tab=questionnaires"


def _params(
    audit: Audit, q: AuditQuestionnaire, version: QuestionnaireTemplateVersion
) -> dict[str, str]:
    return {
        "reference": audit.reference,
        "questionnaire": label(q),
        "title": version.definition["title"]["ro"],
        "due": q.due_date.isoformat(),
    }


# --- state ---------------------------------------------------------------------------------


def version_of(db: Session, q: AuditQuestionnaire) -> QuestionnaireTemplateVersion:
    v = db.get(QuestionnaireTemplateVersion, q.template_version_id)
    assert v is not None
    return v


def answers_of(db: Session, q: AuditQuestionnaire) -> dict[str, QuestionnaireAnswer]:
    rows = db.scalars(
        select(QuestionnaireAnswer).where(
            QuestionnaireAnswer.questionnaire_id == q.id,
            QuestionnaireAnswer.client_organization_id == q.client_organization_id,
        )
    )
    return {a.question_key: a for a in rows}


def files_of(db: Session, answer_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[OperationFile]]:
    out: dict[uuid.UUID, list[OperationFile]] = {a: [] for a in answer_ids}
    if not answer_ids:
        return out
    for f in db.scalars(
        select(OperationFile)
        .where(
            OperationFile.owner_kind == FileOwnerKind.QUESTIONNAIRE_ANSWER,
            OperationFile.owner_id.in_(answer_ids),
        )
        .order_by(OperationFile.uploaded_at, OperationFile.version)
    ):
        out[f.owner_id].append(f)
    return out


def _usable(files: list[OperationFile]) -> list[OperationFile]:
    """Files that count as provided (not infected; the latest version per name)."""
    latest: dict[str, OperationFile] = {}
    for f in files:
        if f.scan_status == DocumentScanStatus.INFECTED:
            continue
        if f.filename not in latest or f.version > latest[f.filename].version:
            latest[f.filename] = f
    return list(latest.values())


class State:
    """Questions, answers, files and visibility of one questionnaire."""

    def __init__(self, db: Session, q: AuditQuestionnaire) -> None:
        self.q = q
        self.version = version_of(db, q)
        self.questions = tpl.questions_of(self.version)
        self.by_key = {x["key"]: x for x in self.questions}
        self.answers = answers_of(db, q)
        self.files = files_of(db, [a.id for a in self.answers.values()])
        self.refresh()

    def file_count(self, key: str) -> int:
        a = self.answers.get(key)
        return len(_usable(self.files.get(a.id, []))) if a else 0

    def refresh(self) -> None:
        values = {k: a.value for k, a in self.answers.items()}
        counts = {k: self.file_count(k) for k in self.answers}
        self.visible = visibility(self.questions, values, counts)

    def answered(self, key: str) -> bool:
        a = self.answers.get(key)
        qtype = QuestionType(self.by_key[key]["type"])
        return is_answered(qtype, a.value if a else None, self.file_count(key))

    def missing_required(self) -> list[str]:
        return [
            x["key"]
            for x in self.questions
            if x.get("required") and self.visible[x["key"]] and not self.answered(x["key"])
        ]

    def to_review(self) -> list[str]:
        """Visible answered questions without a review."""
        return [
            x["key"]
            for x in self.questions
            if self.visible[x["key"]]
            and self.answered(x["key"])
            and self.answers[x["key"]].review_status is None
        ]

    def clarifications(self) -> list[str]:
        return [
            k
            for k, a in self.answers.items()
            if self.visible.get(k) and a.review_status == AnswerReview.CLARIFICATION_NEEDED
        ]


# --- provider side ----------------------------------------------------------------------


def create(
    db: Session,
    audit: Audit,
    actor: uuid.UUID,
    *,
    version: QuestionnaireTemplateVersion,
    due_date: date,
    assignee_user_id: uuid.UUID | None,
    instructions: str | None,
    idempotency_key: str | None,
) -> tuple[AuditQuestionnaire, bool]:
    if idempotency_key:
        lock_idempotency(db, audit.id, actor, idempotency_key)
        existing = db.scalar(
            select(AuditQuestionnaire).where(
                AuditQuestionnaire.audit_id == audit.id,
                AuditQuestionnaire.created_by_user_id == actor,
                AuditQuestionnaire.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing, False
    # Only a published version of the audit's own provider organisation.
    if (
        version.organization_id != audit.provider_organization_id
        or version.status != TemplateVersionStatus.PUBLISHED
    ):
        raise err("questionnaire.invalid_template", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if due_date < date.today():
        raise err("questionnaire.due_in_past", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if (
        assignee_user_id is not None
        and client_member(db, audit.client_organization_id, assignee_user_id) is None
    ):
        raise err("questionnaire.invalid_assignee", status.HTTP_422_UNPROCESSABLE_CONTENT)
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"qst:{audit.id}", 0))))
    number = (
        db.scalar(
            select(func.max(AuditQuestionnaire.number)).where(
                AuditQuestionnaire.audit_id == audit.id
            )
        )
        or 0
    ) + 1
    q = AuditQuestionnaire(
        audit_id=audit.id,
        client_organization_id=audit.client_organization_id,
        number=number,
        template_version_id=version.id,
        instructions=instructions,
        due_date=due_date,
        status=QuestionnaireStatus.DRAFT,
        assignee_user_id=assignee_user_id,
        version=1,
        idempotency_key=idempotency_key,
        created_by_user_id=actor,
    )
    db.add(q)
    db.flush()
    _event(
        db,
        q,
        "create",
        actor,
        "provider",
        to_status=QuestionnaireStatus.DRAFT,
        details={
            "template_version_id": str(version.id),
            "version_number": version.number,
            "definition_sha256": version.definition_sha256,
            "due_date": due_date.isoformat(),
        },
    )
    return q, True


def update_draft(
    db: Session,
    q: AuditQuestionnaire,
    actor: uuid.UUID,
    audit: Audit,
    *,
    due_date: date | None,
    assignee_user_id: uuid.UUID | None,
    clear_assignee: bool,
    instructions: str | None,
    expected_version: int | None,
) -> None:
    check_version(q.version, expected_version)
    if q.status not in (QuestionnaireStatus.DRAFT, *CLIENT_EDITABLE):
        raise err("questionnaire.not_editable", status=q.status.value)
    changed: dict[str, Any] = {}
    if due_date is not None:
        if due_date < date.today():
            raise err("questionnaire.due_in_past", status.HTTP_422_UNPROCESSABLE_CONTENT)
        q.due_date = due_date
        q.due_notified_on = None
        changed["due_date"] = due_date.isoformat()
    if clear_assignee:
        q.assignee_user_id = None
        changed["assignee"] = None
    elif assignee_user_id is not None:
        if client_member(db, audit.client_organization_id, assignee_user_id) is None:
            raise err("questionnaire.invalid_assignee", status.HTTP_422_UNPROCESSABLE_CONTENT)
        q.assignee_user_id = assignee_user_id
        changed["assignee"] = str(assignee_user_id)
    if instructions is not None:
        q.instructions = instructions or None
        changed["instructions_length"] = len(instructions)
    if changed:
        q.version += 1
        _event(db, q, "update", actor, "provider", details=changed)


def hand_over(db: Session, q: AuditQuestionnaire, to: uuid.UUID | None, actor: uuid.UUID) -> None:
    """The assignee left (Sprint 19): the item goes to a colleague, or to nobody."""
    details = {"from": str(q.assignee_user_id), "to": str(to) if to else None}
    q.assignee_user_id = to
    q.version += 1
    _event(db, q, "handover", actor, "client", details=details)
    db.flush()


def send(
    db: Session, audit: Audit, q: AuditQuestionnaire, actor: uuid.UUID, expected: int | None
) -> None:
    check_version(q.version, expected)
    if q.due_date < date.today():
        raise err("questionnaire.due_in_past", status.HTTP_422_UNPROCESSABLE_CONTENT)
    version = version_of(db, q)
    if version.status != TemplateVersionStatus.PUBLISHED:
        raise err("questionnaire.invalid_template", status.HTTP_422_UNPROCESSABLE_CONTENT)
    _move(db, q, QuestionnaireStatus.SENT, actor, "provider")
    q.sent_at = utcnow()
    notifications.notify(
        db,
        respondents(db, audit, q),
        NotificationKind.QUESTIONNAIRE_SENT,
        dedupe_key=f"questionnaire_sent:{q.id}",
        audit_id=audit.id,
        params=_params(audit, q, version),
        link=link(audit),
        actor_id=actor,
    )


def cancel(
    db: Session, q: AuditQuestionnaire, actor: uuid.UUID, note: str, expected: int | None
) -> None:
    check_version(q.version, expected)
    _move(db, q, QuestionnaireStatus.CANCELLED, actor, "provider", note=note)


def review(
    db: Session,
    audit: Audit,
    q: AuditQuestionnaire,
    actor: uuid.UUID,
    *,
    key: str,
    decision: AnswerReview,
    note: str | None,
    open_request: bool,
    request_due: date | None,
    expected_answer_version: int | None,
) -> QuestionnaireAnswer:
    if q.status not in (QuestionnaireStatus.SUBMITTED, QuestionnaireStatus.UNDER_REVIEW):
        raise err("questionnaire.not_reviewable", status=q.status.value)
    st = State(db, q)
    if key not in st.by_key:
        raise err("questionnaire.unknown_question", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if not st.visible[key] or not st.answered(key):
        raise err("questionnaire.not_answered", status.HTTP_422_UNPROCESSABLE_CONTENT)
    answer = st.answers[key]
    check_version(answer.version, expected_answer_version)
    note = (note or "").strip() or None
    if decision != AnswerReview.ACCEPTED and (note is None or len(note) < MIN_NOTE):
        raise err("questionnaire.note_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    qtype = QuestionType(st.by_key[key]["type"])
    if decision == AnswerReview.ACCEPTED and qtype == QuestionType.FILE:
        clean = [
            f
            for f in _usable(st.files.get(answer.id, []))
            if f.scan_status == DocumentScanStatus.CLEAN
        ]
        if not clean:
            raise err("questionnaire.no_clean_file")
    if open_request and decision != AnswerReview.CLARIFICATION_NEEDED:
        raise err(
            "questionnaire.request_needs_clarification", status.HTTP_422_UNPROCESSABLE_CONTENT
        )
    if q.status == QuestionnaireStatus.SUBMITTED:
        _move(db, q, QuestionnaireStatus.UNDER_REVIEW, actor, "provider")
    answer.review_status = decision
    answer.review_note = note
    answer.reviewed_by_user_id = actor
    answer.reviewed_at = utcnow()
    answer.version += 1
    details: dict[str, Any] = {"decision": decision.value, "answer_version": answer.version}
    if open_request:
        assert note is not None
        text = st.by_key[key]["text"]["ro"]
        due = request_due or max(q.due_date, date.today() + timedelta(days=7))
        req, _ = req_ops.create(
            db,
            audit,
            actor,
            kind=RequestKind.CLARIFICATION,
            title=f"{label(q)} · {text}"[:200],
            description=note,
            due_date=due,
            assignee_user_id=q.assignee_user_id,
            match_id=None,
            idempotency_key=None,
        )
        answer.request_id = req.id
        details["request_id"] = str(req.id)
    _event(db, q, "review", actor, "provider", question_key=key, note=note, details=details)
    db.flush()
    return answer


def return_to_client(
    db: Session,
    audit: Audit,
    q: AuditQuestionnaire,
    actor: uuid.UUID,
    note: str,
    expected: int | None,
) -> None:
    check_version(q.version, expected)
    if q.status != QuestionnaireStatus.UNDER_REVIEW:
        raise err("questionnaire.not_reviewable", status=q.status.value)
    st = State(db, q)
    if not st.clarifications():
        raise err("questionnaire.nothing_to_clarify")
    q.return_note = note
    _move(
        db,
        q,
        QuestionnaireStatus.RETURNED,
        actor,
        "provider",
        note=note,
        details={"questions": st.clarifications()},
    )
    notifications.notify(
        db,
        respondents(db, audit, q),
        NotificationKind.QUESTIONNAIRE_RETURNED,
        dedupe_key=f"questionnaire_returned:{q.id}:{q.version}",
        audit_id=audit.id,
        params=_params(audit, q, st.version),
        link=link(audit),
        actor_id=actor,
    )


def complete(
    db: Session, audit: Audit, q: AuditQuestionnaire, actor: uuid.UUID, expected: int | None
) -> None:
    check_version(q.version, expected)
    if q.status != QuestionnaireStatus.UNDER_REVIEW:
        raise err("questionnaire.not_reviewable", status=q.status.value)
    st = State(db, q)
    pending = st.to_review()
    if pending or st.clarifications():
        raise err(
            "questionnaire.review_incomplete",
            pending=",".join(pending + st.clarifications())[:300],
        )
    q.completed_at = utcnow()
    q.completed_by_user_id = actor
    _move(db, q, QuestionnaireStatus.COMPLETED, actor, "provider")
    notifications.notify(
        db,
        [*respondents(db, audit, q), *_team(db, audit, q)],
        NotificationKind.QUESTIONNAIRE_COMPLETED,
        dedupe_key=f"questionnaire_completed:{q.id}",
        audit_id=audit.id,
        params=_params(audit, q, st.version),
        link=link(audit),
        actor_id=actor,
    )


# --- client side --------------------------------------------------------------------------


def _require_editable(q: AuditQuestionnaire) -> None:
    if q.status not in CLIENT_EDITABLE:
        raise err("questionnaire.not_editable", status=q.status.value)


def _start(db: Session, q: AuditQuestionnaire, actor: uuid.UUID) -> None:
    if q.status == QuestionnaireStatus.SENT:
        _move(db, q, QuestionnaireStatus.IN_PROGRESS, actor, "client")


def _answer_row(db: Session, q: AuditQuestionnaire, st: State, key: str) -> QuestionnaireAnswer:
    a = st.answers.get(key)
    if a is None:
        a = QuestionnaireAnswer(
            questionnaire_id=q.id,
            audit_id=q.audit_id,
            client_organization_id=q.client_organization_id,
            question_key=key,
            value=None,
            version=1,
        )
        db.add(a)
        db.flush()
        st.answers[key] = a
        st.files[a.id] = []
    return a


def _reset_review(
    db: Session, q: AuditQuestionnaire, a: QuestionnaireAnswer, actor: uuid.UUID
) -> None:
    if a.review_status is None:
        return
    _event(
        db,
        q,
        "review_reset",
        actor,
        "client",
        question_key=a.question_key,
        details={"previous": a.review_status.value},
    )
    a.review_status = None
    a.review_note = None
    a.reviewed_by_user_id = None
    a.reviewed_at = None


def _clear_hidden(db: Session, q: AuditQuestionnaire, st: State, actor: uuid.UUID) -> list[str]:
    """Answers of questions that became hidden are cleared (their files stay stored but
    no longer count). Repeated until stable, a cleared answer can hide others."""
    cleared: list[str] = []
    while True:
        st.refresh()
        hidden = [
            k for k, a in st.answers.items() if not st.visible.get(k, False) and a.value is not None
        ]
        if not hidden:
            return cleared
        for k in hidden:
            a = st.answers[k]
            a.value = None
            a.version += 1
            a.answered_by_user_id = actor
            a.answered_at = utcnow()
            _reset_review(db, q, a, actor)
            _event(db, q, "clear_hidden", actor, "client", question_key=k)
            cleared.append(k)


def answer(
    db: Session,
    q: AuditQuestionnaire,
    actor: uuid.UUID,
    *,
    key: str,
    value: Any,
    expected_answer_version: int | None,
) -> tuple[QuestionnaireAnswer, list[str]]:
    _require_editable(q)
    st = State(db, q)
    question = st.by_key.get(key)
    if question is None:
        raise err("questionnaire.unknown_question", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if not st.visible[key]:
        raise err("questionnaire.question_hidden", status.HTTP_422_UNPROCESSABLE_CONTENT)
    try:
        normalized = normalize_answer(question, value)
    except AnswerError as e:
        raise err(e.code, status.HTTP_422_UNPROCESSABLE_CONTENT) from None
    existing = st.answers.get(key)
    if existing is not None:
        check_version(existing.version, expected_answer_version)
    elif expected_answer_version not in (None, 0):
        raise err("operations.stale_version", current=0, expected=expected_answer_version)
    a = _answer_row(db, q, st, key)
    if existing is not None and a.value == normalized:
        return a, []  # unchanged: no new version, no history row
    _start(db, q, actor)
    a.value = normalized
    a.version += 1 if existing is not None else 0
    a.answered_by_user_id = actor
    a.answered_at = utcnow()
    _reset_review(db, q, a, actor)
    _event(
        db,
        q,
        "answer",
        actor,
        "client",
        question_key=key,
        details={"value": normalized, "answer_version": a.version},
    )
    cleared = _clear_hidden(db, q, st, actor)
    db.flush()
    return a, cleared


def prepare_file_answer(
    db: Session, q: AuditQuestionnaire, actor: uuid.UUID, key: str
) -> QuestionnaireAnswer:
    """The answer row a FILE upload is attached to (validated: editable, visible)."""
    _require_editable(q)
    st = State(db, q)
    question = st.by_key.get(key)
    if question is None:
        raise err("questionnaire.unknown_question", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if QuestionType(question["type"]) != QuestionType.FILE:
        raise err("questionnaire.not_file_question", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if not st.visible[key]:
        raise err("questionnaire.question_hidden", status.HTTP_422_UNPROCESSABLE_CONTENT)
    _start(db, q, actor)
    return _answer_row(db, q, st, key)


def file_added(
    db: Session,
    q: AuditQuestionnaire,
    a: QuestionnaireAnswer,
    actor: uuid.UUID,
    f: OperationFile,
) -> None:
    a.version += 1
    a.answered_by_user_id = actor
    a.answered_at = utcnow()
    _reset_review(db, q, a, actor)
    _event(
        db,
        q,
        "upload",
        actor,
        "client",
        question_key=a.question_key,
        details={
            "file_id": str(f.id),
            "filename": f.filename,
            "version": f.version,
            "sha256": f.sha256,
        },
    )
    st = State(db, q)
    _clear_hidden(db, q, st, actor)
    db.flush()


def submit(
    db: Session, audit: Audit, q: AuditQuestionnaire, actor: uuid.UUID, expected: int | None
) -> None:
    check_version(q.version, expected)
    _require_editable(q)
    st = State(db, q)
    missing = st.missing_required()
    if missing:
        raise err(
            "questionnaire.incomplete",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            missing=",".join(missing)[:300],
        )
    q.submitted_at = utcnow()
    q.submitted_by_user_id = actor
    _move(
        db,
        q,
        QuestionnaireStatus.SUBMITTED,
        actor,
        "client",
        details={
            "answered": sum(
                1 for x in st.questions if st.visible[x["key"]] and st.answered(x["key"])
            )
        },
    )
    notifications.notify(
        db,
        _team(db, audit, q),
        NotificationKind.QUESTIONNAIRE_SUBMITTED,
        dedupe_key=f"questionnaire_submitted:{q.id}:{q.version}",
        audit_id=audit.id,
        params=_params(audit, q, st.version),
        link=link(audit),
        actor_id=actor,
    )


def history(db: Session, q: AuditQuestionnaire) -> list[QuestionnaireEvent]:
    return list(
        db.scalars(
            select(QuestionnaireEvent)
            .where(QuestionnaireEvent.questionnaire_id == q.id)
            .order_by(QuestionnaireEvent.created_at, QuestionnaireEvent.id)
        )
    )


# --- compliance linkage and reporting ------------------------------------------------------


def _reportable(db: Session, audit: Audit) -> list[AuditQuestionnaire]:
    return list(
        db.scalars(
            select(AuditQuestionnaire)
            .where(
                AuditQuestionnaire.audit_id == audit.id,
                AuditQuestionnaire.client_organization_id == audit.client_organization_id,
                AuditQuestionnaire.status.in_(list(REPORTABLE_Q)),
            )
            .order_by(AuditQuestionnaire.number)
        )
    )


def control_counts(db: Session, audit: Audit) -> dict[tuple[str, str], int]:
    """(framework, control) -> number of client answers linked to it (submitted or later)."""
    out: dict[tuple[str, str], int] = {}
    for q in _reportable(db, audit):
        st = State(db, q)
        for row in db.scalars(
            select(QuestionnaireControlLink).where(
                QuestionnaireControlLink.version_id == q.template_version_id
            )
        ):
            if st.visible.get(row.question_key) and st.answered(row.question_key):
                k = (row.framework, row.control_id)
                out[k] = out.get(k, 0) + 1
    return out


def linked_answers(
    db: Session, audit: Audit, framework: str, control_id: str
) -> list[dict[str, Any]]:
    """Client answers mapped to one control, for the auditor's assessment form. Shown as
    information provided by the client: the assessment stays the auditor's decision."""
    out: list[dict[str, Any]] = []
    for q in _reportable(db, audit):
        keys = list(
            db.scalars(
                select(QuestionnaireControlLink.question_key).where(
                    QuestionnaireControlLink.version_id == q.template_version_id,
                    QuestionnaireControlLink.framework == framework,
                    QuestionnaireControlLink.control_id == control_id,
                )
            )
        )
        if not keys:
            continue
        st = State(db, q)
        for key in keys:
            if not st.visible.get(key):
                continue
            a = st.answers.get(key)
            files = _usable(st.files.get(a.id, [])) if a else []
            out.append(
                {
                    "questionnaire_id": q.id,
                    "questionnaire": label(q),
                    "questionnaire_status": q.status,
                    "question_key": key,
                    "question_type": st.by_key[key]["type"],
                    "text": st.by_key[key]["text"],
                    "options": st.by_key[key].get("options"),
                    "value": a.value if a else None,
                    "answered": st.answered(key),
                    "review_status": a.review_status if a else None,
                    "review_note": a.review_note if a else None,
                    "files": [
                        {
                            "id": f.id,
                            "filename": f.filename,
                            "sha256": f.sha256,
                            "scan_status": f.scan_status,
                        }
                        for f in files
                    ],
                }
            )
    return out


def snapshot_section(db: Session, audit: Audit) -> list[dict[str, Any]]:
    """ "Information provided by the client" for the report snapshot: kept apart from the
    verified evidence; each answer carries the auditor's review (or none)."""
    out: list[dict[str, Any]] = []
    for q in _reportable(db, audit):
        st = State(db, q)
        answers = []
        for x in st.questions:
            key = x["key"]
            if not st.visible[key]:
                continue
            a = st.answers.get(key)
            files = _usable(st.files.get(a.id, [])) if a else []
            answers.append(
                {
                    "key": key,
                    "section": x["section"],
                    "type": x["type"],
                    "text": x["text"],
                    "options": x.get("options"),
                    "value": a.value if a else None,
                    "answered": st.answered(key),
                    "files": [
                        {
                            "filename": f.filename,
                            "sha256": f.sha256,
                            "scan_status": f.scan_status.value,
                        }
                        for f in files
                    ],
                    "review": a.review_status.value if a and a.review_status else None,
                    "review_note": a.review_note if a else None,
                    "controls": x.get("controls", []),
                }
            )
        out.append(
            {
                "id": str(q.id),
                "label": label(q),
                "title": st.version.definition["title"],
                "template_version": st.version.number,
                "definition_sha256": st.version.definition_sha256,
                "status": q.status.value,
                "submitted_at": q.submitted_at.isoformat() if q.submitted_at else None,
                "answers": answers,
            }
        )
    return out
