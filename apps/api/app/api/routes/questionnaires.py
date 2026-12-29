"""Questionnaires API (Sprint 08): template library and audit questionnaires.

Templates: organisation-level, provider side only. Reading and authoring need
``questionnaire:manage`` in the template's provider organisation (``org_admin``,
``lead_auditor``); anyone else gets 404.

Audit questionnaires: every endpoint loads the audit through ``load_audit_access``
(404 for outsiders), checks the permission server-side (provider:
``questionnaire:manage``, team-gated; client: ``questionnaire:answer``), filters by
tenant in the query, locks the questionnaire row for every change and records the change
in the audit log (never the answer values) and in ``questionnaire_events``.
"""

from __future__ import annotations

import uuid
from datetime import date
from typing import Annotated, Any

from fastapi import APIRouter, File, Request, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.listing import cap
from app.api.ratelimit import DownloadLimit, UploadLimit, WriteLimit
from app.api.routes.operations import _client_view, _history_out, _log, _writable, file_response
from app.core.errors import AppError, not_found
from app.core.operations import FileOwnerKind
from app.core.questionnaires import (
    CLIENT_VISIBLE_Q,
    WAITING_CLIENT_Q,
    AnswerReview,
    QuestionnaireStatus,
    TemplateVersionStatus,
)
from app.core.rbac import OrganizationKind, Permission, has_permission
from app.core.retention import disposed_at
from app.models import (
    AuditQuestionnaire,
    OperationFile,
    QuestionnaireAnswer,
    QuestionnaireTemplate,
    QuestionnaireTemplateVersion,
)
from app.schemas.audits import UserRef
from app.schemas.library import FromLibraryIn
from app.schemas.operations import HistoryOut
from app.schemas.questionnaires import (
    AnswerFileOut,
    AnswerIn,
    AnswerOut,
    AnswerSaved,
    ControlCountOut,
    LinkedAnswerOut,
    PublishedVersionOut,
    QuestionnaireCreate,
    QuestionnaireNoteIn,
    QuestionnaireOut,
    QuestionnaireSummary,
    QuestionnaireUpdate,
    QuestionnaireVersionIn,
    ReviewIn,
    RevisionIn,
    TemplateCreate,
    TemplateOut,
    TemplateVersionOut,
    TemplateVersionSave,
    TemplateVersionSummary,
)
from app.services import audits as svc
from app.services.audit import record_event
from app.services.engagement_access import AuditAccess, active_role_in, load_audit_access
from app.services.operations import files as op_files
from app.services.operations.common import idempotency_key
from app.services.questionnaires import engagement as eng
from app.services.questionnaires import templates as tpl
from app.services.uploads import read_validated_upload

template_router = APIRouter(tags=["questionnaires"], dependencies=[WriteLimit])
router = APIRouter(prefix="/audits/{audit_id}", tags=["questionnaires"], dependencies=[WriteLimit])


# ---------------------------------------------------------------------------
# Template library
# ---------------------------------------------------------------------------


def _manager_orgs(auth: Any) -> list[uuid.UUID]:
    out = []
    for m in auth.memberships:
        role = active_role_in(auth, m.organization_id)
        if (
            role is not None
            and m.organization.kind == OrganizationKind.PROVIDER
            and has_permission(role, Permission.QUESTIONNAIRE_MANAGE)
        ):
            out.append(m.organization_id)
    return out


def _template(
    db: Session, auth: Any, template_id: uuid.UUID, *, lock: bool = False
) -> QuestionnaireTemplate:
    stmt = select(QuestionnaireTemplate).where(
        QuestionnaireTemplate.id == template_id,
        QuestionnaireTemplate.organization_id.in_(_manager_orgs(auth)),
    )
    if lock:
        stmt = stmt.with_for_update()
    row = db.scalar(stmt)
    if row is None:
        raise not_found()
    return row


def _version(
    db: Session, template: QuestionnaireTemplate, version_id: uuid.UUID, *, lock: bool = False
) -> QuestionnaireTemplateVersion:
    stmt = select(QuestionnaireTemplateVersion).where(
        QuestionnaireTemplateVersion.id == version_id,
        QuestionnaireTemplateVersion.template_id == template.id,
        QuestionnaireTemplateVersion.organization_id == template.organization_id,
    )
    if lock:
        stmt = stmt.with_for_update()
    row = db.scalar(stmt)
    if row is None:
        raise not_found()
    return row


def _count_questions(definition: dict[str, Any]) -> int:
    return sum(len(s.get("questions", [])) for s in definition.get("sections", []))


def _template_out(db: Session, t: QuestionnaireTemplate) -> TemplateOut:
    refs = svc.user_refs(db, [t.created_by_user_id])
    return TemplateOut(
        id=t.id,
        organization_id=t.organization_id,
        name=t.name,
        archived=t.archived,
        created_by=refs.get(t.created_by_user_id) if t.created_by_user_id else None,
        created_at=t.created_at,
        versions=[
            TemplateVersionSummary(
                id=v.id,
                number=v.number,
                status=v.status,
                title=v.definition["title"],
                questions=_count_questions(v.definition),
                published_at=v.published_at,
            )
            for v in tpl.versions(db, t.id)
        ],
    )


def _version_out(db: Session, v: QuestionnaireTemplateVersion) -> TemplateVersionOut:
    refs = svc.user_refs(db, [v.published_by_user_id])
    return TemplateVersionOut(
        id=v.id,
        template_id=v.template_id,
        number=v.number,
        status=v.status,
        revision=v.revision,
        definition=v.definition,
        definition_sha256=v.definition_sha256,
        published_at=v.published_at,
        published_by=refs.get(v.published_by_user_id) if v.published_by_user_id else None,
        retired_at=v.retired_at,
        created_at=v.created_at,
        updated_at=v.updated_at,
    )


def _org_event(
    db: Session, auth: Any, ctx: Ctx, action: str, t: QuestionnaireTemplate, **details: Any
) -> None:
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=t.organization_id,
        target_type="questionnaire_template",
        target_id=t.id,
        details=details,
    )


@template_router.get("/questionnaire-templates", response_model=list[TemplateOut])
def list_templates(auth: CurrentAuth, db: DB, include_archived: bool = False) -> list[TemplateOut]:
    stmt = select(QuestionnaireTemplate).where(
        QuestionnaireTemplate.organization_id.in_(_manager_orgs(auth))
    )
    if not include_archived:
        stmt = stmt.where(QuestionnaireTemplate.archived.is_(False))
    rows = db.scalars(stmt.order_by(QuestionnaireTemplate.created_at.desc()).limit(200))
    return [_template_out(db, t) for t in rows]


@template_router.post(
    "/organizations/{org_id}/questionnaire-templates",
    response_model=TemplateOut,
    status_code=status.HTTP_201_CREATED,
)
def create_template(
    org_id: uuid.UUID, body: TemplateCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> TemplateOut:
    role = active_role_in(auth, org_id)
    membership = next((m for m in auth.memberships if m.organization_id == org_id), None)
    if role is None or membership is None:
        raise not_found()
    if membership.organization.kind != OrganizationKind.PROVIDER or not has_permission(
        role, Permission.QUESTIONNAIRE_MANAGE
    ):
        record_event(
            db,
            action="authz.denied",
            outcome="denied",
            ctx=ctx,
            actor_user_id=auth.user.id,
            organization_id=org_id,
            details={"permission": Permission.QUESTIONNAIRE_MANAGE.value},
            commit=True,
        )
        raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)
    t, _v = tpl.create(
        db,
        org_id,
        auth.user.id,
        name=body.name,
        definition=body.definition,
        from_starter=body.from_starter,
    )
    _org_event(db, auth, ctx, "questionnaire.template_create", t, from_starter=body.from_starter)
    db.commit()
    return _template_out(db, t)


@template_router.get("/questionnaire-templates/{template_id}", response_model=TemplateOut)
def get_template(template_id: uuid.UUID, auth: CurrentAuth, db: DB) -> TemplateOut:
    return _template_out(db, _template(db, auth, template_id))


@template_router.get(
    "/questionnaire-templates/{template_id}/versions/{version_id}",
    response_model=TemplateVersionOut,
)
def get_template_version(
    template_id: uuid.UUID, version_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> TemplateVersionOut:
    t = _template(db, auth, template_id)
    return _version_out(db, _version(db, t, version_id))


@template_router.put(
    "/questionnaire-templates/{template_id}/versions/{version_id}",
    response_model=TemplateVersionOut,
)
def save_template_version(
    template_id: uuid.UUID,
    version_id: uuid.UUID,
    body: TemplateVersionSave,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> TemplateVersionOut:
    t = _template(db, auth, template_id, lock=True)
    if t.archived:
        raise AppError("questionnaire.template_archived", status.HTTP_409_CONFLICT)
    v = _version(db, t, version_id, lock=True)
    tpl.save_draft(db, t, v, auth.user.id, body.definition, body.revision)
    _org_event(db, auth, ctx, "questionnaire.template_save", t, version=v.number)
    db.commit()
    return _version_out(db, v)


@template_router.post(
    "/questionnaire-templates/{template_id}/versions/{version_id}/publish",
    response_model=TemplateVersionOut,
)
def publish_template_version(
    template_id: uuid.UUID,
    version_id: uuid.UUID,
    body: RevisionIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> TemplateVersionOut:
    t = _template(db, auth, template_id, lock=True)
    v = _version(db, t, version_id, lock=True)
    tpl.publish(db, t, v, auth.user.id, body.revision)
    _org_event(
        db,
        auth,
        ctx,
        "questionnaire.template_publish",
        t,
        version=v.number,
        sha256=v.definition_sha256,
    )
    db.commit()
    return _version_out(db, v)


@template_router.post(
    "/questionnaire-templates/{template_id}/versions/{version_id}/retire",
    response_model=TemplateVersionOut,
)
def retire_template_version(
    template_id: uuid.UUID, version_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> TemplateVersionOut:
    t = _template(db, auth, template_id, lock=True)
    v = _version(db, t, version_id, lock=True)
    tpl.retire(db, t, v, auth.user.id)
    _org_event(db, auth, ctx, "questionnaire.template_retire", t, version=v.number)
    db.commit()
    return _version_out(db, v)


@template_router.post(
    "/questionnaire-templates/{template_id}/versions",
    response_model=TemplateVersionOut,
    status_code=status.HTTP_201_CREATED,
)
def new_template_version(
    template_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> TemplateVersionOut:
    t = _template(db, auth, template_id, lock=True)
    v = tpl.new_draft(db, t, auth.user.id)
    _org_event(db, auth, ctx, "questionnaire.template_new_version", t, version=v.number)
    db.commit()
    return _version_out(db, v)


@template_router.post("/questionnaire-templates/{template_id}/archive", response_model=TemplateOut)
def archive_template(template_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx) -> TemplateOut:
    t = _template(db, auth, template_id, lock=True)
    tpl.archive(db, t, auth.user.id)
    _org_event(db, auth, ctx, "questionnaire.template_archive", t)
    db.commit()
    return _template_out(db, t)


@template_router.get(
    "/questionnaire-templates/{template_id}/history", response_model=list[HistoryOut]
)
def template_history(template_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[HistoryOut]:
    t = _template(db, auth, template_id)
    return _history_out(db, tpl.history(db, t.id))


# ---------------------------------------------------------------------------
# Audit questionnaires
# ---------------------------------------------------------------------------


def _load(
    db: Session, access: AuditAccess, questionnaire_id: uuid.UUID, *, lock: bool = False
) -> AuditQuestionnaire:
    stmt = select(AuditQuestionnaire).where(
        AuditQuestionnaire.id == questionnaire_id,
        AuditQuestionnaire.audit_id == access.audit.id,
        AuditQuestionnaire.client_organization_id == access.audit.client_organization_id,
    )
    if lock:
        stmt = stmt.with_for_update()
    q = db.scalar(stmt)
    if q is None or (_client_view(access) and q.status not in CLIENT_VISIBLE_Q):
        raise not_found()
    return q


def _client_review(q: AuditQuestionnaire, a: QuestionnaireAnswer) -> bool:
    """The client sees a review only when it asks them for more information."""
    return (
        q.status == QuestionnaireStatus.RETURNED
        and a.review_status == AnswerReview.CLARIFICATION_NEEDED
    )


def _answer_out(
    st: eng.State,
    key: str,
    refs: dict[uuid.UUID, UserRef],
    client: bool,
) -> AnswerOut:
    a = st.answers.get(key)
    files = eng._usable(st.files.get(a.id, [])) if a else []
    show_review = a is not None and (not client or _client_review(st.q, a))

    def ref(uid: uuid.UUID | None) -> UserRef | None:
        return refs.get(uid) if uid else None

    return AnswerOut(
        question_key=key,
        visible=st.visible[key],
        answered=st.answered(key),
        value=a.value if a else None,
        version=a.version if a else 0,
        answered_by=ref(a.answered_by_user_id) if a else None,
        answered_at=a.answered_at if a else None,
        review_status=a.review_status if show_review and a else None,
        review_note=a.review_note if show_review and a else None,
        reviewed_by=ref(a.reviewed_by_user_id) if show_review and a and not client else None,
        reviewed_at=a.reviewed_at if show_review and a else None,
        request_id=a.request_id if show_review and a else None,
        files=[
            AnswerFileOut(
                id=f.id,
                filename=f.filename,
                version=f.version,
                size_bytes=f.size_bytes,
                sha256=f.sha256,
                scan_status=f.scan_status.value,
                uploaded_by=ref(f.uploaded_by_user_id),
                uploaded_at=f.uploaded_at,
                disposed_at=disposed_at(f),
            )
            for f in files
        ],
    )


def _summary_fields(st: eng.State, refs: dict[uuid.UUID, UserRef], client: bool) -> dict[str, Any]:
    q = st.q
    visible = [x for x in st.questions if st.visible[x["key"]]]
    return {
        "id": q.id,
        "number": q.number,
        "label": eng.label(q),
        "title": st.version.definition["title"],
        "template_version_id": q.template_version_id,
        "template_version_number": st.version.number,
        "status": q.status,
        "due_date": q.due_date,
        "overdue": q.status in WAITING_CLIENT_Q and q.due_date < date.today(),
        "assignee": refs.get(q.assignee_user_id) if q.assignee_user_id else None,
        "version": q.version,
        "questions": len(visible),
        "answered": sum(1 for x in visible if st.answered(x["key"])),
        "to_review": 0 if client else len(st.to_review()),
        "clarifications": (
            len(st.clarifications())
            if not client or q.status == QuestionnaireStatus.RETURNED
            else 0
        ),
        "sent_at": q.sent_at,
        "submitted_at": q.submitted_at,
        "completed_at": q.completed_at,
        "created_at": q.created_at,
    }


def _refs(db: Session, st: eng.State) -> dict[uuid.UUID, UserRef]:
    ids: list[uuid.UUID | None] = [st.q.assignee_user_id]
    for a in st.answers.values():
        ids += [a.answered_by_user_id, a.reviewed_by_user_id]
    for files in st.files.values():
        ids += [f.uploaded_by_user_id for f in files]
    return svc.user_refs(db, ids)


def _detail(db: Session, access: AuditAccess, q: AuditQuestionnaire) -> QuestionnaireOut:
    st = eng.State(db, q)
    client = _client_view(access)
    refs = _refs(db, st)
    return QuestionnaireOut(
        **_summary_fields(st, refs, client),
        instructions=q.instructions,
        return_note=q.return_note
        if (not client or q.status == QuestionnaireStatus.RETURNED)
        else None,
        definition=st.version.definition,
        definition_sha256=st.version.definition_sha256,
        missing_required=st.missing_required(),
        answers=[_answer_out(st, x["key"], refs, client) for x in st.questions],
    )


def _summary(db: Session, access: AuditAccess, q: AuditQuestionnaire) -> QuestionnaireSummary:
    st = eng.State(db, q)
    return QuestionnaireSummary(**_summary_fields(st, _refs(db, st), _client_view(access)))


@router.get("/questionnaires", response_model=list[QuestionnaireSummary])
def list_questionnaires(
    audit_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[QuestionnaireSummary]:
    access = load_audit_access(db, auth, audit_id)
    stmt = select(AuditQuestionnaire).where(
        AuditQuestionnaire.audit_id == access.audit.id,
        AuditQuestionnaire.client_organization_id == access.audit.client_organization_id,
    )
    if _client_view(access):
        stmt = stmt.where(AuditQuestionnaire.status.in_(list(CLIENT_VISIBLE_Q)))
    rows = db.scalars(stmt.order_by(AuditQuestionnaire.number.desc()).limit(cap(200)))
    return [_summary(db, access, q) for q in rows]


@router.get("/questionnaire-versions", response_model=list[PublishedVersionOut])
def published_versions(
    audit_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> list[PublishedVersionOut]:
    """Published template versions of the audit's provider organisation (to send one)."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.QUESTIONNAIRE_MANAGE, db, ctx)
    rows = db.execute(
        select(QuestionnaireTemplateVersion, QuestionnaireTemplate)
        .join(
            QuestionnaireTemplate,
            QuestionnaireTemplate.id == QuestionnaireTemplateVersion.template_id,
        )
        .where(
            QuestionnaireTemplate.organization_id == access.audit.provider_organization_id,
            QuestionnaireTemplate.archived.is_(False),
            QuestionnaireTemplateVersion.status == TemplateVersionStatus.PUBLISHED,
        )
        .order_by(QuestionnaireTemplate.name, QuestionnaireTemplateVersion.number.desc())
        .limit(200)
    ).all()
    return [
        PublishedVersionOut(
            id=v.id,
            template_id=t.id,
            template_name=t.name,
            number=v.number,
            title=v.definition["title"],
            questions=_count_questions(v.definition),
        )
        for v, t in rows
    ]


@router.post(
    "/questionnaires", response_model=QuestionnaireOut, status_code=status.HTTP_201_CREATED
)
def create_questionnaire(
    audit_id: uuid.UUID,
    body: QuestionnaireCreate,
    request: Request,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> QuestionnaireOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.QUESTIONNAIRE_MANAGE, db, ctx)
    _writable(access)
    version = db.get(QuestionnaireTemplateVersion, body.template_version_id)
    if version is None:
        raise AppError("questionnaire.invalid_template", status.HTTP_422_UNPROCESSABLE_CONTENT)
    q, created = eng.create(
        db,
        access.audit,
        auth.user.id,
        version=version,
        due_date=body.due_date,
        assignee_user_id=body.assignee_user_id,
        instructions=body.instructions,
        idempotency_key=idempotency_key(request),
    )
    if created:
        if body.send:
            eng.send(db, access.audit, q, auth.user.id, None)
        _log(
            db,
            access,
            ctx,
            "questionnaire.create",
            "audit_questionnaire",
            q.id,
            {"number": q.number, "template_version_id": str(version.id), "sent": body.send},
        )
    db.commit()
    return _detail(db, access, q)


@router.get("/questionnaires/linked", response_model=list[LinkedAnswerOut])
def linked_answers(
    audit_id: uuid.UUID, framework: str, control_id: str, auth: CurrentAuth, db: DB
) -> list[LinkedAnswerOut]:
    """Client answers mapped to a control (provider side, for the assessment form)."""
    access = load_audit_access(db, auth, audit_id)
    if _client_view(access):
        raise not_found()
    return [
        LinkedAnswerOut(**row)
        for row in eng.linked_answers(db, access.audit, framework[:32], control_id[:40])
    ]


@router.get("/questionnaires/control-counts", response_model=list[ControlCountOut])
def control_counts(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[ControlCountOut]:
    access = load_audit_access(db, auth, audit_id)
    if _client_view(access):
        raise not_found()
    return [
        ControlCountOut(framework=fw, control_id=cid, answers=n)
        for (fw, cid), n in sorted(eng.control_counts(db, access.audit).items())
    ]


@router.get("/questionnaires/{questionnaire_id}", response_model=QuestionnaireOut)
def get_questionnaire(
    audit_id: uuid.UUID, questionnaire_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> QuestionnaireOut:
    access = load_audit_access(db, auth, audit_id)
    return _detail(db, access, _load(db, access, questionnaire_id))


@router.patch("/questionnaires/{questionnaire_id}", response_model=QuestionnaireOut)
def update_questionnaire(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    body: QuestionnaireUpdate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> QuestionnaireOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.QUESTIONNAIRE_MANAGE, db, ctx)
    _writable(access)
    q = _load(db, access, questionnaire_id, lock=True)
    eng.update_draft(
        db,
        q,
        auth.user.id,
        access.audit,
        due_date=body.due_date,
        assignee_user_id=body.assignee_user_id,
        clear_assignee=body.clear_assignee,
        instructions=body.instructions,
        expected_version=body.version,
    )
    _log(db, access, ctx, "questionnaire.update", "audit_questionnaire", q.id)
    db.commit()
    return _detail(db, access, q)


def _provider_action(
    db: Session,
    auth: Any,
    ctx: Ctx,
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    action: str,
    run: Any,
) -> QuestionnaireOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.QUESTIONNAIRE_MANAGE, db, ctx)
    _writable(access)
    q = _load(db, access, questionnaire_id, lock=True)
    before = q.status
    run(access, q)
    _log(
        db,
        access,
        ctx,
        f"questionnaire.{action}",
        "audit_questionnaire",
        q.id,
        {"from": before.value, "to": q.status.value},
    )
    db.commit()
    return _detail(db, access, q)


@router.post("/questionnaires/{questionnaire_id}/send", response_model=QuestionnaireOut)
def send_questionnaire(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    body: QuestionnaireVersionIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> QuestionnaireOut:
    return _provider_action(
        db,
        auth,
        ctx,
        audit_id,
        questionnaire_id,
        "send",
        lambda access, q: eng.send(db, access.audit, q, auth.user.id, body.version),
    )


@router.post("/questionnaires/{questionnaire_id}/cancel", response_model=QuestionnaireOut)
def cancel_questionnaire(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    body: QuestionnaireNoteIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> QuestionnaireOut:
    return _provider_action(
        db,
        auth,
        ctx,
        audit_id,
        questionnaire_id,
        "cancel",
        lambda access, q: eng.cancel(db, q, auth.user.id, body.note, body.version),
    )


@router.post("/questionnaires/{questionnaire_id}/return", response_model=QuestionnaireOut)
def return_questionnaire(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    body: QuestionnaireNoteIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> QuestionnaireOut:
    return _provider_action(
        db,
        auth,
        ctx,
        audit_id,
        questionnaire_id,
        "return",
        lambda access, q: eng.return_to_client(
            db, access.audit, q, auth.user.id, body.note, body.version
        ),
    )


@router.post("/questionnaires/{questionnaire_id}/complete", response_model=QuestionnaireOut)
def complete_questionnaire(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    body: QuestionnaireVersionIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> QuestionnaireOut:
    return _provider_action(
        db,
        auth,
        ctx,
        audit_id,
        questionnaire_id,
        "complete",
        lambda access, q: eng.complete(db, access.audit, q, auth.user.id, body.version),
    )


@router.post(
    "/questionnaires/{questionnaire_id}/answers/{question_key}/review",
    response_model=QuestionnaireOut,
)
def review_answer(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    question_key: str,
    body: ReviewIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> QuestionnaireOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.QUESTIONNAIRE_MANAGE, db, ctx)
    _writable(access)
    if body.open_request:
        access.require(Permission.REQUEST_MANAGE, db, ctx)
    q = _load(db, access, questionnaire_id, lock=True)
    answer = eng.review(
        db,
        access.audit,
        q,
        auth.user.id,
        key=question_key[:40],
        decision=body.decision,
        note=body.note,
        open_request=body.open_request,
        request_due=body.request_due_date,
        expected_answer_version=body.version,
    )
    _log(
        db,
        access,
        ctx,
        "questionnaire.review",
        "audit_questionnaire",
        q.id,
        {
            "question_key": answer.question_key,
            "decision": body.decision.value,
            "request_id": str(answer.request_id) if body.open_request else None,
        },
    )
    db.commit()
    return _detail(db, access, q)


@router.get("/questionnaires/{questionnaire_id}/history", response_model=list[HistoryOut])
def questionnaire_history(
    audit_id: uuid.UUID, questionnaire_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[HistoryOut]:
    access = load_audit_access(db, auth, audit_id)
    if _client_view(access):
        raise not_found()  # the history carries internal review notes
    return _history_out(db, eng.history(db, _load(db, access, questionnaire_id)))


# --- client side --------------------------------------------------------------------------


@router.put("/questionnaires/{questionnaire_id}/answers/{question_key}", response_model=AnswerSaved)
def save_answer(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    question_key: str,
    body: AnswerIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AnswerSaved:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.QUESTIONNAIRE_ANSWER, db, ctx)
    _writable(access)
    q = _load(db, access, questionnaire_id, lock=True)
    answer, cleared = eng.answer(
        db,
        q,
        auth.user.id,
        key=question_key[:40],
        value=body.value,
        expected_answer_version=body.version,
    )
    _log(
        db,
        access,
        ctx,
        "questionnaire.answer",
        "audit_questionnaire",
        q.id,
        {"question_key": answer.question_key, "version": answer.version, "cleared": cleared},
    )
    db.commit()
    st = eng.State(db, q)
    return AnswerSaved(
        answer=_answer_out(st, answer.question_key, _refs(db, st), True),
        cleared=cleared,
        questionnaire_status=q.status,
        questionnaire_version=q.version,
    )


@router.post(
    "/questionnaires/{questionnaire_id}/answers/{question_key}/files",
    response_model=AnswerSaved,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
async def upload_answer_file(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    question_key: str,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    file: Annotated[UploadFile, File(...)],
) -> AnswerSaved:
    """Evidence for a FILE question: validated (real type, size, PDF active content,
    SHA-256), quarantined and scanned like every other upload; nothing about risk,
    findings, compliance or the verdict changes."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.QUESTIONNAIRE_ANSWER, db, ctx)
    _writable(access)
    q = _load(db, access, questionnaire_id, lock=True)
    answer = eng.prepare_file_answer(db, q, auth.user.id, question_key[:40])
    upload = await read_validated_upload(file)
    row = op_files.store_in_quarantine(
        db,
        access.audit,
        FileOwnerKind.QUESTIONNAIRE_ANSWER,
        answer.id,
        upload,
        auth.user.id,
        "client",
        description=None,
        declared_type=file.content_type,
        request_id=ctx.request_id,
    )
    eng.file_added(db, q, answer, auth.user.id, row)
    _log(
        db,
        access,
        ctx,
        "questionnaire.upload",
        "operation_file",
        row.id,
        {
            "questionnaire_id": str(q.id),
            "question_key": answer.question_key,
            "filename": row.filename,
            "version": row.version,
            "sha256": row.sha256,
            "size_bytes": row.size_bytes,
        },
    )
    db.commit()
    op_files.schedule_scan(db, row.id, ctx)
    db.commit()
    st = eng.State(db, q)
    return AnswerSaved(
        answer=_answer_out(st, answer.question_key, _refs(db, st), True),
        cleared=[],
        questionnaire_status=q.status,
        questionnaire_version=q.version,
    )


@router.post(
    "/questionnaires/{questionnaire_id}/answers/{question_key}/files/from-library",
    response_model=AnswerSaved,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
def answer_file_from_library(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    question_key: str,
    body: FromLibraryIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AnswerSaved:
    """Sprint 10: a library version as the evidence of a FILE question (shared with the
    audit, copied through the same quarantine and scan, origin recorded)."""
    from app.services.library import engagement as lib_eng
    from app.services.library import files as lib_files
    from app.services.storage import StorageAccessDeniedError, StorageError
    from app.services.uploads import ValidatedUpload

    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.QUESTIONNAIRE_ANSWER, db, ctx)
    access.require(Permission.DOCUMENT_MANAGE, db, ctx)
    _writable(access)
    q = _load(db, access, questionnaire_id, lock=True)
    answer = eng.prepare_file_answer(db, q, auth.user.id, question_key[:40])
    doc, v, share = lib_eng.share_for_reuse(db, access, body.library_version_id, "questionnaire")
    try:
        data = lib_files.read(v)
    except (StorageAccessDeniedError, StorageError):
        raise AppError("document.unavailable", status.HTTP_409_CONFLICT) from None
    upload = ValidatedUpload(
        filename=v.filename, content_type=v.content_type, data=data, sha256=v.sha256
    )
    row = op_files.store_in_quarantine(
        db,
        access.audit,
        FileOwnerKind.QUESTIONNAIRE_ANSWER,
        answer.id,
        upload,
        auth.user.id,
        "client",
        description=None,
        declared_type=v.content_type,
        request_id=ctx.request_id,
    )
    row.provenance = {
        **row.provenance,
        "library_document_id": str(doc.id),
        "library_version_id": str(v.id),
        "library_share_id": str(share.id),
    }
    eng.file_added(db, q, answer, auth.user.id, row)
    _log(
        db,
        access,
        ctx,
        "questionnaire.upload",
        "operation_file",
        row.id,
        {
            "questionnaire_id": str(q.id),
            "question_key": answer.question_key,
            "filename": row.filename,
            "sha256": row.sha256,
            "library_version_id": str(v.id),
        },
    )
    db.commit()
    op_files.schedule_scan(db, row.id, ctx)
    db.commit()
    st = eng.State(db, q)
    return AnswerSaved(
        answer=_answer_out(st, answer.question_key, _refs(db, st), True),
        cleared=[],
        questionnaire_status=q.status,
        questionnaire_version=q.version,
    )


@router.get(
    "/questionnaires/{questionnaire_id}/files/{file_id}/download",
    dependencies=[DownloadLimit],
)
def download_answer_file(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    file_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Response:
    access = load_audit_access(db, auth, audit_id)
    q = _load(db, access, questionnaire_id)
    row = db.get(OperationFile, file_id)
    answer = db.get(QuestionnaireAnswer, row.owner_id) if row is not None else None
    if (
        row is None
        or row.owner_kind != FileOwnerKind.QUESTIONNAIRE_ANSWER
        or answer is None
        or answer.questionnaire_id != q.id
        or row.client_organization_id != access.audit.client_organization_id
    ):
        raise not_found()
    return file_response(db, access, ctx, row, "questionnaire.download")


@router.post("/questionnaires/{questionnaire_id}/submit", response_model=QuestionnaireOut)
def submit_questionnaire(
    audit_id: uuid.UUID,
    questionnaire_id: uuid.UUID,
    body: QuestionnaireVersionIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> QuestionnaireOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.QUESTIONNAIRE_ANSWER, db, ctx)
    _writable(access)
    q = _load(db, access, questionnaire_id, lock=True)
    eng.submit(db, access.audit, q, auth.user.id, body.version)
    _log(db, access, ctx, "questionnaire.submit", "audit_questionnaire", q.id)
    db.commit()
    return _detail(db, access, q)
