"""What a conclusion about a control rests on (Sprint 17).

Four kinds: technical evidence of the audit, a client document version accepted in
review, a questionnaire answer accepted in review, and an observation the auditor writes
down. Each is checked when it is used and again, without changing anything, every time an
assessment is read: a source the client took back, a reviewer no longer accepts or the
retention rules deleted is marked, and the conclusion stays the auditor's.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus
from app.core.compliance import AssessmentSourceKind, ObservationMethod, SourceProblem
from app.core.library import ReviewStatus, ShareStatus
from app.core.library import label as doc_label
from app.core.questionnaires import REPORTABLE_Q, AnswerReview, QuestionnaireStatus
from app.core.technical import EvidenceValidation
from app.models import (
    Audit,
    AuditQuestionnaire,
    ComplianceAssessment,
    ComplianceAssessmentSource,
    LibraryDocument,
    LibraryDocumentVersion,
    LibraryShare,
    QuestionnaireAnswer,
    TechnicalEvidence,
)
from app.services.library import engagement as library
from app.services.operations.common import clean_text, err
from app.services.questionnaires import engagement as questionnaires
from app.services.reports import snapshot as snap

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT
Kind = AssessmentSourceKind
MAX_OFFERED = 300  # how many pieces of evidence are offered to choose from, newest first


@dataclass(frozen=True)
class Observation:
    method: ObservationMethod
    on: date
    who: str
    text: str


@dataclass(frozen=True)
class Candidate:
    """Something the team may rely on now."""

    kind: Kind
    id: uuid.UUID
    label: str
    sha256: str | None
    on: date | None = None
    text: dict[str, str] | None = None  # the question, in the languages it was asked in


@dataclass(frozen=True)
class Used:
    """A source of a stored assessment, as it stands today."""

    kind: str
    id: uuid.UUID | None
    label: str
    sha256: str | None
    problem: SourceProblem | None
    method: str | None = None
    on: date | None = None
    who: str | None = None
    text: str | None = None


# --- what can be used ------------------------------------------------------------------------


def _evidence_label(e: TechnicalEvidence) -> str:
    return f"{e.check_type} — {e.target}"[:300]


def _evidence_problem(e: TechnicalEvidence | None) -> SourceProblem | None:
    if e is None or e.purged_at is not None:
        return SourceProblem.DISPOSED
    return SourceProblem.REJECTED if e.validation == EvidenceValidation.REJECTED else None


def evidence(db: Session, audit: Audit, ids: Sequence[uuid.UUID] | None = None) -> list[Candidate]:
    e = TechnicalEvidence
    stmt = select(e).where(
        e.audit_id == audit.id,
        e.organization_id == audit.client_organization_id,
        e.purged_at.is_(None),
        e.validation != EvidenceValidation.REJECTED,
    )
    stmt = (
        stmt.order_by(e.collected_at.desc(), e.id).limit(MAX_OFFERED)
        if ids is None
        else stmt.where(e.id.in_(ids))
    )
    return [
        Candidate(Kind.EVIDENCE, r.id, _evidence_label(r), r.sha256, r.collected_at.date())
        for r in db.scalars(stmt)
    ]


def documents(db: Session, audit: Audit, ids: Sequence[uuid.UUID] | None = None) -> list[Candidate]:
    stmt = (
        select(LibraryShare, LibraryDocument, LibraryDocumentVersion)
        .join(LibraryDocument, LibraryDocument.id == LibraryShare.document_id)
        .join(LibraryDocumentVersion, LibraryDocumentVersion.id == LibraryShare.version_id)
        .where(
            LibraryShare.audit_id == audit.id,
            LibraryShare.organization_id == audit.client_organization_id,
            LibraryShare.status == ShareStatus.ACTIVE,
            LibraryDocumentVersion.purged_at.is_(None),
            LibraryDocumentVersion.scan_status == DocumentScanStatus.CLEAN,
        )
        .order_by(LibraryDocument.number, LibraryDocumentVersion.number)
    )
    if ids is not None:
        stmt = stmt.where(LibraryShare.id.in_(ids))
    rows = db.execute(stmt).all()
    reviews = library.reviews_of(db, [s.id for s, _, _ in rows])
    return [
        Candidate(
            Kind.DOCUMENT,
            s.id,
            f"{doc_label(d.number)} v{v.number} — {d.title}"[:300],
            v.sha256,
            s.shared_at.date() if s.shared_at else None,
        )
        for s, d, v in rows
        if reviews[s.id] and reviews[s.id][-1].status == ReviewStatus.ACCEPTED
    ]


def _answer_hash(state: questionnaires.State, a: QuestionnaireAnswer) -> str:
    files = sorted(f.sha256 for f in state.files.get(a.id, []))
    return snap.sha256_text(snap.canonical({"value": a.value, "files": files}))


def answers(db: Session, audit: Audit, ids: Sequence[uuid.UUID] | None = None) -> list[Candidate]:
    wanted = set(ids) if ids is not None else None
    out = []
    for q in db.scalars(
        select(AuditQuestionnaire)
        .where(
            AuditQuestionnaire.audit_id == audit.id,
            AuditQuestionnaire.client_organization_id == audit.client_organization_id,
            AuditQuestionnaire.status.in_(list(REPORTABLE_Q)),
        )
        .order_by(AuditQuestionnaire.number)
    ):
        state = questionnaires.State(db, q)
        for question in state.questions:
            key = question["key"]
            a = state.answers.get(key)
            if (
                a is None
                or a.review_status != AnswerReview.ACCEPTED
                or not state.visible.get(key)
                or not state.answered(key)
                or (wanted is not None and a.id not in wanted)
            ):
                continue
            out.append(
                Candidate(
                    Kind.ANSWER,
                    a.id,
                    f"{questionnaires.label(q)} · {key}"[:300],
                    _answer_hash(state, a),
                    a.answered_at.date() if a.answered_at else None,
                    question["text"],
                )
            )
    return out


def _seen(o: Observation) -> Observation:
    who, text = clean_text(o.who), clean_text(o.text)
    if who is None or text is None or len(text) < 10:
        raise err("compliance.observation_incomplete", UNPROCESSABLE)
    if o.on > date.today():
        raise err("compliance.observation_in_future", UNPROCESSABLE)
    return Observation(o.method, o.on, who, text)


def rows_for(
    db: Session,
    assessment: ComplianceAssessment,
    audit: Audit,
    *,
    evidence_ids: Sequence[uuid.UUID],
    document_ids: Sequence[uuid.UUID],
    answer_ids: Sequence[uuid.UUID],
    observations: Sequence[Observation],
) -> list[ComplianceAssessmentSource]:
    """Checked now, for this audit; anything else is refused without saying what it is."""
    chosen: list[Candidate] = []
    for ids, find in (
        (evidence_ids, evidence),
        (document_ids, documents),
        (answer_ids, answers),
    ):
        wanted = list(dict.fromkeys(ids))
        found = {c.id: c for c in find(db, audit, wanted)} if wanted else {}
        if len(found) != len(wanted):
            raise err("compliance.unusable_source", UNPROCESSABLE)
        chosen += [found[i] for i in wanted]
    base = {
        "assessment_id": assessment.id,
        "audit_id": assessment.audit_id,
        "organization_id": assessment.organization_id,
    }
    rows = [
        ComplianceAssessmentSource(
            **base, kind=c.kind.value, source_id=c.id, label=c.label, sha256=c.sha256
        )
        for c in chosen
    ]
    for o in (_seen(o) for o in observations):
        rows.append(
            ComplianceAssessmentSource(
                **base,
                kind=Kind.OBSERVATION.value,
                label=o.who[:300],
                method=o.method.value,
                observed_on=o.on,
                observed_who=o.who,
                observed_text=o.text,
            )
        )
    for n, row in enumerate(rows, start=1):
        row.position = n
    return rows


# --- what was used ---------------------------------------------------------------------------


def of(
    db: Session, audit: Audit, assessments: Iterable[ComplianceAssessment]
) -> dict[uuid.UUID, list[Used]]:
    """The sources of assessments of one audit. An assessment made before Sprint 17 shows
    the technical evidence it cited; most cited none."""
    mine = list(assessments)
    s = ComplianceAssessmentSource
    rows: dict[uuid.UUID, list[Any]] = defaultdict(list)
    for r in db.scalars(
        select(s).where(s.assessment_id.in_([a.id for a in mine])).order_by(s.position)
    ):
        rows[r.assessment_id].append(r)
    old = {
        a.id: [uuid.UUID(ref["id"]) for ref in a.evidence_refs if ref.get("type") == "evidence"]
        for a in mine
        if a.id not in rows
    }
    ids: dict[str, set[uuid.UUID]] = defaultdict(set)
    for group in rows.values():
        for r in group:
            if r.source_id is not None:
                ids[r.kind].add(r.source_id)
    ids[Kind.EVIDENCE.value].update(i for group_ids in old.values() for i in group_ids)
    found = {
        e.id: e
        for e in db.scalars(
            select(TechnicalEvidence).where(
                TechnicalEvidence.id.in_(ids[Kind.EVIDENCE.value]),
                TechnicalEvidence.audit_id == audit.id,
            )
        )
    }
    documents_now = _document_problems(db, audit, ids[Kind.DOCUMENT.value])
    answers_now = _answer_problems(db, audit, ids[Kind.ANSWER.value])

    def problem(r: ComplianceAssessmentSource) -> SourceProblem | None:
        if r.source_id is None:
            return None
        if r.kind == Kind.EVIDENCE.value:
            return _evidence_problem(found.get(r.source_id))
        if r.kind == Kind.DOCUMENT.value:
            return documents_now.get(r.source_id, SourceProblem.DISPOSED)
        gone, sha = answers_now.get(r.source_id, (SourceProblem.DISPOSED, None))
        return gone or (SourceProblem.CHANGED if sha != r.sha256 else None)

    out: dict[uuid.UUID, list[Used]] = {}
    for a in mine:
        out[a.id] = [
            Used(
                r.kind,
                r.source_id,
                r.label,
                r.sha256,
                problem(r),
                r.method,
                r.observed_on,
                r.observed_who,
                r.observed_text,
            )
            for r in rows.get(a.id, [])
        ] + [
            Used(
                Kind.EVIDENCE.value,
                i,
                _evidence_label(found[i]) if i in found else str(i),
                found[i].sha256 if i in found else None,
                _evidence_problem(found.get(i)),
            )
            for i in old.get(a.id, [])
        ]
    return out


def _document_problems(
    db: Session, audit: Audit, ids: set[uuid.UUID]
) -> dict[uuid.UUID, SourceProblem | None]:
    if not ids:
        return {}
    rows = db.execute(
        select(LibraryShare, LibraryDocumentVersion)
        .join(LibraryDocumentVersion, LibraryDocumentVersion.id == LibraryShare.version_id)
        .where(LibraryShare.id.in_(ids), LibraryShare.audit_id == audit.id)
    ).all()
    reviews = library.reviews_of(db, [s.id for s, _ in rows])
    out: dict[uuid.UUID, SourceProblem | None] = {}
    for s, v in rows:
        if v.purged_at is not None:
            out[s.id] = SourceProblem.DISPOSED
        elif s.status != ShareStatus.ACTIVE:
            out[s.id] = SourceProblem.WITHDRAWN
        elif v.scan_status != DocumentScanStatus.CLEAN or not (
            reviews[s.id] and reviews[s.id][-1].status == ReviewStatus.ACCEPTED
        ):
            out[s.id] = SourceProblem.REJECTED
        else:
            out[s.id] = None
    return out


def _answer_problems(
    db: Session, audit: Audit, ids: set[uuid.UUID]
) -> dict[uuid.UUID, tuple[SourceProblem | None, str]]:
    if not ids:
        return {}
    out: dict[uuid.UUID, tuple[SourceProblem | None, str]] = {}
    for q in db.scalars(
        select(AuditQuestionnaire).where(
            AuditQuestionnaire.audit_id == audit.id,
            AuditQuestionnaire.id.in_(
                select(QuestionnaireAnswer.questionnaire_id).where(QuestionnaireAnswer.id.in_(ids))
            ),
        )
    ):
        state = questionnaires.State(db, q)
        for a in state.answers.values():
            if a.id not in ids:
                continue
            gone = None
            if q.status == QuestionnaireStatus.CANCELLED:
                gone = SourceProblem.WITHDRAWN
            elif any(f.purged_at is not None for f in state.files.get(a.id, [])):
                gone = SourceProblem.DISPOSED
            elif a.review_status != AnswerReview.ACCEPTED:
                gone = SourceProblem.REJECTED
            out[a.id] = (gone, _answer_hash(state, a))
    return out
