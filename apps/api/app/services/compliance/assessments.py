"""Assessing the controls of an audit (Sprint 17; the records themselves are Sprint 06).

An assessment is the auditor's written conclusion on one control. It is never edited: a
new one replaces it and the history stays. "Compliant" and "partially compliant" need a
source, "partially compliant" and "not compliant" a recommendation; the database checks
both again (migration 0022).
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.core.audit_domain import TERMINAL_STATUSES
from app.core.client_fixes import FixKind, requirement_key
from app.core.compliance import Unassessed
from app.core.library import LinkKind, ShareStatus
from app.core.reports import NEEDS_SOURCE, NON_COMPLIANCE, ComplianceStatus
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditControlList,
    ClientFix,
    ComplianceAssessment,
    ComplianceAssessmentSource,
    ComplianceCatalog,
    ComplianceMapping,
    LibraryEvidenceLink,
    LibraryShare,
)
from app.services.compliance import catalogs, lists, published, sources
from app.services.compliance.lists import Control, ControlList
from app.services.operations.common import clean_text, err
from app.services.questionnaires import engagement as questionnaires

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT
MAX_AT_ONCE = 200


@dataclass(frozen=True)
class Entry:
    """What the auditor writes about one control."""

    status: ComplianceStatus
    justification: str
    recommendation: str | None = None
    evidence_ids: Sequence[uuid.UUID] = ()
    document_ids: Sequence[uuid.UUID] = ()
    answer_ids: Sequence[uuid.UUID] = ()
    observations: Sequence[sources.Observation] = ()
    evidence_refs: list[dict[str, str]] = field(default_factory=list)
    finding_refs: list[dict[str, str]] = field(default_factory=list)


def latest(db: Session, audit: Audit, framework: str | None = None) -> list[ComplianceAssessment]:
    """The current assessment of each control."""
    a = ComplianceAssessment
    stmt = (
        select(a)
        .where(a.audit_id == audit.id, a.organization_id == audit.client_organization_id)
        .ext(distinct_on(a.framework, a.control_id))
        .order_by(a.framework, a.control_id, a.assessed_at.desc(), a.id.desc())
    )
    return list(db.scalars(stmt.where(a.framework == framework) if framework else stmt))


def _open(db: Session, audit: Audit) -> None:
    lists.lock(db, audit.id)
    db.refresh(audit)
    if audit.status in TERMINAL_STATUSES:
        raise err("compliance.audit_closed")


def assess(
    db: Session,
    audit: Audit,
    actor: uuid.UUID,
    *,
    framework: str,
    list_id: str | None,
    control_ids: Sequence[str],
    entry: Entry,
    seen: dict[str, uuid.UUID | None] | None = None,
) -> list[ComplianceAssessment]:
    """One conclusion on one or several controls. ``seen``: the assessment the auditor
    had in front of them; a newer one by a colleague is not replaced unread."""
    _open(db, audit)
    ref, is_fixed = lists.choose(db, audit, framework, list_id)
    known = {c.id for c in lists.assessable(lists.controls_of(db, ref))}
    if not set(control_ids) <= known:
        raise err("compliance.unknown_control", UNPROCESSABLE)
    recommendation = clean_text(entry.recommendation)
    if entry.status in NON_COMPLIANCE and recommendation is None:
        raise err("compliance.recommendation_required", UNPROCESSABLE)
    current = {a.control_id: a for a in latest(db, audit, framework)}
    if seen is not None and any(
        (current[c].id if c in current else None) != seen[c] for c in control_ids
    ):
        raise err("compliance.changed_meanwhile")
    catalog_id = ref.catalog.id if ref.catalog else None
    rows: list[tuple[ComplianceAssessment, list[ComplianceAssessmentSource]]] = []
    for control_id in dict.fromkeys(control_ids):
        if ref.catalog is None:
            official = catalogs.latest_official(db, framework, control_id)
            catalog_id = official.id if official else None
        at = utcnow()
        if control_id in current:  # the latest is the one with the latest time
            at = max(at, current[control_id].assessed_at + timedelta(microseconds=1))
        row = ComplianceAssessment(
            id=uuid.uuid4(),
            audit_id=audit.id,
            organization_id=audit.client_organization_id,
            catalog_id=catalog_id,
            catalog_version=ref.version_key,
            framework=framework,
            framework_version=ref.version,
            control_id=control_id,
            applicable=entry.status != ComplianceStatus.NOT_APPLICABLE,
            status=entry.status,
            justification=entry.justification,
            recommendation=recommendation,
            evidence_refs=entry.evidence_refs,
            finding_refs=entry.finding_refs,
            assessed_by_user_id=actor,
            assessed_at=at,
        )
        used = sources.rows_for(
            db,
            row,
            audit,
            evidence_ids=entry.evidence_ids,
            document_ids=entry.document_ids,
            answer_ids=entry.answer_ids,
            observations=entry.observations,
        )
        if entry.status in NEEDS_SOURCE and not used:
            raise err("compliance.source_required", UNPROCESSABLE)
        rows.append((row, used))
    if not is_fixed or not _is_recorded(db, audit, framework):
        lists.fix(db, audit, ref, actor)
    db.add_all(row for row, _ in rows)
    db.flush()
    db.add_all(s for _, used in rows for s in used)
    db.flush()
    return [row for row, _ in rows]


def _is_recorded(db: Session, audit: Audit, framework: str) -> bool:
    """False for an audit that began before Sprint 17: its list is known, not written."""
    return bool(
        db.scalar(
            select(AuditControlList.id).where(
                AuditControlList.audit_id == audit.id, AuditControlList.framework == framework
            )
        )
    )


# --- the team's pages ------------------------------------------------------------------------


@dataclass(frozen=True)
class ControlState:
    control: Control
    assessment: ComplianceAssessment | None
    used: list[sources.Used]
    documents: int = 0
    answers: int = 0
    shared: Any = None  # an earlier non-compliance the client showed to this audit

    @property
    def status(self) -> ComplianceStatus:
        return self.assessment.status if self.assessment else ComplianceStatus.NOT_ASSESSED

    @property
    def no_source(self) -> bool:
        return self.status in NEEDS_SOURCE and not self.used

    @property
    def source_problem(self) -> bool:
        return any(u.problem for u in self.used)


@dataclass
class FrameworkState:
    key: str
    name: str
    in_scope: bool
    fixed: bool
    lists: list[ControlList]
    current: ControlList | None
    controls: list[ControlState] = field(default_factory=list)  # headings included

    @property
    def assessable(self) -> list[ControlState]:
        ids = {c.id for c in lists.assessable(s.control for s in self.controls)}
        return [s for s in self.controls if s.control.id in ids]

    @property
    def total(self) -> int:
        return len(self.assessable)

    @property
    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(ComplianceStatus, 0)
        for s in self.assessable:
            out[s.status] += 1
        return {k.value: v for k, v in out.items()}

    @property
    def assessed(self) -> int:
        """Not applicable, with its reason, is a conclusion too."""
        return sum(s.status != ComplianceStatus.NOT_ASSESSED for s in self.assessable)


def frameworks(
    db: Session, audit: Audit, *, only: str | None = None, list_id: str | None = None
) -> list[FrameworkState]:
    """The frameworks of the approved scope, and any other the audit has assessed."""
    scope = lists.scope_frameworks(db, audit.id)
    fixed = lists.fixed(db, audit)
    options = lists.usable(db, audit)
    keys = [only] if only else sorted(set(scope) | set(fixed))
    current: dict[str, dict[str, ComplianceAssessment]] = defaultdict(dict)
    rows = latest(db, audit, only)
    for a in rows:
        current[a.framework][a.control_id] = a
    used = sources.of(db, audit, rows)
    documents = _linked_documents(db, audit)
    answers = questionnaires.control_counts(db, audit)
    shared = shared_entries(db, audit)
    out = []
    for key in keys:
        choice = [fixed[key]] if key in fixed else options.get(key, [])
        ref = next((c for c in choice if c.id == list_id), choice[0] if choice else None)
        state = FrameworkState(
            key,
            ref.name if ref else lists.framework_name(key),
            key in scope,
            key in fixed,
            choice,
            ref,
        )
        if ref is not None:
            for c in lists.controls_of(db, ref):
                now = current[key].get(c.id)
                state.controls.append(
                    ControlState(
                        c,
                        now,
                        used.get(now.id, []) if now else [],
                        documents.get((key, c.id), 0),
                        answers.get((key, c.id), 0),
                        shared.get(requirement_key(key, c.id, ref.owner_id)),
                    )
                )
        out.append(state)
    return out


def _linked_documents(db: Session, audit: Audit) -> dict[tuple[str, str], int]:
    ln = LibraryEvidenceLink
    return {
        (fw, cid): n
        for fw, cid, n in db.execute(
            select(ln.framework, ln.control_id, func.count())
            .join(LibraryShare, LibraryShare.id == ln.share_id)
            .where(
                ln.audit_id == audit.id,
                ln.kind == LinkKind.COMPLIANCE,
                ln.removed_at.is_(None),
                LibraryShare.status == ShareStatus.ACTIVE,
            )
            .group_by(ln.framework, ln.control_id)
        )
        if fw and cid
    }


def shared_entries(db: Session, audit: Audit) -> dict[str, Any]:
    """Earlier non-compliances the client showed to this audit, by what they are about."""
    from app.services.fixes import following

    shown = {v.entry_id: v for v in following.shared_with(db, audit)}
    if not shown:
        return {}
    return {
        e.identity: shown[e.id]
        for e in db.scalars(
            select(ClientFix).where(
                ClientFix.id.in_(shown),
                ClientFix.kind == FixKind.COMPLIANCE,
                ClientFix.organization_id == audit.client_organization_id,
            )
        )
    }


def history(
    db: Session, audit: Audit, framework: str, control_id: str
) -> list[ComplianceAssessment]:
    a = ComplianceAssessment
    return list(
        db.scalars(
            select(a)
            .where(
                a.audit_id == audit.id,
                a.organization_id == audit.client_organization_id,
                a.framework == framework,
                a.control_id == control_id,
            )
            .order_by(a.assessed_at.desc(), a.id.desc())
        )
    )


@dataclass(frozen=True)
class Related:
    """A control of another framework, as somebody mapped it. Information only."""

    framework: str
    version: str
    control_id: str
    relation: str
    rationale: str


def related(db: Session, audit: Audit, ref: ControlList, control_id: str) -> list[Related]:
    """Correspondences written by the platform or by this audit firm."""
    c, m = ComplianceCatalog, ComplianceMapping
    if ref.catalog is not None:
        mine = [ref.catalog.id]
    else:
        mine = list(
            db.scalars(
                select(c.id).where(c.framework == ref.framework, c.organization_id.is_(None))
            )
        )
    if not mine:
        return []
    out = []
    for row in db.scalars(
        select(m)
        .where(
            m.organization_id.is_(None) | (m.organization_id == audit.provider_organization_id),
            (m.from_catalog_id.in_(mine) & (m.from_control_id == control_id))
            | (m.to_catalog_id.in_(mine) & (m.to_control_id == control_id)),
        )
        .order_by(m.created_at, m.id)
    ):
        forward = row.from_catalog_id in mine and row.from_control_id == control_id
        other = db.get(c, row.to_catalog_id if forward else row.from_catalog_id)
        if other is None or other.organization_id not in (None, audit.provider_organization_id):
            continue
        relation = row.relation
        if not forward:
            relation = {"SUBSET": "SUPERSET", "SUPERSET": "SUBSET"}.get(relation, relation)
        out.append(
            Related(
                other.name,
                other.version,
                row.to_control_id if forward else row.from_control_id,
                relation,
                row.rationale,
            )
        )
    return out


def unassessed(f: FrameworkState) -> Unassessed | None:
    """Why the framework as a whole has no conclusion."""
    if f.current is None:
        return Unassessed.NO_LIST
    return Unassessed.NOT_ASSESSED if f.assessed == 0 else None


# --- before completion -----------------------------------------------------------------------


@dataclass(frozen=True)
class Before:
    key: str
    name: str
    unassessed: Unassessed | None  # the framework as a whole has no conclusion
    total: int
    not_assessed: list[Control]
    no_source: list[Control]
    source_problem: list[Control]
    gaps: list[tuple[ControlState, bool]]  # and whether the client has read it in a report


def before_completion(db: Session, audit: Audit) -> list[Before]:
    """What the lead and the reviewer read first. A list, not a condition."""
    if audit.status in TERMINAL_STATUSES:
        return []
    told = {g.assessment.id for g in published.gaps(db, [audit.id])}
    out = []
    for f in frameworks(db, audit):
        rows = f.assessable
        out.append(
            Before(
                f.key,
                f.name,
                unassessed(f),
                f.total,
                [s.control for s in rows if s.status == ComplianceStatus.NOT_ASSESSED],
                [s.control for s in rows if s.no_source],
                [s.control for s in rows if s.source_problem],
                [
                    (s, s.assessment is not None and s.assessment.id in told)
                    for s in rows
                    if s.status in NON_COMPLIANCE
                ],
            )
        )
    return out
