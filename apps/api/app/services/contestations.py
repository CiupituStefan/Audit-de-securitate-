"""Formal contestation of findings (Sprint 11, R51).

Client side: a client administrator, or the owner of the item's remediation, contests a
confirmed technical finding or vulnerability match, adds evidence, answers the team's
single request for more evidence, or withdraws.

Provider side: the audit team writes a reasoned response; an independent reviewer of the
team (never the lead auditor, the person who confirmed the item or the author of the
response) decides. An upheld contestation picks one change from a closed set, applied in
the same transaction by the services that own the item. Opening, responding, dismissing
or withdrawing never changes the item, a risk or a compliance assessment. Nothing is
decided when a deadline passes.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

from fastapi import status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.audit_domain import TERMINAL_STATUSES, NotificationKind, TeamRole
from app.core.contestations import (
    CHANGES,
    CONTESTABLE_FINDING,
    CONTESTABLE_VULN,
    CONTESTED_REJECT_FINDING,
    CONTESTED_REJECT_VULN,
    DECISION_DAYS,
    DECISIONS,
    MAX_EXTENSION_DAYS,
    MAX_FILES,
    NOTE_MIN,
    OPEN_CONTEST,
    REASON_MIN,
    REMIND_WITHIN_DAYS,
    RESPONSE_DAYS,
    STATEMENT_MIN,
    TEXT_MAX,
    ChangeKind,
    ContestStatus,
    Grounds,
    Stage,
    TargetKind,
    label,
    lower_severity,
)
from app.core.errors import not_found
from app.core.operations import FileOwnerKind
from app.core.rbac import Permission, Role
from app.core.reports import FINAL_STATUSES, ReportKind
from app.core.technical import FindingStatus, Severity
from app.core.vuln import ExceptionKind, RemediationPriority, VulnStatus
from app.db.base import utcnow
from app.models import (
    Asset,
    Audit,
    AuditEvent,
    ContestationDocument,
    ContestationEvent,
    FindingContestation,
    LibraryDocument,
    LibraryDocumentVersion,
    LibraryShare,
    OperationFile,
    Remediation,
    Report,
    ReportVersion,
    TechnicalFinding,
    User,
    VulnerabilityMatch,
)
from app.services import notifications
from app.services.engagement_access import AuditAccess
from app.services.operations.common import check_version, clean_text, err, lock_idempotency
from app.services.technical import findings as finding_svc
from app.services.vuln import workflow as vuln_wf

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT
FORBIDDEN = status.HTTP_403_FORBIDDEN
RESPONDERS = (TeamRole.LEAD_AUDITOR, TeamRole.AUDITOR, TeamRole.COMPLIANCE_SPECIALIST)
# Reports that present findings to the client: once their latest version is approved,
# the findings are final.
FINDING_REPORTS = (ReportKind.EXECUTIVE, ReportKind.TECHNICAL)

Item = TechnicalFinding | VulnerabilityMatch


@dataclass(frozen=True)
class Change:
    """The reviewer's choice for an upheld contestation (validated by the schema)."""

    kind: ChangeKind
    severity: Severity | None = None
    priority: RemediationPriority | None = None
    exception: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def link(c: FindingContestation) -> str:
    return f"/app/audits/{c.audit_id}/contestations/{c.id}"


def lock_audit(db: Session, audit_id: uuid.UUID) -> None:
    """Serialises opening a contestation, numbering and the report approval gate: a
    contestation cannot slip in while a report is being approved (and the reverse)."""
    db.execute(
        select(func.pg_advisory_xact_lock(func.hashtextextended(f"contestations:{audit_id}", 0)))
    )


def _text(value: str | None, minimum: int, where: str) -> str:
    v = clean_text(value)
    if v is None or len(v) < minimum:
        raise err("contestation.text_too_short", UNPROCESSABLE, where=where, minimum=minimum)
    if len(v) > TEXT_MAX:
        raise err("contestation.text_too_long", UNPROCESSABLE, where=where, maximum=TEXT_MAX)
    return v


def _optional(value: str | None, where: str) -> str | None:
    v = clean_text(value)
    return None if v is None else _text(v, 1, where)


def _event(
    db: Session,
    c: FindingContestation,
    action: str,
    actor: uuid.UUID | None,
    side: str,
    *,
    before: ContestStatus | None = None,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        ContestationEvent(
            contestation_id=c.id,
            action=action,
            actor_user_id=actor,
            actor_side=side,
            from_status=before.value if before else None,
            to_status=c.status.value,
            note=note,
            details=details or {},
        )
    )


def _require_audit_open(audit: Audit) -> None:
    if audit.status in TERMINAL_STATUSES:
        raise err("audit.closed")


def _require_status(c: FindingContestation, *allowed: ContestStatus) -> None:
    if c.status not in allowed:
        raise err("contestation.invalid_status", current=c.status.value)


def history(db: Session, c: FindingContestation) -> list[ContestationEvent]:
    return list(
        db.scalars(
            select(ContestationEvent)
            .where(ContestationEvent.contestation_id == c.id)
            .order_by(ContestationEvent.created_at, ContestationEvent.id)
        )
    )


def documents_of(db: Session, c: FindingContestation) -> list[ContestationDocument]:
    return list(
        db.scalars(
            select(ContestationDocument)
            .where(ContestationDocument.contestation_id == c.id)
            .order_by(ContestationDocument.added_at, ContestationDocument.id)
        )
    )


def document_versions(
    db: Session, share: LibraryShare
) -> tuple[LibraryDocument, LibraryDocumentVersion]:
    from app.services.library import engagement as lib_eng

    return lib_eng.doc_of(db, share), lib_eng.version_of(db, share)


def load(
    db: Session, access: AuditAccess, contestation_id: uuid.UUID, *, lock: bool = False
) -> FindingContestation:
    stmt = select(FindingContestation).where(
        FindingContestation.id == contestation_id,
        FindingContestation.audit_id == access.audit.id,
        FindingContestation.client_organization_id == access.audit.client_organization_id,
    )
    if lock:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    c = db.scalar(stmt)
    if c is None:
        raise not_found()
    return c


def listing(
    db: Session, access: AuditAccess, statuses: Sequence[ContestStatus] | None
) -> list[FindingContestation]:
    stmt = select(FindingContestation).where(
        FindingContestation.audit_id == access.audit.id,
        FindingContestation.client_organization_id == access.audit.client_organization_id,
    )
    if statuses:
        stmt = stmt.where(FindingContestation.status.in_(list(statuses)))
    return list(db.scalars(stmt.order_by(FindingContestation.number.desc())))


# ---------------------------------------------------------------------------
# Who may contest, and what
# ---------------------------------------------------------------------------


def _load_item(
    db: Session, access: AuditAccess, kind: TargetKind, target_id: uuid.UUID, *, lock: bool = False
) -> Item:
    """The item of this audit as the client may see it, otherwise 404."""
    org = access.audit.client_organization_id
    item: Item | None
    if kind == TargetKind.FINDING:
        stmt = select(TechnicalFinding).where(
            TechnicalFinding.id == target_id,
            TechnicalFinding.audit_id == access.audit.id,
            TechnicalFinding.organization_id == org,
        )
        item = db.scalar(
            stmt.with_for_update().execution_options(populate_existing=True) if lock else stmt
        )
        visible = item is not None and item.status in CONTESTED_REJECT_FINDING
    else:
        vstmt = select(VulnerabilityMatch).where(
            VulnerabilityMatch.id == target_id,
            VulnerabilityMatch.audit_id == access.audit.id,
            VulnerabilityMatch.organization_id == org,
        )
        item = db.scalar(
            vstmt.with_for_update().execution_options(populate_existing=True) if lock else vstmt
        )
        visible = item is not None and item.status in CONTESTED_REJECT_VULN
    if item is None or not visible:
        raise not_found()
    return item


def _owned_matches(db: Session, user_id: uuid.UUID, ids: Iterable[uuid.UUID]) -> set[uuid.UUID]:
    wanted = list(ids)
    if not wanted:
        return set()
    return set(
        db.scalars(
            select(Remediation.match_id).where(
                Remediation.match_id.in_(wanted), Remediation.owner_user_id == user_id
            )
        )
    )


def _may_contest(access: AuditAccess, owned: bool) -> bool:
    """A client administrator, or the client member who owns the item's remediation (a
    read-only viewer never)."""
    if access.client_role is None or not access.link_active:
        return False
    return access.can(Permission.FINDING_CONTEST) or (owned and access.client_role != Role.VIEWER)


def report_final(db: Session, audit_id: uuid.UUID) -> bool:
    """The latest version of a report that presents the findings is approved (or later)."""
    latest = (
        select(ReportVersion.report_id, func.max(ReportVersion.number).label("number"))
        .join(Report, Report.id == ReportVersion.report_id)
        .where(Report.audit_id == audit_id, Report.kind.in_(FINDING_REPORTS))
        .group_by(ReportVersion.report_id)
        .subquery()
    )
    return (
        db.scalar(
            select(ReportVersion.id)
            .join(
                latest,
                (ReportVersion.report_id == latest.c.report_id)
                & (ReportVersion.number == latest.c.number),
            )
            .where(ReportVersion.status.in_(list(FINAL_STATUSES)))
            .limit(1)
        )
        is not None
    )


def _reviewed_at(item: Item) -> datetime | None:
    return item.reviewed_at if isinstance(item, TechnicalFinding) else item.decided_at


def _column(kind: TargetKind) -> Any:
    return (
        FindingContestation.finding_id
        if kind == TargetKind.FINDING
        else FindingContestation.match_id
    )


def _decided_after_review(rows: Iterable[FindingContestation], item: Item) -> bool:
    """The decision is final: the same item can be contested again only after the team
    reviewed it again."""
    reviewed = _reviewed_at(item)
    return any(
        c.status in DECISIONS
        and c.decided_at is not None
        and (reviewed is None or reviewed <= c.decided_at)
        for c in rows
    )


@dataclass(frozen=True)
class ItemState:
    open_id: uuid.UUID | None
    open_label: str | None
    can_contest: bool


def item_states(
    db: Session, access: AuditAccess, kind: TargetKind, items: Sequence[Item]
) -> dict[uuid.UUID, ItemState]:
    """Badge and "Contest" hint for a list of findings or matches (two or three queries
    whatever the size). A hint only: :func:`open_contestation` checks everything again."""
    if not items:
        return {}
    ids = [i.id for i in items]
    column = _column(kind)
    rows: dict[uuid.UUID, list[FindingContestation]] = {i: [] for i in ids}
    for c in db.scalars(
        select(FindingContestation).where(
            FindingContestation.audit_id == access.audit.id, column.in_(ids)
        )
    ):
        rows[c.finding_id or c.match_id].append(c)  # type: ignore[index]
    possible = access.client_role is not None and access.audit.status not in TERMINAL_STATUSES
    owned: set[uuid.UUID] = set()
    if possible and kind == TargetKind.VULNERABILITY:
        owned = _owned_matches(db, access.auth.user.id, ids)
    if possible and (owned or _may_contest(access, False)):
        possible = not report_final(db, access.audit.id)
    contestable: frozenset[Any] = (
        CONTESTABLE_FINDING if kind == TargetKind.FINDING else CONTESTABLE_VULN
    )
    out = {}
    for item in items:
        opened = next((c for c in rows[item.id] if c.status in OPEN_CONTEST), None)
        out[item.id] = ItemState(
            open_id=opened.id if opened else None,
            open_label=label(opened.number) if opened else None,
            can_contest=(
                possible
                and opened is None
                and item.status in contestable
                and _may_contest(access, item.id in owned)
                and not _decided_after_review(rows[item.id], item)
            ),
        )
    return out


def open_targets(db: Session, audit_id: uuid.UUID) -> set[uuid.UUID]:
    """Ids of the findings and matches with an open contestation (risk register badge)."""
    return {
        target
        for pair in db.execute(
            select(FindingContestation.finding_id, FindingContestation.match_id).where(
                FindingContestation.audit_id == audit_id,
                FindingContestation.status.in_(list(OPEN_CONTEST)),
            )
        )
        for target in pair
        if target is not None
    }


def _confirmer(db: Session, item: Item) -> uuid.UUID | None:
    """Who confirmed the item. A finding's ``reviewed_by`` follows every later review, so
    the confirmation is read from the audit log first."""
    if isinstance(item, VulnerabilityMatch):
        return item.decided_by_user_id
    logged = db.scalar(
        select(AuditEvent.actor_user_id)
        .where(
            AuditEvent.action == "technical.finding_review",
            AuditEvent.target_id == str(item.id),
            AuditEvent.outcome == "success",
            AuditEvent.details["to"].astext == FindingStatus.CONFIRMED.value,
        )
        .order_by(AuditEvent.id.desc())
        .limit(1)
    )
    if logged is not None and db.get(User, logged) is not None:
        return logged
    return item.reviewed_by_user_id


def _target_label(db: Session, item: Item) -> str:
    if isinstance(item, TechnicalFinding):
        meta = finding_svc.RULES.get(item.rule_id)
        title = item.external_title or (meta.title if meta else item.rule_id)
        return f"{title} — {item.target}"[:300]
    asset = db.get(Asset, item.asset_id)
    return f"{item.vulnerability.cve_id} — {asset.name if asset else item.product}"[:300]


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------


def _params(audit: Audit, c: FindingContestation) -> dict[str, str]:
    return {
        "reference": audit.reference,
        "contestation": label(c.number),
        "item": c.target_label,
    }


def _client_users(db: Session, c: FindingContestation) -> list[User]:
    users = notifications.org_users_with(db, c.client_organization_id, Permission.FINDING_CONTEST)
    author = db.get(User, c.created_by_user_id) if c.created_by_user_id else None
    return [*users, *([author] if author is not None and author.is_active else [])]


def _reviewers(db: Session, audit: Audit) -> list[User]:
    return [
        u
        for u in notifications.team_users(db, audit.id, [TeamRole.REVIEWER])
        if u.id != audit.lead_auditor_id
    ]


def _notify(
    db: Session,
    audit: Audit,
    c: FindingContestation,
    users: list[User],
    kind: NotificationKind,
    actor: uuid.UUID | None,
    suffix: str = "",
    **params: str,
) -> int:
    return notifications.notify(
        db,
        users,
        kind,
        dedupe_key=f"{kind.value}:{c.id}{suffix}",
        audit_id=audit.id,
        params={**_params(audit, c), **params},
        link=link(c),
        actor_id=actor,
    )


# ---------------------------------------------------------------------------
# Client side
# ---------------------------------------------------------------------------


def open_contestation(
    db: Session,
    access: AuditAccess,
    ctx: Any,
    *,
    kind: TargetKind,
    target_id: uuid.UUID,
    grounds: Grounds,
    statement: str,
    proposed_outcome: str | None,
    idempotency_key: str | None,
) -> tuple[FindingContestation, bool]:
    """Returns ``(contestation, created)``. The item itself is not changed."""
    audit, actor = access.audit, access.auth.user.id
    item = _load_item(db, access, kind, target_id)
    owned = kind == TargetKind.VULNERABILITY and bool(_owned_matches(db, actor, [item.id]))
    if not _may_contest(access, owned):
        access.require(Permission.FINDING_CONTEST, db, ctx)  # records the denial
        raise err("auth.forbidden", FORBIDDEN)
    if idempotency_key:
        lock_idempotency(db, f"contestation:{audit.id}", actor, idempotency_key)
        existing = db.scalar(
            select(FindingContestation).where(
                FindingContestation.audit_id == audit.id,
                FindingContestation.created_by_user_id == actor,
                FindingContestation.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing, False
    statement = _text(statement, STATEMENT_MIN, "statement")
    proposed_outcome = _optional(proposed_outcome, "proposed_outcome")
    lock_audit(db, audit.id)
    db.refresh(audit)
    _require_audit_open(audit)
    item = _load_item(db, access, kind, target_id, lock=True)
    contestable: frozenset[Any] = (
        CONTESTABLE_FINDING if kind == TargetKind.FINDING else CONTESTABLE_VULN
    )
    if item.status not in contestable:
        raise err("contestation.not_contestable", current=item.status.value)
    if report_final(db, audit.id):
        raise err("contestation.report_final")
    previous = db.scalars(select(FindingContestation).where(_column(kind) == item.id)).all()
    if any(c.status in OPEN_CONTEST for c in previous):
        raise err("contestation.already_open")
    if _decided_after_review(previous, item):
        raise err("contestation.already_decided")
    number = (
        db.scalar(
            select(func.max(FindingContestation.number)).where(
                FindingContestation.audit_id == audit.id
            )
        )
        or 0
    ) + 1
    c = FindingContestation(
        audit_id=audit.id,
        client_organization_id=audit.client_organization_id,
        number=number,
        target_kind=kind,
        finding_id=item.id if kind == TargetKind.FINDING else None,
        match_id=item.id if kind == TargetKind.VULNERABILITY else None,
        target_label=_target_label(db, item),
        target_status=item.status.value,
        confirmed_by_user_id=_confirmer(db, item),
        grounds=grounds,
        statement=statement,
        proposed_outcome=proposed_outcome,
        created_by_user_id=actor,
        status=ContestStatus.OPEN,
        response_due_on=utcnow().date() + timedelta(days=RESPONSE_DAYS),
        idempotency_key=idempotency_key,
    )
    db.add(c)
    try:
        db.flush()
    except IntegrityError:
        raise err("contestation.already_open") from None
    _event(db, c, "opened", actor, "client", details={"grounds": grounds.value})
    _notify(
        db,
        audit,
        c,
        notifications.team_users(db, audit.id, RESPONDERS),
        NotificationKind.CONTESTATION_OPENED,
        actor,
        due=c.response_due_on.isoformat(),
    )
    return c, True


def is_author_side(access: AuditAccess, c: FindingContestation) -> bool:
    """Follow-up on the client side: the author or a client administrator."""
    return (
        access.client_role is not None
        and access.link_active
        and (access.auth.user.id == c.created_by_user_id or access.can(Permission.FINDING_CONTEST))
    )


def _require_author(access: AuditAccess, c: FindingContestation, db: Session, ctx: Any) -> None:
    if not is_author_side(access, c):
        access.require(Permission.FINDING_CONTEST, db, ctx)  # records the denial
        raise err("auth.forbidden", FORBIDDEN)


def require_evidence_allowed(
    db: Session, access: AuditAccess, c: FindingContestation, ctx: Any
) -> None:
    """Evidence may be added until the team responds."""
    _require_author(access, c, db, ctx)
    _require_audit_open(access.audit)
    _require_status(c, ContestStatus.OPEN, ContestStatus.MORE_INFO)
    count = (
        db.scalar(
            select(func.count(OperationFile.id)).where(
                OperationFile.owner_kind == FileOwnerKind.CONTESTATION,
                OperationFile.owner_id == c.id,
            )
        )
        or 0
    ) + len(documents_of(db, c))
    if count >= MAX_FILES:
        raise err("contestation.too_many_files", UNPROCESSABLE, maximum=MAX_FILES)


def record_upload(db: Session, c: FindingContestation, row: OperationFile) -> None:
    c.version += 1
    _event(
        db,
        c,
        "evidence_added",
        row.uploaded_by_user_id,
        "client",
        before=c.status,
        details={"file_id": str(row.id), "filename": row.filename, "sha256": row.sha256},
    )


def add_document(
    db: Session, access: AuditAccess, c: FindingContestation, version_id: uuid.UUID, ctx: Any
) -> ContestationDocument:
    """Cite a version of the client library. It is shared with the audit under the
    library's own rules (a restricted document must already be shared and approved)."""
    from app.services.library import engagement as lib_eng

    require_evidence_allowed(db, access, c, ctx)
    doc, v, share = lib_eng.share_for_reuse(db, access, version_id, "contestation")
    db.flush()
    if any(d.share_id == share.id for d in documents_of(db, c)):
        raise err("contestation.document_exists")
    row = ContestationDocument(
        contestation_id=c.id,
        share_id=share.id,
        audit_id=c.audit_id,
        client_organization_id=c.client_organization_id,
        added_by_user_id=access.auth.user.id,
    )
    db.add(row)
    c.version += 1
    _event(
        db,
        c,
        "evidence_added",
        access.auth.user.id,
        "client",
        before=c.status,
        details={"document": f"DOC-{doc.number:03d}", "version": v.number, "sha256": v.sha256},
    )
    db.flush()
    return row


def reply(
    db: Session,
    access: AuditAccess,
    c: FindingContestation,
    ctx: Any,
    note: str,
    version: int | None,
) -> None:
    """The client's answer to the team's request for evidence; the response is due again
    in full."""
    _require_author(access, c, db, ctx)
    _require_audit_open(access.audit)
    check_version(c.version, version)
    _require_status(c, ContestStatus.MORE_INFO)
    c.info_reply = _text(note, NOTE_MIN, "note")
    c.info_replied_at = utcnow()
    c.status = ContestStatus.OPEN
    c.response_due_on = utcnow().date() + timedelta(days=RESPONSE_DAYS)
    c.version += 1
    actor = access.auth.user.id
    _event(
        db,
        c,
        "info_supplied",
        actor,
        "client",
        before=ContestStatus.MORE_INFO,
        note=c.info_reply,
    )
    _notify(
        db,
        access.audit,
        c,
        notifications.team_users(db, access.audit.id, RESPONDERS),
        NotificationKind.CONTESTATION_INFO_SUPPLIED,
        actor,
        due=c.response_due_on.isoformat(),
    )


def withdraw(
    db: Session,
    access: AuditAccess,
    c: FindingContestation,
    ctx: Any,
    note: str,
    version: int | None,
) -> None:
    _require_author(access, c, db, ctx)
    _require_audit_open(access.audit)
    check_version(c.version, version)
    _require_status(c, *OPEN_CONTEST)
    before = c.status
    c.withdraw_note = _text(note, NOTE_MIN, "note")
    c.withdrawn_at = utcnow()
    c.status = ContestStatus.WITHDRAWN
    c.version += 1
    actor = access.auth.user.id
    _event(db, c, "withdrawn", actor, "client", before=before, note=c.withdraw_note)
    audit = access.audit
    _notify(
        db,
        audit,
        c,
        [*notifications.team_users(db, audit.id, RESPONDERS), *_reviewers(db, audit)],
        NotificationKind.CONTESTATION_WITHDRAWN,
        actor,
    )


# ---------------------------------------------------------------------------
# Provider side
# ---------------------------------------------------------------------------


def request_info(
    db: Session, audit: Audit, c: FindingContestation, actor: uuid.UUID, note: str, version: int
) -> None:
    """Ask the client for more evidence, once. The team may still respond if the client
    does not answer, so a silent client cannot block the audit."""
    _require_audit_open(audit)
    check_version(c.version, version)
    _require_status(c, ContestStatus.OPEN)
    if c.info_requested_at is not None:
        raise err("contestation.info_already_requested")
    c.info_note = _text(note, REASON_MIN, "note")
    c.info_requested_at = utcnow()
    c.status = ContestStatus.MORE_INFO
    c.response_due_on = utcnow().date() + timedelta(days=RESPONSE_DAYS)
    c.version += 1
    _event(
        db,
        c,
        "info_requested",
        actor,
        "provider",
        before=ContestStatus.OPEN,
        note=c.info_note,
    )
    _notify(db, audit, c, _client_users(db, c), NotificationKind.CONTESTATION_INFO_REQUESTED, actor)


def respond(
    db: Session,
    audit: Audit,
    c: FindingContestation,
    actor: uuid.UUID,
    *,
    response: str,
    internal_note: str | None,
    version: int,
) -> None:
    _require_audit_open(audit)
    check_version(c.version, version)
    _require_status(c, ContestStatus.OPEN, ContestStatus.MORE_INFO)
    before = c.status
    c.response = _text(response, REASON_MIN, "response")
    c.response_internal_note = _optional(internal_note, "internal_note")
    c.responded_by_user_id = actor
    c.responded_at = utcnow()
    c.status = ContestStatus.RESPONDED
    c.decision_due_on = utcnow().date() + timedelta(days=DECISION_DAYS)
    c.version += 1
    _event(db, c, "responded", actor, "provider", before=before)
    _notify(
        db,
        audit,
        c,
        [*_client_users(db, c), *_reviewers(db, audit)],
        NotificationKind.CONTESTATION_RESPONDED,
        actor,
        due=c.decision_due_on.isoformat(),
    )


def extend(
    db: Session,
    access: AuditAccess,
    c: FindingContestation,
    *,
    stage: Stage,
    until: date,
    note: str,
    version: int,
) -> None:
    """The lead auditor may extend each deadline once, with a note."""
    if access.auth.user.id != access.audit.lead_auditor_id:
        raise err("contestation.lead_only", FORBIDDEN)
    _require_audit_open(access.audit)
    check_version(c.version, version)
    if stage == Stage.RESPONSE:
        _require_status(c, ContestStatus.OPEN, ContestStatus.MORE_INFO)
        current, used = c.response_due_on, c.response_extended
    else:
        _require_status(c, ContestStatus.RESPONDED)
        assert c.decision_due_on is not None
        current, used = c.decision_due_on, c.decision_extended
    if used:
        raise err("contestation.already_extended")
    base = max(current, utcnow().date())
    if not current < until <= base + timedelta(days=MAX_EXTENSION_DAYS) or until < base:
        raise err("contestation.invalid_extension", UNPROCESSABLE, days=MAX_EXTENSION_DAYS)
    note = _text(note, NOTE_MIN, "note")
    if stage == Stage.RESPONSE:
        c.response_due_on, c.response_extended = until, True
    else:
        c.decision_due_on, c.decision_extended = until, True
    c.version += 1
    _event(
        db,
        c,
        "deadline_extended",
        access.auth.user.id,
        "provider",
        before=c.status,
        note=note,
        details={"stage": stage.value, "from": current.isoformat(), "to": until.isoformat()},
    )


def four_eyes_conflict(db: Session, c: FindingContestation, user_id: uuid.UUID) -> bool:
    """The decider must not have confirmed the item, written the response or opened the
    contestation (the lead auditor is excluded by the permission itself)."""
    current: uuid.UUID | None = None
    if c.finding_id is not None:
        f = db.get(TechnicalFinding, c.finding_id)
        current = f.reviewed_by_user_id if f else None
    elif c.match_id is not None:
        m = db.get(VulnerabilityMatch, c.match_id)
        current = m.decided_by_user_id if m else None
    return user_id in (
        c.confirmed_by_user_id,
        c.responded_by_user_id,
        c.created_by_user_id,
        current,
    )


def _apply(
    db: Session,
    audit: Audit,
    c: FindingContestation,
    change: Change,
    note: str,
    actor: uuid.UUID,
) -> dict[str, Any]:
    """Apply the chosen change with the services that own the item. Returns the record
    kept on the contestation: ``{"kind", "from", "to"}`` plus what applies."""
    if change.kind not in CHANGES[c.target_kind]:
        raise err("contestation.change_not_applicable", UNPROCESSABLE, change=change.kind.value)
    reference = {"contestation_id": str(c.id), "contestation": label(c.number)}
    reason = f"[{label(c.number)}] {note}"
    out: dict[str, Any] = {"kind": change.kind.value}
    reject = change.kind in (ChangeKind.FALSE_POSITIVE, ChangeKind.OUT_OF_SCOPE)
    if c.finding_id is not None:
        finding = db.scalar(
            select(TechnicalFinding)
            .where(TechnicalFinding.id == c.finding_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        assert finding is not None
        if reject:
            out |= {"from": finding.status.value, "to": FindingStatus.REJECTED.value}
            if finding.status != FindingStatus.REJECTED:  # the team may have done it already
                finding_svc.apply_review(
                    finding, FindingStatus.REJECTED, reason, actor, contested=True
                )
            return out
        assert change.severity is not None
        if finding.status not in CONTESTED_REJECT_FINDING:
            raise err("contestation.not_contestable", current=finding.status.value)
        if not lower_severity(finding.severity, change.severity):
            raise err("contestation.not_lower", UNPROCESSABLE)
        out |= {"from": finding.severity.value, "to": change.severity.value}
        finding.severity = change.severity  # the status and the confirmer stay
        return out
    match = db.scalar(
        select(VulnerabilityMatch)
        .where(VulnerabilityMatch.id == c.match_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    assert match is not None
    if reject:
        out |= {"from": match.status.value, "to": VulnStatus.FALSE_POSITIVE.value}
        if match.status != VulnStatus.FALSE_POSITIVE:
            vuln_wf.decide(
                db,
                audit,
                match,
                VulnStatus.FALSE_POSITIVE,
                reason,
                actor,
                contested=True,
                details={**reference, "change": change.kind.value},
            )
        return out
    if match.status not in CONTESTED_REJECT_VULN:
        raise err("contestation.not_contestable", current=match.status.value)
    if change.kind == ChangeKind.PRIORITY:
        assert change.priority is not None
        before = vuln_wf.lower_remediation_priority(
            db, audit, match, change.priority, reason, actor, reference
        )
        return out | {"from": before.value, "to": change.priority.value}
    assert change.exception is not None
    exc = vuln_wf.request_exception(
        db,
        audit,
        match,
        actor,
        "provider",
        kind=ExceptionKind.COMPENSATING_CONTROL,
        reason=reason,
        **change.exception,
    )
    # A request only: it still needs the client's own four-eyes approval (Sprint 05).
    return out | {"from": None, "to": exc.status.value, "exception_id": str(exc.id)}


def decide(
    db: Session,
    audit: Audit,
    c: FindingContestation,
    actor: uuid.UUID,
    *,
    outcome: ContestStatus,
    note: str,
    internal_note: str | None,
    change: Change | None,
    version: int,
) -> None:
    """The independent reviewer's final decision (the caller checked the permission)."""
    _require_audit_open(audit)
    check_version(c.version, version)
    _require_status(c, ContestStatus.RESPONDED)
    if outcome not in DECISIONS:
        raise err("contestation.invalid_outcome", UNPROCESSABLE)
    if four_eyes_conflict(db, c, actor):
        raise err("contestation.four_eyes", FORBIDDEN)
    note = _text(note, REASON_MIN, "note")
    if (change is not None) != (outcome != ContestStatus.DISMISSED):
        raise err(
            "contestation.change_required" if change is None else "contestation.change_forbidden",
            UNPROCESSABLE,
        )
    c.change = _apply(db, audit, c, change, note, actor) if change is not None else None
    c.status = outcome
    c.decision_note = note
    c.decision_internal_note = _optional(internal_note, "internal_note")
    c.decided_by_user_id = actor
    c.decided_at = utcnow()
    c.version += 1
    _event(
        db,
        c,
        "decided",
        actor,
        "provider",
        before=ContestStatus.RESPONDED,
        note=note,
        details={"change": c.change} if c.change else {},
    )
    db.flush()
    _notify(
        db,
        audit,
        c,
        [*_client_users(db, c), *notifications.team_users(db, audit.id, RESPONDERS)],
        NotificationKind.CONTESTATION_DECIDED,
        actor,
        decision=outcome.value,
    )


# ---------------------------------------------------------------------------
# Report gate and report section
# ---------------------------------------------------------------------------


def open_count(db: Session, audit_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count(FindingContestation.id)).where(
                FindingContestation.audit_id == audit_id,
                FindingContestation.status.in_(list(OPEN_CONTEST)),
            )
        )
        or 0
    )


def approval_blocker(db: Session, v: ReportVersion) -> str | None:
    """Why a report version cannot be approved: an open contestation, or one opened or
    closed after the version was generated (its frozen content would be out of date)."""
    lock_audit(db, v.audit_id)
    if open_count(db, v.audit_id):
        return "contestations_open"
    changed = func.coalesce(
        FindingContestation.decided_at,
        FindingContestation.withdrawn_at,
        FindingContestation.created_at,
    )
    newer = db.scalar(
        select(FindingContestation.id)
        .where(FindingContestation.audit_id == v.audit_id, changed > v.generated_at)
        .limit(1)
    )
    return "contestations_newer" if newer is not None else None


def snapshot_section(db: Session, audit: Audit) -> list[dict[str, Any]]:
    """For the report: positions and outcomes, never internal notes, people or files."""
    rows = db.scalars(
        select(FindingContestation)
        .where(
            FindingContestation.audit_id == audit.id,
            FindingContestation.client_organization_id == audit.client_organization_id,
        )
        .order_by(FindingContestation.number)
    )
    return [
        {
            "reference": label(c.number),
            "target_kind": c.target_kind.value,
            "target_id": str(c.finding_id or c.match_id),
            "item": c.target_label,
            "grounds": c.grounds.value,
            "status": c.status.value,
            "opened_at": c.created_at.isoformat(),
            "decided_at": c.decided_at.isoformat() if c.decided_at else None,
            "statement": c.statement,
            "response": c.response,
            "reasoning": c.decision_note,
            "change": ({k: c.change.get(k) for k in ("kind", "from", "to")} if c.change else None),
        }
        for c in rows
    ]


# ---------------------------------------------------------------------------
# Dashboards and reminders
# ---------------------------------------------------------------------------

_WAITING_TEAM = (ContestStatus.OPEN, ContestStatus.MORE_INFO)


def _count(db: Session, audits: list[uuid.UUID], *where: Any) -> int:
    if not audits:
        return 0
    return (
        db.scalar(
            select(func.count(FindingContestation.id)).where(
                FindingContestation.audit_id.in_(audits), *where
            )
        )
        or 0
    )


def lead_counters(db: Session, audits: list[uuid.UUID], today: date) -> dict[str, int]:
    c = FindingContestation
    return {
        "contestations_to_answer": _count(db, audits, c.status == ContestStatus.OPEN),
        "contestations_overdue": _count(
            db,
            audits,
            or_(
                c.status.in_(_WAITING_TEAM) & (c.response_due_on < today),
                (c.status == ContestStatus.RESPONDED) & (c.decision_due_on < today),
            ),
        ),
    }


def to_decide(db: Session, audits: list[uuid.UUID], user_id: uuid.UUID) -> int:
    """Contestations waiting for a decision this reviewer may take."""
    if not audits:
        return 0
    c = FindingContestation
    # The same rule as ``four_eyes_conflict``, for all of them at once.
    people = (
        c.confirmed_by_user_id,
        c.responded_by_user_id,
        c.created_by_user_id,
        TechnicalFinding.reviewed_by_user_id,
        VulnerabilityMatch.decided_by_user_id,
    )
    return int(
        db.scalar(
            select(func.count())
            .select_from(c)
            .outerjoin(TechnicalFinding, TechnicalFinding.id == c.finding_id)
            .outerjoin(VulnerabilityMatch, VulnerabilityMatch.id == c.match_id)
            .where(
                c.audit_id.in_(audits),
                c.status == ContestStatus.RESPONDED,
                *(person.is_distinct_from(user_id) for person in people),
            )
        )
        or 0
    )


def client_open(db: Session, audits: list[uuid.UUID], user_id: uuid.UUID) -> int:
    """The user's own open contestations."""
    return _count(
        db,
        audits,
        FindingContestation.created_by_user_id == user_id,
        FindingContestation.status.in_(list(OPEN_CONTEST)),
    )


def due_reminders(db: Session, today: date) -> int:
    """Before a deadline: the team (response) or the reviewers (decision). After it: the
    lead auditor. Once per date; nothing is decided or closed."""
    sent = 0
    for c in db.scalars(
        select(FindingContestation)
        .where(FindingContestation.status.in_(list(OPEN_CONTEST)))
        .order_by(FindingContestation.created_at)
    ).all():
        audit = db.get(Audit, c.audit_id)
        assert audit is not None
        if audit.status in TERMINAL_STATUSES:
            continue
        deciding = c.status == ContestStatus.RESPONDED
        due = c.decision_due_on if deciding else c.response_due_on
        assert due is not None
        if due > today + timedelta(days=REMIND_WITHIN_DAYS):
            continue
        if due < today:
            kind = NotificationKind.CONTESTATION_OVERDUE
            users = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
        else:
            kind = NotificationKind.CONTESTATION_DUE
            users = (
                _reviewers(db, audit)
                if deciding
                else notifications.team_users(db, audit.id, RESPONDERS)
            )
        stage = Stage.DECISION if deciding else Stage.RESPONSE
        if _notify(
            db,
            audit,
            c,
            users,
            kind,
            None,
            f":{stage.value}:{due.isoformat()}",
            date=due.isoformat(),
        ):
            sent += 1
    return sent
