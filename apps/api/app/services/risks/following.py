"""Following a client's risks across audits (Sprint 14, R60).

* **Intake** (:func:`bring_in`): when an audit is completed, in the same transaction, the
  open risks the client could see in a *shared* register enter the client's list, or give
  a new assessment to the entry they came from. The same function brings in, at a client
  administrator's request, the risks of audits completed before.
* **Between audits**: the owner records progress, proposes a date and declares the
  treatment done; a client administrator decides dates, changes the owner and the plan.
  Nothing here writes a level or accepts a risk.
* **Next audit**: a client administrator shares entries with a running audit. The team
  sees those only, and picks some: each becomes an ordinary, unrated risk of that audit.
  Once the audit ends, the team keeps what it saw then, and nothing newer.

Every write that numbers, shares, merges or takes in entries holds the client's advisory
lock (:func:`lock_list`); entry rows are locked after it.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.core.audit_domain import TERMINAL_STATUSES, AuditStatus, NotificationKind, TeamRole
from app.core.client_risks import (
    ACTIVE,
    NOTE_MAX,
    NOTE_MIN,
    FollowStatus,
    FollowUpdateKind,
    ShareStatus,
    compare,
    entry_label,
    follow_status,
    reminder_step,
)
from app.core.rbac import Permission, has_permission
from app.core.risks import (
    CLIENT_VISIBLE_RISK,
    LEVEL_ORDER,
    AcceptanceStatus,
    OrgRiskLevel,
    RegisterStatus,
    RiskStatus,
    UpdateStatus,
)
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditRisk,
    ClientRisk,
    ClientRiskAssessment,
    ClientRiskEvent,
    ClientRiskShare,
    ClientRiskUpdate,
    Membership,
    Organization,
    RiskAcceptance,
    RiskMethodologyVersion,
    RiskRegister,
    User,
)
from app.services import notifications
from app.services.operations.common import check_version, clean_text, client_member, err
from app.services.risks import register as reg_svc

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT
LIST_LINK = "/app/client-risks"
TEXTS = ("title", "description", "threat", "vulnerability", "consequence", "existing_controls")
RUNNING = [s for s in AuditStatus if s not in TERMINAL_STATUSES]


def label(e: ClientRisk) -> str:
    return entry_label(e.number)


def link(e: ClientRisk) -> str:
    return f"{LIST_LINK}/{e.id}"


def lock_list(db: Session, org_id: uuid.UUID) -> None:
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"crk:{org_id}", 0))))


def _event(
    db: Session,
    e: ClientRisk,
    action: str,
    actor: uuid.UUID | None,
    side: str,
    *,
    from_status: str | None = None,
    to_status: str | None = None,
    note: str | None = None,
    **details: Any,
) -> None:
    db.add(
        ClientRiskEvent(
            client_risk_id=e.id,
            organization_id=e.organization_id,
            action=action,
            actor_user_id=actor,
            actor_side=side,
            from_status=from_status,
            to_status=to_status,
            note=note,
            details=details,
        )
    )
    db.flush()


def _params(e: ClientRisk) -> dict[str, str]:
    return {"risk": label(e), "title": e.title}


def managers(db: Session, org_id: uuid.UUID) -> list[User]:
    return notifications.org_users_with(db, org_id, Permission.CLIENT_RISK_MANAGE)


def active_owners(db: Session, org_id: uuid.UUID) -> set[uuid.UUID]:
    """Members who can act as the owner of a risk today."""
    rows = db.execute(
        select(User.id, Membership.role)
        .join(Membership, Membership.user_id == User.id)
        .where(
            Membership.organization_id == org_id,
            Membership.is_active.is_(True),
            User.is_active.is_(True),
        )
    )
    return {uid for uid, role in rows if has_permission(role, Permission.RISK_RESPOND)}


# --- intake --------------------------------------------------------------------------------


def _eligible(audit_ids: Any) -> Any:
    """Client-visible risks of shared registers. A closed one counts only when it answers
    for an entry the client already follows."""
    return (
        select(AuditRisk)
        .join(RiskRegister, RiskRegister.id == AuditRisk.register_id)
        .where(
            AuditRisk.audit_id.in_(audit_ids),
            RiskRegister.status == RegisterStatus.SHARED,
            AuditRisk.status.in_(list(CLIENT_VISIBLE_RISK)),
            (AuditRisk.status != RiskStatus.CLOSED) | AuditRisk.origin_client_risk_id.is_not(None),
            ~select(ClientRiskAssessment.id)
            .where(ClientRiskAssessment.audit_risk_id == AuditRisk.id)
            .exists(),
        )
    )


def _accepted_until(db: Session, r: AuditRisk) -> date | None:
    return db.scalar(
        select(RiskAcceptance.review_until)
        .where(RiskAcceptance.risk_id == r.id, RiskAcceptance.status == AcceptanceStatus.APPROVED)
        .order_by(RiskAcceptance.decided_at.desc())
        .limit(1)
    )


def _assess(
    db: Session,
    audit: Audit,
    e: ClientRisk,
    r: AuditRisk,
    version_id: uuid.UUID,
    actor: uuid.UUID | None,
    side: str,
    *,
    new: bool,
) -> None:
    previous = latest(db, [e.id]).get(e.id)
    level = reg_svc.effective_level(r)
    assert level is not None and r.inherent_level is not None  # CLIENT_VISIBLE_RISK is rated
    a = ClientRiskAssessment(
        client_risk_id=e.id,
        organization_id=e.organization_id,
        number=previous.number + 1 if previous else 1,
        audit_id=audit.id,
        audit_risk_id=r.id,
        level=level,
        inherent_level=r.inherent_level,
        residual_level=r.residual_level,
        outcome=r.status,
        closed_reason=r.closed_reason,
        methodology_version_id=version_id,
        assessed_at=audit.status_changed_at or utcnow(),
    )
    db.add(a)
    db.flush()  # before the entry: the database checks the outcome against it
    before = e.status
    for k in TEXTS:
        setattr(e, k, getattr(r, k))
    for k in ("treatment", "treatment_plan", "owner_user_id", "due_date"):
        value = getattr(r, k)
        if value is not None:
            setattr(e, k, value)
    e.status = follow_status(r.status)
    e.declared_done_at = None
    e.accepted_until = _accepted_until(db, r) if e.status == FollowStatus.ACCEPTED else None
    if not new:
        e.version += 1
    # A date proposed before this assessment no longer waits for a decision.
    pending = open_proposal(db, e)
    if pending is not None:
        pending.status = UpdateStatus.DECLINED
        pending.reviewed_at = utcnow()
    db.flush()
    _event(
        db,
        e,
        "create" if new else "assessment",
        actor,
        side,
        from_status=None if new else before.value,
        to_status=e.status.value,
        note=r.closed_reason,
        audit=audit.reference,
        risk=reg_svc.label(r),
        level=level.value,
        outcome=r.status.value,
    )


def bring_in(db: Session, audit: Audit, actor: uuid.UUID | None, *, side: str) -> int:
    """Take in what the completed audit concluded. Idempotent: a risk enters once."""
    assert audit.status == AuditStatus.COMPLETED
    org_id = audit.client_organization_id
    lock_list(db, org_id)
    risks = db.scalars(_eligible([audit.id]).order_by(AuditRisk.number)).all()
    if risks:
        reg = db.get(RiskRegister, risks[0].register_id)
        assert reg is not None
        number = (
            db.scalar(
                select(func.max(ClientRisk.number)).where(ClientRisk.organization_id == org_id)
            )
            or 0
        )
        for r in risks:
            e = (
                db.get(ClientRisk, r.origin_client_risk_id, with_for_update=True)
                if r.origin_client_risk_id
                else None
            )
            new = e is None
            if e is None:
                number += 1
                e = ClientRisk(
                    organization_id=org_id,
                    number=number,
                    title=r.title,
                    status=FollowStatus.OPEN,
                    version=1,
                )
                db.add(e)
                db.flush()
            _assess(db, audit, e, r, reg.methodology_version_id, actor, side, new=new)
        notifications.notify(
            db,
            managers(db, org_id),
            NotificationKind.CLIENT_RISKS_RECEIVED,
            dedupe_key=f"client_risks_received:{audit.id}",
            audit_id=audit.id,
            organization_id=org_id,
            params={"reference": audit.reference, "count": str(len(risks))},
            link=LIST_LINK,
            actor_id=actor,
        )
    return len(risks)


def on_audit_end(db: Session, audit: Audit) -> int:
    """Called inside the status change to COMPLETED or CANCELLED. The register's row lock
    waits for edits under way; later ones find the audit closed."""
    lock_list(db, audit.client_organization_id)
    reg_svc.register_of(db, audit, lock=True)
    # First freeze what the team saw: the assessments below would change it.
    for s, e in _shares_of(db, audit):
        s.seen = _seen(db, audit, e)
        if s.status == ShareStatus.SHARED:
            s.status = ShareStatus.UNUSED
            s.ended_at = utcnow()
            _event(db, e, "share_unused", None, "system", audit=audit.reference)
    db.flush()
    if audit.status != AuditStatus.COMPLETED:
        return 0
    # No name: the client's history does not say which auditor completed the audit.
    return bring_in(db, audit, None, side="provider")


@dataclass(frozen=True)
class Importable:
    audit: Audit
    provider: str
    risks: int


def importable(db: Session, org_id: uuid.UUID) -> list[Importable]:
    """Completed audits with risks the client has not brought in yet."""
    completed = select(Audit.id).where(
        Audit.client_organization_id == org_id, Audit.status == AuditStatus.COMPLETED
    )
    counts: dict[uuid.UUID, int] = defaultdict(int)
    for r in db.scalars(_eligible(completed)):
        counts[r.audit_id] += 1
    rows = db.execute(
        select(Audit, Organization.name)
        .join(Organization, Organization.id == Audit.provider_organization_id)
        .where(Audit.id.in_(counts))
        .order_by(Audit.status_changed_at, Audit.id)
    )
    return [Importable(a, name, counts[a.id]) for a, name in rows]


# --- reading -------------------------------------------------------------------------------


def entry_of(
    db: Session, org_id: uuid.UUID, entry_id: uuid.UUID, *, lock: bool = False
) -> ClientRisk | None:
    stmt = select(ClientRisk).where(ClientRisk.id == entry_id, ClientRisk.organization_id == org_id)
    if lock:
        stmt = stmt.with_for_update()
    return db.scalar(stmt)


def entries(db: Session, org_id: uuid.UUID) -> list[ClientRisk]:
    return list(
        db.scalars(
            select(ClientRisk)
            .where(ClientRisk.organization_id == org_id)
            .order_by(ClientRisk.number)
        )
    )


def assessments(
    db: Session, ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[ClientRiskAssessment]]:
    out: dict[uuid.UUID, list[ClientRiskAssessment]] = defaultdict(list)
    for a in db.scalars(
        select(ClientRiskAssessment)
        .where(ClientRiskAssessment.client_risk_id.in_(list(ids)))
        .order_by(ClientRiskAssessment.client_risk_id, ClientRiskAssessment.number)
    ):
        out[a.client_risk_id].append(a)
    return out


def latest(db: Session, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, ClientRiskAssessment]:
    return {k: v[-1] for k, v in assessments(db, ids).items()}


def merged_into(db: Session, e: ClientRisk) -> list[ClientRisk]:
    """Entries marked as the same risk as ``e``."""
    return list(
        db.scalars(
            select(ClientRisk).where(ClientRisk.merged_into_id == e.id).order_by(ClientRisk.number)
        )
    )


@dataclass(frozen=True)
class Step:
    """One assessment in the change over time of an entry."""

    entry: ClientRisk
    assessment: ClientRiskAssessment
    audit: Audit
    provider: str
    methodology: str  # id of the methodology version
    methodology_title: dict[str, str]
    methodology_number: int
    change: str | None  # against the previous level; the four levels only
    methodology_changed: bool


def timeline(db: Session, group: Sequence[ClientRisk]) -> list[Step]:
    by_id = {e.id: e for e in group}
    rows = db.execute(
        select(ClientRiskAssessment, Audit, Organization.name, RiskMethodologyVersion)
        .join(Audit, Audit.id == ClientRiskAssessment.audit_id)
        .join(Organization, Organization.id == Audit.provider_organization_id)
        .join(
            RiskMethodologyVersion,
            RiskMethodologyVersion.id == ClientRiskAssessment.methodology_version_id,
        )
        .where(ClientRiskAssessment.client_risk_id.in_(by_id))
        .order_by(ClientRiskAssessment.assessed_at, ClientRiskAssessment.number)
    ).all()
    out: list[Step] = []
    level: str | None = None
    method: uuid.UUID | None = None
    for a, audit, provider, version in rows:
        now = a.level.value
        out.append(
            Step(
                entry=by_id[a.client_risk_id],
                assessment=a,
                audit=audit,
                provider=provider,
                methodology=str(version.id),
                methodology_title=version.definition["title"],
                methodology_number=version.number,
                change=compare(level, now).value if level else None,
                methodology_changed=method is not None and method != version.id,
            )
        )
        level, method = now, version.id
    return out


def updates_of(db: Session, ids: Iterable[uuid.UUID]) -> list[ClientRiskUpdate]:
    return list(
        db.scalars(
            select(ClientRiskUpdate)
            .where(ClientRiskUpdate.client_risk_id.in_(list(ids)))
            .order_by(ClientRiskUpdate.created_at.desc(), ClientRiskUpdate.id)
        )
    )


def open_proposal(db: Session, e: ClientRisk) -> ClientRiskUpdate | None:
    return db.scalar(
        select(ClientRiskUpdate).where(
            ClientRiskUpdate.client_risk_id == e.id, ClientRiskUpdate.status == UpdateStatus.OPEN
        )
    )


def history(db: Session, e: ClientRisk) -> list[ClientRiskEvent]:
    return list(
        db.scalars(
            select(ClientRiskEvent)
            .where(ClientRiskEvent.client_risk_id == e.id)
            .order_by(ClientRiskEvent.created_at.desc(), ClientRiskEvent.id)
        )
    )


def shares_of_entry(db: Session, e: ClientRisk) -> list[tuple[ClientRiskShare, Audit, str]]:
    return [
        (s, a, n)
        for s, a, n in db.execute(
            select(ClientRiskShare, Audit, Organization.name)
            .join(Audit, Audit.id == ClientRiskShare.audit_id)
            .join(Organization, Organization.id == Audit.provider_organization_id)
            .where(ClientRiskShare.client_risk_id == e.id)
            .order_by(ClientRiskShare.shared_at.desc(), ClientRiskShare.id)
        )
    ]


def running_audits(db: Session, org_id: uuid.UUID) -> list[tuple[Audit, str]]:
    return [
        (a, n)
        for a, n in db.execute(
            select(Audit, Organization.name)
            .join(Organization, Organization.id == Audit.provider_organization_id)
            .where(Audit.client_organization_id == org_id, Audit.status.in_(RUNNING))
            .order_by(Audit.created_at.desc(), Audit.id)
        )
    ]


# --- between audits ------------------------------------------------------------------------


def _editable(e: ClientRisk) -> None:
    if e.merged_into_id is not None:
        raise err("client_risk.merged")
    if e.status == FollowStatus.CLOSED:
        raise err("client_risk.closed")


def _note(value: str) -> str:
    v = clean_text(value)
    if v is None or len(v) < NOTE_MIN:
        raise err("risk.note_required", UNPROCESSABLE)
    return v[:NOTE_MAX]


def add_update(
    db: Session,
    e: ClientRisk,
    actor: uuid.UUID,
    *,
    manager: bool,
    kind: FollowUpdateKind,
    body: str,
    proposed_due_date: date | None,
    expected: int | None,
) -> ClientRiskUpdate:
    """``e`` is locked. By the owner, or by a client administrator."""
    check_version(e.version, expected)
    if e.owner_user_id != actor and not manager:
        raise err("risk.not_owner", status.HTTP_403_FORBIDDEN)
    _editable(e)
    body = _note(body)
    current = e.status
    allowed = {
        FollowUpdateKind.PROGRESS: ACTIVE | {FollowStatus.ACCEPTED},
        FollowUpdateKind.DUE_DATE: {FollowStatus.OPEN},
        FollowUpdateKind.DONE: {FollowStatus.OPEN},
        FollowUpdateKind.REOPEN: {FollowStatus.DECLARED_DONE},
    }[kind]
    if current not in allowed:
        raise err("client_risk.not_now", current=current.value)
    if kind == FollowUpdateKind.DUE_DATE:
        if proposed_due_date is None:
            raise err("client_risk.date_required", UNPROCESSABLE)
        if proposed_due_date < date.today():
            raise err("risk.due_in_past", UNPROCESSABLE)
        if open_proposal(db, e) is not None:
            raise err("client_risk.proposal_open")
    else:
        proposed_due_date = None
    u = ClientRiskUpdate(
        client_risk_id=e.id,
        organization_id=e.organization_id,
        kind=kind,
        body=body,
        proposed_due_date=proposed_due_date,
        status=UpdateStatus.OPEN if kind == FollowUpdateKind.DUE_DATE else UpdateStatus.NOTED,
        author_user_id=actor,
    )
    db.add(u)
    if kind == FollowUpdateKind.DONE:
        e.status, e.declared_done_at = FollowStatus.DECLARED_DONE, utcnow()
    elif kind == FollowUpdateKind.REOPEN:
        e.status, e.declared_done_at = FollowStatus.OPEN, None
    e.version += 1
    db.flush()
    changed = e.status != current
    _event(
        db,
        e,
        kind.value,
        actor,
        "client",
        from_status=current.value if changed else None,
        to_status=e.status.value if changed else None,
        note=body,
        update_id=str(u.id),
        due_date=proposed_due_date.isoformat() if proposed_due_date else None,
    )
    if kind in (FollowUpdateKind.DUE_DATE, FollowUpdateKind.DONE):
        notifications.notify(
            db,
            managers(db, e.organization_id),
            NotificationKind.CLIENT_RISK_UPDATE,
            dedupe_key=f"client_risk_update:{u.id}",
            organization_id=e.organization_id,
            params=_params(e),
            link=link(e),
            actor_id=actor,
        )
    return u


def decide_date(
    db: Session,
    e: ClientRisk,
    u: ClientRiskUpdate,
    actor: uuid.UUID,
    *,
    apply: bool,
    note: str | None,
    expected: int | None,
) -> None:
    check_version(e.version, expected)
    if u.status != UpdateStatus.OPEN:
        raise err("risk.update_not_open")
    _editable(e)
    note = clean_text(note)
    if not apply and (note is None or len(note) < NOTE_MIN):
        raise err("risk.note_required", UNPROCESSABLE)
    before = e.due_date
    if apply:
        assert u.proposed_due_date is not None
        if u.proposed_due_date < date.today():
            raise err("risk.due_in_past", UNPROCESSABLE)
        e.due_date = u.proposed_due_date
    u.status = UpdateStatus.APPLIED if apply else UpdateStatus.DECLINED
    u.reviewed_by_user_id = actor
    u.reviewed_at = utcnow()
    u.review_note = note
    e.version += 1
    db.flush()
    _event(
        db,
        e,
        "date_accepted" if apply else "date_declined",
        actor,
        "client",
        note=note,
        update_id=str(u.id),
        before=before.isoformat() if before else None,
        due_date=u.proposed_due_date.isoformat() if u.proposed_due_date else None,
    )


def edit(
    db: Session,
    e: ClientRisk,
    actor: uuid.UUID,
    fields: dict[str, Any],
    expected: int | None,
    *,
    tell: bool = True,
) -> None:
    """Owner, plan and due date, by a client administrator."""
    check_version(e.version, expected)
    _editable(e)
    if "treatment_plan" in fields:
        fields["treatment_plan"] = clean_text(fields["treatment_plan"])
    changed = {k: v for k, v in fields.items() if getattr(e, k) != v}
    if not changed:
        return
    owner = changed.get("owner_user_id")
    if owner is not None and owner not in active_owners(db, e.organization_id):
        raise err("client_risk.invalid_owner", UNPROCESSABLE)
    due = changed.get("due_date")
    if due is not None and due < date.today():
        raise err("risk.due_in_past", UNPROCESSABLE)

    def shown(v: Any) -> Any:
        return v if v is None or isinstance(v, str) else str(v)

    before = {k: shown(getattr(e, k)) for k in changed}
    for k, v in changed.items():
        setattr(e, k, v)
    e.version += 1
    db.flush()
    _event(
        db,
        e,
        "update",
        actor,
        "client",
        before=before,
        after={k: shown(v) for k, v in changed.items()},
    )
    if owner is not None and tell:
        user = db.get(User, owner)
        notifications.notify(
            db,
            [user] if user else [],
            NotificationKind.CLIENT_RISK_ASSIGNED,
            dedupe_key=f"client_risk_assigned:{e.id}:{e.version}",
            organization_id=e.organization_id,
            params=_params(e),
            link=link(e),
            actor_id=actor,
        )


# --- the same risk twice -------------------------------------------------------------------


def _active_shares(db: Session, entry_ids: Iterable[uuid.UUID]) -> list[ClientRiskShare]:
    return list(
        db.scalars(
            select(ClientRiskShare)
            .join(Audit, Audit.id == ClientRiskShare.audit_id)
            .where(
                ClientRiskShare.client_risk_id.in_(list(entry_ids)),
                ClientRiskShare.status.in_([ShareStatus.SHARED, ShareStatus.PICKED]),
                Audit.status.in_(RUNNING),
            )
        )
    )


def merge(
    db: Session, e: ClientRisk, keep: ClientRisk, actor: uuid.UUID, expected: int | None
) -> None:
    """Mark ``e`` as the same risk as ``keep``. The one kept must hold the most recent
    assessment, so that marking never hides the current level or an open status."""
    check_version(e.version, expected)
    if e.id == keep.id:
        raise err("client_risk.same_entry", UNPROCESSABLE)
    if e.merged_into_id is not None or keep.merged_into_id is not None or merged_into(db, e):
        raise err("client_risk.merged")
    if _active_shares(db, [e.id]):
        raise err("client_risk.shared_now")
    of = assessments(db, [e.id, keep.id])
    mine, theirs = of[e.id], of[keep.id]
    if {a.audit_id for a in mine} & {a.audit_id for a in theirs}:
        raise err("client_risk.same_audit")
    if mine[-1].assessed_at > theirs[-1].assessed_at:
        raise err("client_risk.keep_latest", keep=label(e))
    e.merged_into_id = keep.id
    e.version += 1
    keep.version += 1
    db.flush()
    _event(db, e, "merge", actor, "client", entry=label(keep))
    _event(db, keep, "merge_received", actor, "client", entry=label(e))


def unmerge(db: Session, e: ClientRisk, actor: uuid.UUID, expected: int | None) -> None:
    check_version(e.version, expected)
    if e.merged_into_id is None:
        raise err("client_risk.not_merged")
    keep = db.get(ClientRisk, e.merged_into_id, with_for_update=True)
    assert keep is not None
    e.merged_into_id = None
    e.version += 1
    keep.version += 1
    db.flush()
    _event(db, e, "unmerge", actor, "client", entry=label(keep))
    _event(db, keep, "unmerge_received", actor, "client", entry=label(e))


# --- the next audit ------------------------------------------------------------------------


def share(
    db: Session, org_id: uuid.UUID, ids: Sequence[uuid.UUID], audit: Audit, actor: uuid.UUID
) -> int:
    """Show entries to the team of a running audit. Sharing twice changes nothing."""
    lock_list(db, org_id)
    db.refresh(audit)  # it may have ended while this request waited
    if audit.status in TERMINAL_STATUSES:
        raise err("client_risk.audit_ended")
    found = db.scalars(
        select(ClientRisk)
        .where(ClientRisk.id.in_(ids), ClientRisk.organization_id == org_id)
        .order_by(ClientRisk.number)
        .with_for_update()
    ).all()
    if len(found) != len(set(ids)):
        raise err("client_risk.unknown", UNPROCESSABLE)
    already = {s.client_risk_id for s in _active_shares(db, ids) if s.audit_id == audit.id}
    added = 0
    for e in found:
        _editable(e)
        if e.id in already:
            continue
        s = ClientRiskShare(
            client_risk_id=e.id,
            organization_id=org_id,
            audit_id=audit.id,
            status=ShareStatus.SHARED,
            shared_by_user_id=actor,
        )
        db.add(s)
        db.flush()
        _event(db, e, "share", actor, "client", audit=audit.reference, share_id=str(s.id))
        added += 1
    if added:
        notifications.notify(
            db,
            notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR]),
            NotificationKind.CLIENT_RISKS_SHARED,
            dedupe_key=f"client_risks_shared:{s.id}",
            audit_id=audit.id,
            params={"reference": audit.reference, "count": str(added)},
            link=reg_svc.link(audit),
            actor_id=actor,
        )
    return added


def withdraw(db: Session, e: ClientRisk, s: ClientRiskShare, actor: uuid.UUID) -> None:
    """``s`` is locked. Only until the team has used it."""
    if s.status != ShareStatus.SHARED:
        raise err("client_risk.not_withdrawable")
    audit = db.get(Audit, s.audit_id)
    assert audit is not None
    s.status = ShareStatus.WITHDRAWN
    s.ended_at = utcnow()
    s.ended_by_user_id = actor
    db.flush()
    _event(db, e, "withdraw", actor, "client", audit=audit.reference)


def _shares_of(db: Session, audit: Audit) -> list[tuple[ClientRiskShare, ClientRisk]]:
    """What the audit's team may see; never a withdrawn share."""
    return [
        (s, e)
        for s, e in db.execute(
            select(ClientRiskShare, ClientRisk)
            .join(ClientRisk, ClientRisk.id == ClientRiskShare.client_risk_id)
            .where(
                ClientRiskShare.audit_id == audit.id,
                ClientRiskShare.organization_id == audit.client_organization_id,
                ClientRiskShare.status != ShareStatus.WITHDRAWN,
            )
            .order_by(ClientRisk.number)
        )
    ]


def _seen(db: Session, audit: Audit, e: ClientRisk) -> dict[str, Any]:
    """An entry as the team of ``audit`` sees it: the risk, its earlier levels and what
    the client declared since the last one. Another audit firm is not named: only the
    audits of this firm carry a reference and a methodology."""
    steps = timeline(db, [e, *merged_into(db, e)])
    since = max((s.assessment.assessed_at for s in steps), default=None)
    owner = db.get(User, e.owner_user_id) if e.owner_user_id else None
    return {
        "label": label(e),
        **{k: getattr(e, k) for k in TEXTS},
        "status": e.status.value,
        "treatment": e.treatment.value if e.treatment else None,
        "treatment_plan": e.treatment_plan,
        "owner": owner.full_name if owner else None,
        "due_date": e.due_date.isoformat() if e.due_date else None,
        "accepted_until": e.accepted_until.isoformat() if e.accepted_until else None,
        "assessments": [
            {
                "level": s.assessment.level.value,
                "outcome": s.assessment.outcome.value,
                "assessed_on": s.assessment.assessed_at.date().isoformat(),
                "change": s.change,
                "methodology_changed": s.methodology_changed,
                "audit_reference": s.audit.reference if own else None,
                "methodology": (
                    {"title": s.methodology_title, "version": s.methodology_number} if own else None
                ),
            }
            for s in steps
            for own in [s.audit.provider_organization_id == audit.provider_organization_id]
        ],
        "updates": [
            {
                "kind": u.kind.value,
                "body": u.body,
                "status": u.status.value,
                "proposed_due_date": (
                    u.proposed_due_date.isoformat() if u.proposed_due_date else None
                ),
                "on": u.created_at.date().isoformat(),
            }
            for u in reversed(updates_of(db, [e.id]))
            if since is None or u.created_at > since
        ],
    }


@dataclass(frozen=True)
class Shared:
    share: ClientRiskShare
    entry_id: uuid.UUID
    seen: dict[str, Any]
    risk: AuditRisk | None


def shared_with(db: Session, audit: Audit) -> list[Shared]:
    """For the audit's team. After the audit ends: what it saw then, nothing newer."""
    ended = audit.status in TERMINAL_STATUSES
    return [
        Shared(
            share=s,
            entry_id=e.id,
            seen=(s.seen or {}) if ended else _seen(db, audit, e),
            risk=db.get(AuditRisk, s.audit_risk_id) if s.audit_risk_id else None,
        )
        for s, e in _shares_of(db, audit)
        if not ended or s.seen is not None
    ]


def pick(db: Session, audit: Audit, share_id: uuid.UUID, actor: uuid.UUID) -> AuditRisk | None:
    """Assess a shared entry again: an ordinary risk of this audit, without a rating."""
    lock_list(db, audit.client_organization_id)
    db.refresh(audit)
    if audit.status in TERMINAL_STATUSES:
        raise err("audit.closed")
    reg = reg_svc.register_of(db, audit, lock=True)
    if reg is None:
        raise err("client_risk.register_missing")
    s = db.scalar(
        select(ClientRiskShare)
        .where(
            ClientRiskShare.id == share_id,
            ClientRiskShare.audit_id == audit.id,
            ClientRiskShare.organization_id == audit.client_organization_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if s is None or s.status == ShareStatus.WITHDRAWN:
        return None  # 404: the client no longer shows it
    if s.status != ShareStatus.SHARED:
        raise err("client_risk.already_picked")
    e = db.get(ClientRisk, s.client_risk_id)
    assert e is not None
    fields: dict[str, Any] = {k: getattr(e, k) for k in TEXTS}
    fields["treatment"] = e.treatment
    fields["treatment_plan"] = e.treatment_plan
    if e.owner_user_id and client_member(db, e.organization_id, e.owner_user_id):
        fields["owner_user_id"] = e.owner_user_id
    if e.due_date and e.due_date >= date.today():
        fields["due_date"] = e.due_date
    r, _ = reg_svc.create_risk(db, audit, reg, actor, fields, idempotency_key=None)
    r.origin_client_risk_id = e.id
    s.status = ShareStatus.PICKED
    s.audit_risk_id = r.id
    s.ended_at = utcnow()
    s.ended_by_user_id = actor
    db.flush()
    reg_svc.log_event(
        db, reg, "carried_over", actor, "provider", risk=r, details={"entry": label(e)}
    )
    _event(db, e, "picked", None, "provider", audit=audit.reference, risk=reg_svc.label(r))
    return r


def origins(db: Session, audit: Audit) -> dict[uuid.UUID, dict[str, Any]]:
    """Per risk of the audit: the entry it assesses again, as the team sees it."""
    return {x.risk.id: x.seen for x in shared_with(db, audit) if x.risk is not None and x.seen}


@dataclass(frozen=True)
class BeforeCompletion:
    """What the lead and the reviewer read before the audit is completed."""

    register_shared: bool
    open_risks: list[AuditRisk]  # will enter the client's list
    unrated: list[AuditRisk]  # internal: will not
    unused: list[Shared]  # shared by the client, never picked


def before_completion(db: Session, audit: Audit) -> BeforeCompletion:
    reg = reg_svc.register_of(db, audit)
    risks = reg_svc.risks_of(db, reg) if reg else []
    return BeforeCompletion(
        register_shared=reg is not None and reg.status == RegisterStatus.SHARED,
        open_risks=[
            r for r in risks if r.status in CLIENT_VISIBLE_RISK and r.status != RiskStatus.CLOSED
        ],
        unrated=[r for r in risks if r.status not in CLIENT_VISIBLE_RISK],
        unused=[x for x in shared_with(db, audit) if x.risk is None],
    )


# --- counters and reminders ----------------------------------------------------------------


def dashboard_counters(db: Session, org_ids: list[uuid.UUID]) -> dict[str, int]:
    if not org_ids:
        return {}
    today = date.today()
    a = ClientRiskAssessment
    # The latest assessment of each entry, chosen by the database (Sprint 15, R53).
    last = (
        select(a.client_risk_id, a.level)
        .where(a.organization_id.in_(org_ids))
        .ext(distinct_on(a.client_risk_id))
        .order_by(a.client_risk_id, a.number.desc())
        .subquery()
    )
    active = ClientRisk.status.in_(list(ACTIVE))
    high = [lvl for lvl in OrgRiskLevel if LEVEL_ORDER[lvl.value] >= 2]
    opened, high_n, late, lapsed = db.execute(
        select(
            func.count().filter(active),
            func.count().filter(active, last.c.level.in_(high)),
            # as in ``overdue`` and ``expired``
            func.count().filter(
                ClientRisk.status == FollowStatus.OPEN, ClientRisk.due_date < today
            ),
            func.count().filter(
                ClientRisk.status == FollowStatus.ACCEPTED, ClientRisk.accepted_until < today
            ),
        )
        .select_from(ClientRisk)
        .outerjoin(last, last.c.client_risk_id == ClientRisk.id)
        .where(ClientRisk.organization_id.in_(org_ids), ClientRisk.merged_into_id.is_(None))
    ).one()
    return {
        "client_risks_open": opened,
        "client_risks_high": high_n,
        "client_risks_overdue": late,
        "client_risks_acceptance_expired": lapsed,
    }


def overdue(e: ClientRisk, today: date) -> bool:
    return e.status == FollowStatus.OPEN and e.due_date is not None and e.due_date < today


def _remind_acceptance(
    db: Session,
    recipients: list[User],
    until: date,
    today: date,
    key: str,
    *,
    params: dict[str, str],
    to: str,
    org_id: uuid.UUID | None = None,
    audit_id: uuid.UUID | None = None,
) -> int:
    step = reminder_step(until, today)
    if step is None:
        return 0
    return notifications.notify(
        db,
        recipients,
        NotificationKind.RISK_ACCEPTANCE_EXPIRED
        if step == "expired"
        else NotificationKind.RISK_ACCEPTANCE_EXPIRING,
        dedupe_key=f"{key}:{until.isoformat()}:{step}",
        organization_id=org_id,
        audit_id=audit_id,
        params={**params, "due": until.isoformat()},
        link=to,
    )


def remind(db: Session, today: date) -> int:
    """Daily. The de-duplication key names the date and the step: once per person each."""
    sent = 0
    people: dict[uuid.UUID, tuple[list[User], set[uuid.UUID]]] = {}
    rows = db.scalars(
        select(ClientRisk).where(
            ClientRisk.merged_into_id.is_(None), ClientRisk.status != FollowStatus.CLOSED
        )
    ).all()
    for e in rows:
        org = e.organization_id
        if org not in people:
            people[org] = (managers(db, org), active_owners(db, org))
        admins, able = people[org]
        owner = db.get(User, e.owner_user_id) if e.owner_user_id in able else None
        # Without an owner who can act, the administrators are told instead.
        to = [owner] if owner else admins
        if e.owner_user_id is not None and owner is None:
            sent += notifications.notify(
                db,
                admins,
                NotificationKind.CLIENT_RISK_OWNER_MISSING,
                dedupe_key=f"client_risk_owner_missing:{e.id}:{e.owner_user_id}",
                organization_id=org,
                params=_params(e),
                link=link(e),
            )
        if e.status == FollowStatus.ACCEPTED and e.accepted_until is not None:
            sent += _remind_acceptance(
                db,
                [*to, *admins],
                e.accepted_until,
                today,
                f"client_risk_acceptance:{e.id}",
                params=_params(e),
                to=link(e),
                org_id=org,
            )
        elif (
            e.status == FollowStatus.OPEN
            and e.due_date is not None
            and e.due_date <= today + timedelta(days=7)
        ):
            late = e.due_date < today
            sent += notifications.notify(
                db,
                [*to, *admins] if late else to,
                NotificationKind.CLIENT_RISK_DUE,
                dedupe_key=(
                    f"client_risk_due:{e.id}:{e.due_date.isoformat()}:{'late' if late else 'soon'}"
                ),
                organization_id=org,
                params={**_params(e), "due": e.due_date.isoformat()},
                link=link(e),
            )
    sent += _remind_running(db, today)
    db.commit()
    return sent


def _remind_running(db: Session, today: date) -> int:
    """Acceptances of audits still running: the owner and the lead auditor."""
    sent = 0
    newest: dict[uuid.UUID, tuple[RiskAcceptance, AuditRisk, Audit]] = {}
    for acc, r, audit in db.execute(
        select(RiskAcceptance, AuditRisk, Audit)
        .join(AuditRisk, AuditRisk.id == RiskAcceptance.risk_id)
        .join(Audit, Audit.id == AuditRisk.audit_id)
        .where(
            Audit.status.in_(RUNNING),
            AuditRisk.status == RiskStatus.ACCEPTED,
            RiskAcceptance.status == AcceptanceStatus.APPROVED,
        )
        .order_by(RiskAcceptance.decided_at)
    ):
        newest[r.id] = (acc, r, audit)
    for acc, r, audit in newest.values():
        if acc.review_until is None:
            continue
        recipients = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
        owner = (
            client_member(db, audit.client_organization_id, r.owner_user_id)
            if r.owner_user_id
            else None
        )
        sent += _remind_acceptance(
            db,
            [*recipients, *([owner] if owner else [])],
            acc.review_until,
            today,
            f"risk_acceptance_review:{acc.id}",
            params={"risk": reg_svc.label(r), "title": r.title},
            to=reg_svc.link(audit),
            audit_id=audit.id,
        )
    return sent
