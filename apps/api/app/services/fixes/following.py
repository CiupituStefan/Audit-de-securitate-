"""A client's problems to fix, across audits (Sprints 16 and 17).

What a completed audit left unresolved enters the client's list in the same transaction
(``bring_in``). A non-compliance needs both the completion and a published compliance
report that contains it, so it enters with whichever comes last (``on_audit_end``,
``on_report_published``). Between audits the client plans, records progress and declares a fix;
only an audit team, with evidence, verifies one: the team that found it, or the team of
a running audit the client showed the entry to. Nothing here changes a finding, a
vulnerability's conclusions or a report.

A vulnerability can still be worked on in its completed audit. Both ways write the same
facts in one transaction: ``vuln.workflow`` calls the ``from_*`` functions here, and the
client's actions on an entry go through ``vuln.workflow`` where the vulnerability allows
them (``_mirror``).

Isolation: a team sees the entry through ``own_view`` (its own completed audit) or
``seen`` (shared with its running audit). Neither names another audit firm.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from decimal import Decimal
from typing import Any

from fastapi import status
from sqlalchemy import case, func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.core.audit_domain import (
    TERMINAL_STATUSES,
    AuditStatus,
    DocumentScanStatus,
    NotificationKind,
    TeamRole,
)
from app.core.client_fixes import (
    ACTIVE,
    FINDING_TO_FIX,
    MATCH_FIXED,
    MATCH_TO_FIX,
    NOTE_MAX,
    NOTE_MIN,
    TO_DO,
    FixKind,
    FixResult,
    FixShareStatus,
    FixStatus,
    FixUpdateKind,
    Step,
    entry_label,
    replay,
    requirement_key,
    severity_of_level,
    vulnerability_key,
)
from app.core.operations import CLIENT_LIFECYCLE_TRANSITIONS, FileOwnerKind, RemediationLifecycle
from app.core.rbac import Permission, has_permission
from app.core.reports import NON_COMPLIANCE, ComplianceStatus
from app.core.risks import UpdateStatus
from app.core.technical import EvidenceValidation, Severity
from app.core.vuln import (
    ExceptionKind,
    ExceptionStatus,
    RemediationStatus,
    RetestResult,
    VulnStatus,
)
from app.db.base import utcnow
from app.models import (
    Asset,
    Audit,
    ClientFix,
    ClientFixEvent,
    ClientFixOccurrence,
    ClientFixShare,
    ClientFixUpdate,
    ClientFixVerification,
    ClientRisk,
    ComplianceAssessment,
    ComplianceAssessmentSource,
    Membership,
    OperationFile,
    Organization,
    Remediation,
    RiskAssessment,
    TechnicalEvidence,
    TechnicalFinding,
    User,
    Vulnerability,
    VulnerabilityException,
    VulnerabilityMatch,
    VulnerabilityRetest,
)
from app.services import notifications
from app.services.compliance import lists, published
from app.services.operations.common import check_version, clean_text, err
from app.services.technical.findings import RULES

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT
LIST_LINK = "/app/client-fixes"
RUNNING = [s for s in AuditStatus if s not in TERMINAL_STATUSES]
_RANK = {s: i for i, s in enumerate(reversed(Severity))}  # critical first
_ORDER = [FixStatus.OPEN, FixStatus.IN_PROGRESS, FixStatus.DECLARED_FIXED, FixStatus.ACCEPTED]


def label(e: ClientFix) -> str:
    return entry_label(e.number)


def link(e: ClientFix) -> str:
    return f"{LIST_LINK}/{e.id}"


def audit_link(audit_id: uuid.UUID) -> str:
    return f"/app/audits/{audit_id}/technical/earlier"


def lock_list(db: Session, org_id: uuid.UUID) -> None:
    """Every change of a client's entries takes this lock first, from either side."""
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"rem:{org_id}", 0))))


def _event(
    db: Session,
    e: ClientFix,
    action: str,
    actor: uuid.UUID | None,
    side: str,
    *,
    before: FixStatus | None = None,
    note: str | None = None,
    **details: Any,
) -> None:
    changed = before is not None and before != e.status
    db.add(
        ClientFixEvent(
            client_fix_id=e.id,
            organization_id=e.organization_id,
            action=action,
            actor_user_id=actor,
            actor_side=side,
            from_status=before.value if changed and before else None,
            to_status=e.status.value if changed else None,
            note=note,
            details=details,
        )
    )
    db.flush()


def _params(e: ClientFix) -> dict[str, str]:
    return {"entry": label(e), "title": e.title, "target": e.target}


def managers(db: Session, org_id: uuid.UUID) -> list[User]:
    return notifications.org_users_with(db, org_id, Permission.CLIENT_FIX_MANAGE)


def active_owners(db: Session, org_id: uuid.UUID) -> set[uuid.UUID]:
    """Members who can act as the owner of an entry today."""
    rows = db.execute(
        select(User.id, Membership.role)
        .join(Membership, Membership.user_id == User.id)
        .where(
            Membership.organization_id == org_id,
            Membership.is_active.is_(True),
            User.is_active.is_(True),
        )
    )
    return {uid for uid, role in rows if has_permission(role, Permission.CLIENT_FIX_WORK)}


def _set_status(
    e: ClientFix, to: FixStatus, *, at: datetime | None = None, until: date | None = None
) -> None:
    """The status and the one date that belongs to it."""
    e.status = to
    e.declared_fixed_at = (at or utcnow()) if to == FixStatus.DECLARED_FIXED else None
    e.accepted_until = until if to == FixStatus.ACCEPTED else None
    e.verified_at = (at or utcnow()) if to == FixStatus.VERIFIED else None


# --- what an audit leaves ------------------------------------------------------------------


@dataclass
class Source:
    """One unresolved finding, vulnerability or non-compliance of an audit."""

    audit_id: uuid.UUID
    identity: str
    kind: FixKind
    status: FixStatus
    title: str
    target: str
    asset_id: uuid.UUID | None
    severity: Severity | None
    seen_at: datetime  # when the audit last observed or decided it
    finding: TechnicalFinding | None = None
    match: VulnerabilityMatch | None = None
    assessment: ComplianceAssessment | None = None
    remediation: Remediation | None = None
    accepted_until: date | None = None
    recommendation: str | None = None

    @property
    def cvss(self) -> Decimal | None:
        return self.match.vulnerability.cvss_base_score if self.match else None


def _acceptances(
    db: Session, match_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, VulnerabilityException]:
    """Approved acceptances in force, per vulnerability of an audit."""
    return {
        x.match_id: x
        for x in db.scalars(
            select(VulnerabilityException)
            .where(
                VulnerabilityException.match_id.in_(list(match_ids)),
                VulnerabilityException.kind == ExceptionKind.RISK_ACCEPTANCE,
                VulnerabilityException.status == ExceptionStatus.ACTIVE,
                VulnerabilityException.expires_on >= date.today(),
            )
            .order_by(VulnerabilityException.expires_on)
        )
    }


def _finding_sources(rows: Iterable[TechnicalFinding]) -> list[Source]:
    out = []
    for f in rows:
        meta = RULES.get(f.rule_id)
        out.append(
            Source(
                audit_id=f.audit_id,
                identity=f.fingerprint,
                kind=FixKind.FINDING,
                status=FINDING_TO_FIX[f.status],
                title=(f.external_title or (meta.title if meta else f.rule_id))[:300],
                target=f.target,
                asset_id=f.asset_id,
                severity=f.severity,
                seen_at=f.last_seen_at,
                finding=f,
                recommendation=meta.recommendation if meta else None,
            )
        )
    return out


def match_identity(m: VulnerabilityMatch) -> str:
    return vulnerability_key(m.asset_id, m.vulnerability.cve_id, m.product)


def _match_sources(db: Session, rows: Sequence[VulnerabilityMatch]) -> list[Source]:
    ids = [m.id for m in rows]
    rems = {
        r.match_id: r for r in db.scalars(select(Remediation).where(Remediation.match_id.in_(ids)))
    }
    levels = dict(
        db.execute(
            select(RiskAssessment.match_id, RiskAssessment.level)
            .where(RiskAssessment.match_id.in_(ids))
            .ext(distinct_on(RiskAssessment.match_id))
            .order_by(RiskAssessment.match_id, RiskAssessment.created_at.desc())
        ).all()
    )
    names = dict(
        db.execute(
            select(Asset.id, Asset.name).where(Asset.id.in_({m.asset_id for m in rows}))
        ).all()
    )
    accepted = _acceptances(db, ids)
    out = []
    for m in rows:
        rem, acc = rems.get(m.id), accepted.get(m.id)
        out.append(
            Source(
                audit_id=m.audit_id,
                identity=match_identity(m),
                kind=FixKind.VULNERABILITY,
                status=FixStatus.ACCEPTED if acc else MATCH_TO_FIX[m.status],
                title=f"{m.vulnerability.cve_id} — {m.product}"[:300],
                target=str(names.get(m.asset_id, ""))[:300],
                asset_id=m.asset_id,
                severity=severity_of_level(levels.get(m.id)),
                seen_at=m.decided_at or m.matched_at,
                match=m,
                remediation=rem,
                accepted_until=acc.expires_on if acc else None,
                recommendation=rem.recommendation if rem else None,
            )
        )
    return out


def _compliance_sources(db: Session, audit_ids: Any) -> list[Source]:
    return [
        Source(
            audit_id=g.assessment.audit_id,
            identity=g.identity,
            kind=FixKind.COMPLIANCE,
            status=FixStatus.OPEN,
            title=g.title,
            target=g.target,
            asset_id=None,
            severity=None,  # a non-compliance has no severity, and none is invented
            seen_at=g.assessment.assessed_at,
            assessment=g.assessment,
            recommendation=g.assessment.recommendation,
        )
        for g in published.gaps(db, audit_ids)
    ]


def unresolved(db: Session, audit_ids: Any) -> list[Source]:
    """Confirmed problems without a verified fix that are not in the list yet, by audit."""
    return [*_technical_sources(db, audit_ids), *_compliance_sources(db, audit_ids)]


def _technical_sources(db: Session, audit_ids: Any) -> list[Source]:
    findings = db.scalars(
        select(TechnicalFinding)
        .where(
            TechnicalFinding.audit_id.in_(audit_ids),
            TechnicalFinding.status.in_(list(FINDING_TO_FIX)),
            ~select(ClientFixOccurrence.id)
            .where(ClientFixOccurrence.finding_id == TechnicalFinding.id)
            .exists(),
        )
        .order_by(TechnicalFinding.first_seen_at, TechnicalFinding.id)
        .execution_options(populate_existing=True)
    ).all()
    matches = db.scalars(
        select(VulnerabilityMatch)
        .where(
            VulnerabilityMatch.audit_id.in_(audit_ids),
            VulnerabilityMatch.status.in_(list(MATCH_TO_FIX)),
            ~select(ClientFixOccurrence.id)
            .where(ClientFixOccurrence.match_id == VulnerabilityMatch.id)
            .exists(),
        )
        .order_by(VulnerabilityMatch.matched_at, VulnerabilityMatch.id)
        .execution_options(populate_existing=True)
    ).all()
    out = [*_finding_sources(findings), *_match_sources(db, matches)]
    # The most severe first, so that it gets the smallest number; unknown after them.
    return sorted(out, key=lambda s: _RANK[s.severity] if s.severity else len(_RANK))


def bring_in(
    db: Session,
    audit: Audit,
    actor: uuid.UUID | None,
    *,
    side: str,
    report_id: uuid.UUID | None = None,
) -> int:
    """Take in what the completed audit left. Idempotent: a problem enters once. With
    ``report_id``, only the non-compliances that this publication made known: the
    technical problems of an audit older than the list stay the client's to bring in."""
    assert audit.status == AuditStatus.COMPLETED
    org_id = audit.client_organization_id
    lock_list(db, org_id)
    groups: dict[str, list[Source]] = {}
    found = _compliance_sources if report_id else unresolved
    for s in found(db, [audit.id]):
        groups.setdefault(s.identity, []).append(s)
    known = {
        e.identity: e
        for e in db.scalars(
            select(ClientFix)
            .where(ClientFix.organization_id == org_id, ClientFix.identity.in_(list(groups)))
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    }
    number = (
        db.scalar(select(func.max(ClientFix.number)).where(ClientFix.organization_id == org_id))
        or 0
    )
    able = active_owners(db, org_id) if groups else set()
    for identity, sources in groups.items():
        e = known.get(identity)
        new = e is None
        if e is None:
            number += 1
            first = sources[0]
            e = ClientFix(
                organization_id=org_id,
                number=number,
                kind=first.kind,
                identity=identity,
                title=first.title,
                target=first.target,
                asset_id=first.asset_id,
                rule_id=first.finding.rule_id if first.finding else None,
                vulnerability_id=first.match.vulnerability_id if first.match else None,
                framework=first.assessment.framework if first.assessment else None,
                control_id=first.assessment.control_id if first.assessment else None,
                status=FixStatus.OPEN,
                version=1,
            )
            db.add(e)
            db.flush()
        _conclude(db, audit, e, sources, actor, side, new=new, able=able)
    if report_id is None:
        _fixed_during(db, audit, set(groups))
    if groups:
        notifications.notify(
            db,
            managers(db, org_id),
            NotificationKind.CLIENT_FIXES_RECEIVED,
            dedupe_key=f"client_fixes_received:{report_id or audit.id}",
            audit_id=audit.id,
            organization_id=org_id,
            params={"reference": audit.reference, "count": str(len(groups))},
            link=LIST_LINK,
            actor_id=actor,
        )
    return len(groups)


def _conclude(
    db: Session,
    audit: Audit,
    e: ClientFix,
    sources: list[Source],
    actor: uuid.UUID | None,
    side: str,
    *,
    new: bool,
    able: set[uuid.UUID],
) -> None:
    concluded = audit.status_changed_at or utcnow()
    later = db.scalar(
        select(func.max(ClientFixOccurrence.concluded_at)).where(
            ClientFixOccurrence.client_fix_id == e.id
        )
    )
    # An audit completed earlier and brought in later adds history, not the present.
    past = (later is not None and later > concluded) or (
        e.verified_at is not None and e.verified_at > concluded
    )
    for s in sources:
        rem = s.remediation
        db.add(
            ClientFixOccurrence(
                client_fix_id=e.id,
                organization_id=e.organization_id,
                audit_id=audit.id,
                finding_id=s.finding.id if s.finding else None,
                match_id=s.match.id if s.match else None,
                assessment_id=s.assessment.id if s.assessment else None,
                conclusion=s.assessment.status if s.assessment else None,
                severity=s.severity,
                priority=rem.priority if rem else None,
                cvss_score=s.cvss,
                kev_listed=s.match.vulnerability.kev_listed if s.match else None,
                owner_name=rem.owner_name if rem else None,
                left_as=s.status,
                concluded_at=concluded,
                created_at=utcnow(),
            )
        )
    db.flush()  # before the entry: the database checks a reopening against it
    before = e.status
    if not past:
        s = sources[0]
        e.title, e.target, e.asset_id = s.title, s.target, s.asset_id
        e.recommendation = s.recommendation or e.recommendation
        rem = s.remediation
        if rem is not None:
            e.plan = rem.measure or e.plan
            if rem.owner_user_id in able:
                e.owner_user_id = rem.owner_user_id
            e.due_date = rem.due_date or e.due_date
        _set_after_audit(e, sources, new=new)
    if not new:
        e.version += 1
        if not past:
            _drop_proposal(db, e)
    db.flush()
    _event(
        db,
        e,
        "create" if new else "found_again",
        actor,
        side,
        before=None if new else before,
        audit=audit.reference,
        severity=sources[0].severity.value if sources[0].severity else None,
        conclusion=sources[0].assessment.status.value if sources[0].assessment else None,
        earlier=past,
    )


def _set_after_audit(e: ClientFix, sources: list[Source], *, new: bool) -> None:
    # Several installations of one product count as the least advanced of them.
    worst = min(sources, key=lambda s: _ORDER.index(s.status))
    to = worst.status
    if not new and to in TO_DO:
        if e.status == FixStatus.ACCEPTED and e.accepted_until and e.accepted_until >= date.today():
            return  # accepted on an earlier audit's vulnerability, still in force
        if e.declared_fixed_at is not None and e.declared_fixed_at > max(
            s.seen_at for s in sources
        ):
            return  # declared fixed after this audit looked at it
    if to == FixStatus.DECLARED_FIXED:
        rem = worst.remediation
        _set_status(e, to, at=rem.declared_fixed_at if rem else None)
    elif to == FixStatus.ACCEPTED:
        _set_status(e, to, until=worst.accepted_until)
    else:
        _set_status(e, to)


def _fixed_during(db: Session, audit: Audit, unresolved_now: set[str]) -> None:
    """A vulnerability this audit found, retested and verified answers for an entry the
    client already follows."""
    org_id = audit.client_organization_id
    fixed = db.execute(
        select(VulnerabilityMatch, VulnerabilityRetest)
        .join(VulnerabilityRetest, VulnerabilityRetest.match_id == VulnerabilityMatch.id)
        .where(
            VulnerabilityMatch.audit_id == audit.id,
            VulnerabilityMatch.status.in_(list(MATCH_FIXED)),
            VulnerabilityRetest.result == RetestResult.FIXED,
            ~select(ClientFixVerification.id)
            .where(ClientFixVerification.retest_id == VulnerabilityRetest.id)
            .exists(),
        )
        .order_by(VulnerabilityRetest.performed_at)
    ).all()
    for m, row in fixed:
        identity = match_identity(m)
        e = db.scalar(
            select(ClientFix)
            .where(ClientFix.organization_id == org_id, ClientFix.identity == identity)
            .with_for_update()
        )
        if e is None or identity in unresolved_now or e.status == FixStatus.VERIFIED:
            continue
        last = newest(db, [e.id]).get(e.id)
        if last and last[0].concluded_at >= row.performed_at:
            continue
        _verify_by_retest(db, audit, e, row)


def on_audit_end(db: Session, audit: Audit) -> int:
    """Called inside the status change to COMPLETED or CANCELLED. The audit's row is
    already updated, so changes under way have finished and later ones wait."""
    db.flush()
    lock_list(db, audit.client_organization_id)
    # First freeze what the team saw: the occurrences below would change it.
    for s, e in _shares_of(db, audit):
        s.seen = _seen(db, audit, e)
        if s.status == FixShareStatus.SHARED:
            s.status = FixShareStatus.UNUSED
            s.ended_at = utcnow()
            _event(db, e, "share_unused", None, "system", audit=audit.reference)
    db.flush()
    if audit.status != AuditStatus.COMPLETED:
        return 0
    # No name: the client's history does not say which auditor completed the audit.
    return bring_in(db, audit, None, side="provider")


def on_report_published(db: Session, audit: Audit, version_id: uuid.UUID) -> int:
    """Called inside the publication of a compliance report. The request holds the
    audit's row, so a completion under way has finished or waits, and then sees it."""
    db.flush()
    db.refresh(audit)
    if audit.status != AuditStatus.COMPLETED:
        return 0
    return bring_in(db, audit, None, side="provider", report_id=version_id)


@dataclass(frozen=True)
class Importable:
    audit: Audit
    provider: str
    problems: int


def importable(db: Session, org_id: uuid.UUID) -> list[Importable]:
    """Completed audits with problems the client has not brought in yet."""
    completed = select(Audit.id).where(
        Audit.client_organization_id == org_id, Audit.status == AuditStatus.COMPLETED
    )
    found: dict[uuid.UUID, set[str]] = defaultdict(set)
    for s in unresolved(db, completed):
        found[s.audit_id].add(s.identity)
    rows = db.execute(
        select(Audit, Organization.name)
        .join(Organization, Organization.id == Audit.provider_organization_id)
        .where(Audit.id.in_(found))
        .order_by(Audit.status_changed_at, Audit.id)
    )
    return [Importable(a, name, len(found[a.id])) for a, name in rows]


# --- reading -------------------------------------------------------------------------------


def entry_of(
    db: Session, org_id: uuid.UUID, entry_id: uuid.UUID, *, lock: bool = False
) -> ClientFix | None:
    stmt = select(ClientFix).where(ClientFix.id == entry_id, ClientFix.organization_id == org_id)
    if lock:
        lock_list(db, org_id)
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    return db.scalar(stmt)


def entries(db: Session, org_id: uuid.UUID) -> list[ClientFix]:
    return list(
        db.scalars(
            select(ClientFix).where(ClientFix.organization_id == org_id).order_by(ClientFix.number)
        )
    )


def _grouped(rows: Iterable[Any]) -> dict[uuid.UUID, list[Any]]:
    out: dict[uuid.UUID, list[Any]] = defaultdict(list)
    for r in rows:
        out[r.client_fix_id].append(r)
    return out


def occurrences(
    db: Session, ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[ClientFixOccurrence]]:
    """Oldest audit first."""
    o = ClientFixOccurrence
    return _grouped(
        db.scalars(
            select(o)
            .where(o.client_fix_id.in_(list(ids)))
            .order_by(o.concluded_at, o.created_at, o.id)
        )
    )


def newest(db: Session, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, list[ClientFixOccurrence]]:
    """The occurrences of the audit that found each entry last, the most severe first."""
    return {k: last_of(v) for k, v in occurrences(db, ids).items()}


def last_of(rows: list[ClientFixOccurrence]) -> list[ClientFixOccurrence]:
    audit = rows[-1].audit_id
    return sorted(
        (o for o in rows if o.audit_id == audit),
        key=lambda o: _RANK[o.severity] if o.severity else len(_RANK),
    )


def verifications(
    db: Session, ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[ClientFixVerification]]:
    v = ClientFixVerification
    return _grouped(
        db.scalars(select(v).where(v.client_fix_id.in_(list(ids))).order_by(v.created_at, v.id))
    )


def updates(db: Session, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, list[ClientFixUpdate]]:
    u = ClientFixUpdate
    return _grouped(
        db.scalars(select(u).where(u.client_fix_id.in_(list(ids))).order_by(u.created_at, u.id))
    )


def files_of(db: Session, e: ClientFix) -> list[OperationFile]:
    return list(
        db.scalars(
            select(OperationFile)
            .where(
                OperationFile.owner_kind == FileOwnerKind.CLIENT_FIX,
                OperationFile.owner_id == e.id,
                OperationFile.client_organization_id == e.organization_id,
            )
            .order_by(OperationFile.uploaded_at, OperationFile.id)
        )
    )


def history(db: Session, e: ClientFix) -> list[ClientFixEvent]:
    return list(
        db.scalars(
            select(ClientFixEvent)
            .where(ClientFixEvent.client_fix_id == e.id)
            .order_by(ClientFixEvent.created_at.desc(), ClientFixEvent.id)
        )
    )


def audits_by_id(db: Session, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, tuple[Audit, str]]:
    return {
        a.id: (a, name)
        for a, name in db.execute(
            select(Audit, Organization.name)
            .join(Organization, Organization.id == Audit.provider_organization_id)
            .where(Audit.id.in_(set(ids)))
        )
    }


def shares_of_entry(db: Session, e: ClientFix) -> list[ClientFixShare]:
    return list(
        db.scalars(
            select(ClientFixShare)
            .where(ClientFixShare.client_fix_id == e.id)
            .order_by(ClientFixShare.shared_at.desc(), ClientFixShare.id)
        )
    )


def _open_proposal(db: Session, e: ClientFix) -> ClientFixUpdate | None:
    return db.scalar(
        select(ClientFixUpdate).where(
            ClientFixUpdate.client_fix_id == e.id, ClientFixUpdate.status == UpdateStatus.OPEN
        )
    )


def _drop_proposal(db: Session, e: ClientFix) -> None:
    """A date proposed before an audit's conclusion no longer waits for a decision."""
    pending = _open_proposal(db, e)
    if pending is not None:
        pending.status = UpdateStatus.DECLINED
        pending.reviewed_at = utcnow()


# --- the same facts on the vulnerability ----------------------------------------------------


@dataclass
class _Followed:
    audit: Audit
    match: VulnerabilityMatch
    remediation: Remediation | None


def _followed_matches(db: Session, e: ClientFix) -> list[_Followed]:
    if e.kind != FixKind.VULNERABILITY:
        return []
    return [
        _Followed(a, m, r)
        for a, m, r in db.execute(
            select(Audit, VulnerabilityMatch, Remediation)
            .join(VulnerabilityMatch, VulnerabilityMatch.audit_id == Audit.id)
            .join(ClientFixOccurrence, ClientFixOccurrence.match_id == VulnerabilityMatch.id)
            .outerjoin(Remediation, Remediation.match_id == VulnerabilityMatch.id)
            .where(ClientFixOccurrence.client_fix_id == e.id)
            .order_by(ClientFixOccurrence.concluded_at, VulnerabilityMatch.id)
            .execution_options(populate_existing=True)
        )
    ]


def _mirror(
    db: Session,
    e: ClientFix,
    kind: FixUpdateKind,
    actor: uuid.UUID,
    note: str,
    *,
    skip: uuid.UUID | None = None,
) -> None:
    """The client's action on the vulnerabilities behind the entry, where they allow it."""
    from app.services.vuln import workflow as wf

    for f in _followed_matches(db, e):
        m = f.match
        if f.remediation is None or m.id == skip:
            continue
        if kind == FixUpdateKind.REOPEN:
            if m.status == VulnStatus.READY_FOR_RETEST:
                wf.take_back(db, m, f.remediation, actor, note)
            continue
        to = {
            FixUpdateKind.PROGRESS: RemediationStatus.IN_PROGRESS,
            FixUpdateKind.DONE: RemediationStatus.DECLARED_FIXED,
        }.get(kind)
        may = {VulnStatus.REMEDIATION_REQUIRED}
        if to == RemediationStatus.DECLARED_FIXED:
            may.add(VulnStatus.REMEDIATION_IN_PROGRESS)
        if to is not None and m.status in may:
            wf.client_update(
                db,
                f.audit,
                m,
                actor,
                new_status=to,
                note=note,
                declared_fixed_at=e.declared_fixed_at,
                follow=False,
            )


def _mirror_plan(
    db: Session, e: ClientFix, actor: uuid.UUID, *, skip: uuid.UUID | None = None
) -> None:
    from app.services.operations import remediation as rem_ops

    for f in _followed_matches(db, e):
        rem = f.remediation
        if rem is None or f.match.id == skip or f.match.status in MATCH_FIXED:
            continue
        same = (rem.measure, rem.owner_user_id, rem.due_date) == (
            e.plan,
            e.owner_user_id,
            e.due_date,
        )
        if same:
            continue
        rem.measure, rem.owner_user_id = e.plan, e.owner_user_id
        if rem.due_date != e.due_date:
            rem.due_date, rem.overdue_notified_on = e.due_date, None
        plannable = RemediationLifecycle.PLANNED in CLIENT_LIFECYCLE_TRANSITIONS.get(
            rem.lifecycle_status, frozenset()
        )
        rem_ops.set_lifecycle(
            db,
            rem,
            RemediationLifecycle.PLANNED if plannable and e.plan else rem.lifecycle_status,
            actor,
            "client",
            audit_id=f.audit.id,
            note=e.plan,
            details={
                "owner_user_id": str(e.owner_user_id) if e.owner_user_id else None,
                "due_date": e.due_date.isoformat() if e.due_date else None,
            },
            action="plan",
        )
    db.flush()


def _by_match(db: Session, match: VulnerabilityMatch) -> ClientFix | None:
    """The entry a vulnerability of a completed audit belongs to, locked."""
    db.flush()
    return db.scalar(
        select(ClientFix)
        .join(ClientFixOccurrence, ClientFixOccurrence.client_fix_id == ClientFix.id)
        .where(ClientFixOccurrence.match_id == match.id)
        .with_for_update(of=ClientFix)
        .execution_options(populate_existing=True)
    )


def _others_unresolved(
    db: Session, e: ClientFix, match: VulnerabilityMatch, *, accepted_counts: bool
) -> bool:
    """Another installation of the same product, in the same audit, is still open."""
    rest = [
        f.match
        for f in _followed_matches(db, e)
        if f.audit.id == match.audit_id
        and f.match.id != match.id
        and f.match.status in MATCH_TO_FIX
    ]
    accepted = _acceptances(db, [m.id for m in rest]) if accepted_counts and rest else {}
    return any(m.id not in accepted for m in rest)


def from_progress(
    db: Session,
    match: VulnerabilityMatch,
    kind: FixUpdateKind,
    actor: uuid.UUID,
    note: str,
    at: datetime | None = None,
) -> None:
    """The client recorded progress, or declared a fix, on the vulnerability itself."""
    e = _by_match(db, match)
    if (
        e is not None
        and kind == FixUpdateKind.DONE
        and any(
            f.match.status in MATCH_TO_FIX and f.match.status != VulnStatus.READY_FOR_RETEST
            for f in _followed_matches(db, e)
            if f.audit.id == match.audit_id
        )
    ):
        kind, at = FixUpdateKind.PROGRESS, None  # one installation of several
    if e is None or e.status not in _MAY[kind]:
        return
    _record(db, e, kind, actor, note.strip()[:NOTE_MAX], at=at, skip=match.id)


def from_plan(db: Session, rem: Remediation, match: VulnerabilityMatch, actor: uuid.UUID) -> None:
    e = _by_match(db, match)
    if e is None or e.status == FixStatus.VERIFIED:
        return
    e.plan, e.owner_user_id = rem.measure, rem.owner_user_id
    e.due_date = rem.due_date or e.due_date
    e.version += 1
    db.flush()
    _event(db, e, "update", actor, "client", note=e.plan)
    _mirror_plan(db, e, actor, skip=match.id)


def from_required(db: Session, rem: Remediation, match: VulnerabilityMatch) -> None:
    """The audit's team wrote down how to fix a vulnerability it had confirmed."""
    e = _by_match(db, match)
    if e is None or e.status == FixStatus.VERIFIED:
        return
    e.recommendation = rem.recommendation
    e.due_date = rem.due_date or e.due_date
    e.version += 1
    db.flush()
    _event(db, e, "recommendation", None, "provider", priority=rem.priority.value)


def from_retest(
    db: Session, audit: Audit, match: VulnerabilityMatch, row: VulnerabilityRetest
) -> None:
    e = _by_match(db, match)
    if e is None:
        return
    _verify_by_retest(
        db,
        audit,
        e,
        row,
        partly=row.result == RetestResult.FIXED
        and _others_unresolved(db, e, match, accepted_counts=False),
    )


def from_acceptance(
    db: Session, match: VulnerabilityMatch, exc: VulnerabilityException, actor: uuid.UUID
) -> None:
    e = _by_match(db, match)
    if (
        e is None
        or e.status not in ACTIVE
        or _others_unresolved(db, e, match, accepted_counts=True)
    ):
        return
    before = e.status
    _set_status(e, FixStatus.ACCEPTED, until=exc.expires_on)
    e.version += 1
    db.flush()
    _event(
        db, e, "accepted", actor, "client", before=before, note=exc.decision_note,
        until=exc.expires_on.isoformat(),
    )  # fmt: skip


def from_acceptance_end(
    db: Session, match: VulnerabilityMatch, actor: uuid.UUID | None, side: str, note: str | None
) -> ClientFix | None:
    """The acceptance expired or was revoked: the problem is open again."""
    e = _by_match(db, match)
    if e is None or e.status != FixStatus.ACCEPTED:
        return e
    before = e.status
    _set_status(e, FixStatus.OPEN)
    e.version += 1
    db.flush()
    _event(db, e, "acceptance_ended", actor, side, before=before, note=note)
    return e


def followed(db: Session, match_id: uuid.UUID) -> ClientFix | None:
    return db.scalar(
        select(ClientFix)
        .join(ClientFixOccurrence, ClientFixOccurrence.client_fix_id == ClientFix.id)
        .where(ClientFixOccurrence.match_id == match_id)
    )


# --- between audits ------------------------------------------------------------------------

_MAY: dict[FixUpdateKind, frozenset[FixStatus]] = {
    FixUpdateKind.PROGRESS: ACTIVE | {FixStatus.ACCEPTED},
    FixUpdateKind.DUE_DATE: TO_DO,
    FixUpdateKind.DONE: TO_DO | {FixStatus.ACCEPTED},
    FixUpdateKind.REOPEN: frozenset({FixStatus.DECLARED_FIXED}),
}


def _editable(e: ClientFix) -> None:
    if e.status == FixStatus.VERIFIED:
        raise err("client_fix.verified")


def require_work(e: ClientFix, actor: uuid.UUID, *, manager: bool) -> None:
    """The owner of the entry, or a client administrator."""
    if e.owner_user_id != actor and not manager:
        raise err("client_fix.not_owner", status.HTTP_403_FORBIDDEN)
    _editable(e)


def _note(value: str | None) -> str:
    v = clean_text(value)
    if v is None or len(v) < NOTE_MIN:
        raise err("client_fix.note_required", UNPROCESSABLE)
    return v[:NOTE_MAX]


def add_update(
    db: Session,
    e: ClientFix,
    actor: uuid.UUID,
    *,
    manager: bool,
    kind: FixUpdateKind,
    body: str,
    proposed_due_date: date | None,
    expected: int | None,
) -> ClientFixUpdate:
    """``e`` is locked. By the owner, or by a client administrator."""
    check_version(e.version, expected)
    require_work(e, actor, manager=manager)
    body = _note(body)
    if e.status not in _MAY[kind]:
        raise err("client_fix.not_now", current=e.status.value)
    if kind == FixUpdateKind.DUE_DATE:
        if proposed_due_date is None:
            raise err("client_fix.date_required", UNPROCESSABLE)
        if proposed_due_date < date.today():
            raise err("client_fix.due_in_past", UNPROCESSABLE)
        if _open_proposal(db, e) is not None:
            raise err("client_fix.proposal_open")
    else:
        proposed_due_date = None
    return _record(db, e, kind, actor, body, proposed=proposed_due_date)


def _record(
    db: Session,
    e: ClientFix,
    kind: FixUpdateKind,
    actor: uuid.UUID,
    body: str,
    *,
    proposed: date | None = None,
    at: datetime | None = None,
    skip: uuid.UUID | None = None,
) -> ClientFixUpdate:
    before = e.status
    u = ClientFixUpdate(
        client_fix_id=e.id,
        organization_id=e.organization_id,
        kind=kind,
        body=body,
        proposed_due_date=proposed,
        status=UpdateStatus.OPEN if proposed else UpdateStatus.NOTED,
        author_user_id=actor,
        created_at=utcnow(),
    )
    db.add(u)
    if kind == FixUpdateKind.DONE:
        _set_status(e, FixStatus.DECLARED_FIXED, at=at)
    elif kind == FixUpdateKind.REOPEN or (
        kind == FixUpdateKind.PROGRESS and e.status == FixStatus.OPEN
    ):
        _set_status(e, FixStatus.IN_PROGRESS)
    e.version += 1
    db.flush()
    _event(
        db,
        e,
        kind.value,
        actor,
        "client",
        before=before,
        note=body,
        update_id=str(u.id),
        due_date=proposed.isoformat() if proposed else None,
    )
    _mirror(db, e, kind, actor, body, skip=skip)
    if kind in (FixUpdateKind.DUE_DATE, FixUpdateKind.DONE):
        notifications.notify(
            db,
            managers(db, e.organization_id),
            NotificationKind.CLIENT_FIX_UPDATE,
            dedupe_key=f"client_fix_update:{u.id}",
            organization_id=e.organization_id,
            params=_params(e),
            link=link(e),
            actor_id=actor,
        )
    if kind == FixUpdateKind.DONE:
        _tell_teams(db, e, u)
    return u


def _tell_teams(db: Session, e: ClientFix, u: ClientFixUpdate) -> None:
    """The teams that can verify the declared fix: of the audits it is shared with and,
    except for a vulnerability, which has its own notice, of the audit that found it last."""
    audits = {s.audit_id for s in _active_shares(db, [e.id])}
    if e.kind != FixKind.VULNERABILITY:
        audits.add(newest(db, [e.id])[e.id][0].audit_id)
    for audit_id in audits:
        notifications.notify(
            db,
            notifications.team_users(db, audit_id, [TeamRole.LEAD_AUDITOR]),
            NotificationKind.CLIENT_FIX_READY,
            dedupe_key=f"client_fix_ready:{u.id}:{audit_id}",
            audit_id=audit_id,
            params=_params(e),
            link=audit_link(audit_id),
        )


def decide_date(
    db: Session,
    e: ClientFix,
    u: ClientFixUpdate,
    actor: uuid.UUID,
    *,
    apply: bool,
    note: str | None,
    expected: int | None,
) -> None:
    check_version(e.version, expected)
    if u.status != UpdateStatus.OPEN:
        raise err("client_fix.update_not_open")
    _editable(e)
    note = clean_text(note)
    if not apply:
        note = _note(note)
    before = e.due_date
    if apply:
        assert u.proposed_due_date is not None
        if u.proposed_due_date < date.today():
            raise err("client_fix.due_in_past", UNPROCESSABLE)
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
        previous=before.isoformat() if before else None,
        due_date=u.proposed_due_date.isoformat() if u.proposed_due_date else None,
    )
    if apply:
        _mirror_plan(db, e, actor)


def edit(
    db: Session,
    e: ClientFix,
    actor: uuid.UUID,
    fields: dict[str, Any],
    expected: int | None,
    *,
    tell: bool = True,
) -> None:
    """Owner, plan, due date and the linked risk, by a client administrator."""
    check_version(e.version, expected)
    _editable(e)
    if "plan" in fields:
        fields["plan"] = clean_text(fields["plan"])
    changed = {k: v for k, v in fields.items() if getattr(e, k) != v}
    if not changed:
        return
    owner = changed.get("owner_user_id")
    if owner is not None and owner not in active_owners(db, e.organization_id):
        raise err("client_fix.invalid_owner", UNPROCESSABLE)
    due = changed.get("due_date")
    if due is not None and due < date.today():
        raise err("client_fix.due_in_past", UNPROCESSABLE)
    risk = changed.get("client_risk_id")
    if risk is not None and not db.scalar(
        select(ClientRisk.id).where(
            ClientRisk.id == risk, ClientRisk.organization_id == e.organization_id
        )
    ):
        raise err("client_fix.unknown_risk", UNPROCESSABLE)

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
        previous=before,
        after={k: shown(v) for k, v in changed.items()},
    )
    if changed.keys() - {"client_risk_id"}:
        _mirror_plan(db, e, actor)
    if owner is not None and tell:
        user = db.get(User, owner)
        notifications.notify(
            db,
            [user] if user else [],
            NotificationKind.CLIENT_FIX_ASSIGNED,
            dedupe_key=f"client_fix_assigned:{e.id}:{e.version}",
            organization_id=e.organization_id,
            params=_params(e),
            link=link(e),
            actor_id=actor,
        )


def upload_audit(db: Session, e: ClientFix) -> Audit:
    """The audit a client's proof is stored with: the one that found the problem last."""
    audit = db.get(Audit, newest(db, [e.id])[e.id][0].audit_id)
    assert audit is not None
    return audit


def record_upload(db: Session, e: ClientFix, row: OperationFile, side: str) -> None:
    provider = side == "provider"
    _event(
        db,
        e,
        "file",
        None if provider else row.uploaded_by_user_id,
        side,
        file_id=str(row.id),
        filename=row.filename,
    )


# --- sharing with a running audit -----------------------------------------------------------


def _active_shares(db: Session, entry_ids: Iterable[uuid.UUID]) -> list[ClientFixShare]:
    return list(
        db.scalars(
            select(ClientFixShare)
            .join(Audit, Audit.id == ClientFixShare.audit_id)
            .where(
                ClientFixShare.client_fix_id.in_(list(entry_ids)),
                ClientFixShare.status.in_([FixShareStatus.SHARED, FixShareStatus.CHECKED]),
                Audit.status.in_(RUNNING),
            )
        )
    )


def share(
    db: Session, org_id: uuid.UUID, ids: Sequence[uuid.UUID], audit: Audit, actor: uuid.UUID
) -> int:
    """Show entries to the team of a running audit. Sharing twice changes nothing."""
    lock_list(db, org_id)
    db.refresh(audit)  # it may have ended while this request waited
    if audit.status in TERMINAL_STATUSES:
        raise err("client_fix.audit_ended")
    found = db.scalars(
        select(ClientFix)
        .where(ClientFix.id.in_(ids), ClientFix.organization_id == org_id)
        .order_by(ClientFix.number)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    if len(found) != len(set(ids)):
        raise err("client_fix.unknown", UNPROCESSABLE)
    already = {s.client_fix_id for s in _active_shares(db, ids) if s.audit_id == audit.id}
    added = 0
    for e in found:
        if e.id in already:
            continue
        _editable(e)
        s = ClientFixShare(
            client_fix_id=e.id,
            organization_id=org_id,
            audit_id=audit.id,
            status=FixShareStatus.SHARED,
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
            NotificationKind.CLIENT_FIXES_SHARED,
            dedupe_key=f"client_fixes_shared:{s.id}",
            audit_id=audit.id,
            params={"reference": audit.reference, "count": str(added)},
            link=audit_link(audit.id),
            actor_id=actor,
        )
    return added


def withdraw(db: Session, e: ClientFix, s: ClientFixShare, actor: uuid.UUID) -> None:
    """``s`` is locked. Only until the team has recorded something."""
    if s.status != FixShareStatus.SHARED:
        raise err("client_fix.not_withdrawable")
    audit = db.get(Audit, s.audit_id)
    assert audit is not None
    s.status = FixShareStatus.WITHDRAWN
    s.ended_at = utcnow()
    s.ended_by_user_id = actor
    db.flush()
    _event(db, e, "withdraw", actor, "client", audit=audit.reference)


def _shares_of(db: Session, audit: Audit) -> list[tuple[ClientFixShare, ClientFix]]:
    """What the audit's team may see; never a withdrawn share."""
    return [
        (s, e)
        for s, e in db.execute(
            select(ClientFixShare, ClientFix)
            .join(ClientFix, ClientFix.id == ClientFixShare.client_fix_id)
            .where(
                ClientFixShare.audit_id == audit.id,
                ClientFixShare.organization_id == audit.client_organization_id,
                ClientFixShare.status != FixShareStatus.WITHDRAWN,
            )
            .order_by(ClientFix.number)
        )
    ]


# --- what a team sees -----------------------------------------------------------------------


def file_seen(f: OperationFile) -> dict[str, Any]:
    return {
        "id": str(f.id),
        "filename": f.filename,
        "size_bytes": f.size_bytes,
        "scan_status": f.scan_status.value,
        "side": f.uploaded_side,
        "on": f.uploaded_at.date().isoformat(),
    }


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


def _update_seen(u: ClientFixUpdate) -> dict[str, Any]:
    return {
        "kind": u.kind.value,
        "body": u.body,
        "status": u.status.value,
        "proposed_due_date": u.proposed_due_date.isoformat() if u.proposed_due_date else None,
        "on": u.created_at.date().isoformat(),
    }


def evidence_count(v: ClientFixVerification) -> int:
    return len(v.evidence_ids) + len(v.file_ids) + bool(v.retest_id) + bool(v.assessment_id)


def _verification_seen(
    v: ClientFixVerification, own: bool, reference: str | None
) -> dict[str, Any]:
    return {
        "result": v.result.value,
        "note": v.note if own else None,
        "evidence": evidence_count(v),
        "on": v.created_at.date().isoformat(),
        "audit_reference": reference if own else None,
    }


def _basis(db: Session, e: ClientFix, last: ClientFixOccurrence) -> dict[str, Any]:
    """What the problem is; the same for every team that may see it."""
    vuln = db.get(Vulnerability, e.vulnerability_id) if e.vulnerability_id else None
    asset = db.get(Asset, e.asset_id) if e.asset_id else None
    return {
        "label": label(e),
        "kind": e.kind.value,
        "title": e.title,
        "rule_id": e.rule_id,
        "framework": e.framework,
        "control_id": e.control_id,
        "conclusion": last.conclusion.value if last.conclusion else None,
        "cve": vuln.cve_id if vuln else None,
        "kev": bool(vuln and vuln.kev_listed),
        "cvss": str(vuln.cvss_base_score) if vuln and vuln.cvss_base_score is not None else None,
        "target": e.target,
        "asset": asset.name if asset else None,
        "severity": last.severity.value if last.severity else None,
        "recommendation": e.recommendation,
    }


def _owner_name(db: Session, e: ClientFix) -> str | None:
    owner = db.get(User, e.owner_user_id) if e.owner_user_id else None
    return owner.full_name if owner else None


def _seen(db: Session, audit: Audit, e: ClientFix) -> dict[str, Any]:
    """An entry the client chose to show to the team of ``audit``: the problem, the work
    done on it, and what earlier audits concluded. Another audit firm is not named: only
    the audits of this firm carry a reference and a note."""
    found = occurrences(db, [e.id])[e.id]
    checked = verifications(db, [e.id]).get(e.id, [])
    refs = audits_by_id(db, [*(o.audit_id for o in found), *(v.audit_id for v in checked)])

    def own(audit_id: uuid.UUID) -> bool:
        return refs[audit_id][0].provider_organization_id == audit.provider_organization_id

    return {
        **_basis(db, e, last_of(found)[0]),
        "status": e.status.value,
        "plan": e.plan,
        "owner": _owner_name(db, e),
        "due_date": e.due_date.isoformat() if e.due_date else None,
        "found": [
            {
                "severity": o.severity.value if o.severity else None,
                "conclusion": o.conclusion.value if o.conclusion else None,
                "on": o.concluded_at.date().isoformat(),
                "audit_reference": refs[o.audit_id][0].reference if own(o.audit_id) else None,
            }
            for o in found
        ],
        "verifications": [
            _verification_seen(v, own(v.audit_id), refs[v.audit_id][0].reference) for v in checked
        ],
        "updates": [_update_seen(u) for u in updates(db, [e.id]).get(e.id, [])],
        "files": [
            file_seen(f)
            for f in files_of(db, e)
            if f.uploaded_side == "client" or f.audit_id == audit.id
        ],
        "match_id": None,
    }


@dataclass(frozen=True)
class _Window:
    """What the team of a completed audit may still follow: from its own conclusion until
    another audit concluded on the same problem."""

    mine: list[ClientFixOccurrence]
    until: datetime | None

    def has(self, at: datetime) -> bool:
        return at >= self.mine[0].created_at and (self.until is None or at < self.until)


def _window(db: Session, audit: Audit, e: ClientFix) -> _Window | None:
    found = occurrences(db, [e.id]).get(e.id, [])
    mine = [o for o in found if o.audit_id == audit.id]
    if not mine:
        return None
    after = [
        o.created_at
        for o in found
        if o.audit_id != audit.id and o.concluded_at > mine[0].concluded_at
    ]
    return _Window(last_of(mine), min(after, default=None))


def own_view(db: Session, audit: Audit, e: ClientFix) -> dict[str, Any] | None:
    """An entry as the team that found it follows it after its audit. The status is
    computed from the client's steps and from this audit's verifications alone, so it
    says nothing about another audit."""
    w = _window(db, audit, e)
    if w is None:
        return None
    ups = [u for u in updates(db, [e.id]).get(e.id, []) if w.has(u.created_at)]
    checks = [v for v in verifications(db, [e.id]).get(e.id, []) if v.audit_id == audit.id]
    steps: list[tuple[datetime, Step]] = [
        *((u.created_at, ("update", u.kind.value)) for u in ups),
        # Checked during the audit, then found by it: the conclusion counts.
        *(
            (v.created_at, ("result", v.result.value))
            for v in checks
            if v.created_at >= w.mine[0].created_at
        ),
    ]
    start = min((o.left_as for o in w.mine), key=_ORDER.index)
    status_now = replay(start, [s for _, s in sorted(steps, key=lambda x: x[0])])
    matches = [o.match_id for o in w.mine if o.match_id]
    if status_now != FixStatus.VERIFIED and matches:
        accepted = _acceptances(db, matches)
        if len(accepted) == len(matches):
            status_now = FixStatus.ACCEPTED
        elif status_now == FixStatus.ACCEPTED:
            status_now = FixStatus.OPEN
    current = w.until is None
    return {
        **_basis(db, e, w.mine[0]),
        "status": status_now.value,
        "plan": e.plan if current else None,
        "owner": _owner_name(db, e) if current else None,
        "due_date": e.due_date.isoformat() if current and e.due_date else None,
        "found": [
            {
                "severity": o.severity.value if o.severity else None,
                "conclusion": o.conclusion.value if o.conclusion else None,
                "on": o.concluded_at.date().isoformat(),
                "audit_reference": audit.reference,
            }
            for o in w.mine
        ],
        "verifications": [_verification_seen(v, True, audit.reference) for v in checks],
        "updates": [_update_seen(u) for u in ups],
        "files": [
            file_seen(f)
            for f in files_of(db, e)
            if (f.uploaded_side == "client" and w.has(f.uploaded_at))
            or (f.uploaded_side == "provider" and f.audit_id == audit.id)
        ],
        "match_id": str(matches[0]) if matches else None,
    }


@dataclass(frozen=True)
class Visible:
    entry_id: uuid.UUID
    seen: dict[str, Any]
    share: ClientFixShare | None  # None: a problem of this audit itself
    use_retest: bool = False  # verified on the vulnerability's own page, with its rules


def shared_with(db: Session, audit: Audit) -> list[Visible]:
    """After the audit ends: what its team saw then, nothing newer."""
    ended = audit.status in TERMINAL_STATUSES
    return [
        Visible(e.id, (s.seen or {}) if ended else _seen(db, audit, e), s)
        for s, e in _shares_of(db, audit)
        if not ended or s.seen is not None
    ]


def _by_retest(db: Session, audit: Audit, e: ClientFix) -> bool:
    """The audit asked for a remediation of the vulnerability, so its retest answers."""
    return any(f.audit.id == audit.id and f.remediation for f in _followed_matches(db, e))


def own_entries(db: Session, audit: Audit) -> list[Visible]:
    if audit.status != AuditStatus.COMPLETED:
        return []
    rows = db.scalars(
        select(ClientFix)
        .where(
            ClientFix.id.in_(
                select(ClientFixOccurrence.client_fix_id).where(
                    ClientFixOccurrence.audit_id == audit.id
                )
            )
        )
        .order_by(ClientFix.number)
    ).all()
    return [
        Visible(e.id, view, None, _by_retest(db, audit, e))
        for e in rows
        if (view := own_view(db, audit, e)) is not None
    ]


def visible(db: Session, audit: Audit, entry_id: uuid.UUID) -> Visible | None:
    """One entry, for the audit's team; anything else does not exist for it."""
    e = entry_of(db, audit.client_organization_id, entry_id)
    if e is None:
        return None
    if audit.status == AuditStatus.COMPLETED and (view := own_view(db, audit, e)) is not None:
        return Visible(e.id, view, None, _by_retest(db, audit, e))
    return next((v for v in shared_with(db, audit) if v.entry_id == entry_id), None)


# --- verification ---------------------------------------------------------------------------


def _verification_target(
    db: Session, audit: Audit, entry_id: uuid.UUID
) -> tuple[ClientFix, Visible]:
    """The entry, locked, if the team of ``audit`` may verify it now."""
    e = entry_of(db, audit.client_organization_id, entry_id, lock=True)
    v = visible(db, audit, entry_id) if e is not None else None
    if e is None or v is None:
        raise err("resource.not_found", status.HTTP_404_NOT_FOUND)
    if v.share is not None and audit.status in TERMINAL_STATUSES:
        raise err("audit.closed")
    if v.use_retest:
        raise err("client_fix.use_retest")
    return e, v


def require_verifiable(db: Session, audit: Audit, entry_id: uuid.UUID) -> ClientFix:
    return _verification_target(db, audit, entry_id)[0]


def verify(
    db: Session,
    audit: Audit,
    entry_id: uuid.UUID,
    actor: uuid.UUID,
    *,
    result: FixResult,
    note: str,
    evidence_ids: Sequence[uuid.UUID],
    file_ids: Sequence[uuid.UUID],
    assessment_id: uuid.UUID | None = None,
) -> ClientFixVerification:
    e, seen = _verification_target(db, audit, entry_id)
    note = _note(note)
    if result == FixResult.FIXED and seen.seen["status"] == FixStatus.VERIFIED.value:
        raise err("client_fix.already_verified")
    since = last_of(occurrences(db, [e.id])[e.id])[0].concluded_at
    evidence = _evidence(db, audit, evidence_ids, since)
    files = _team_files(db, audit, e, file_ids)
    if assessment_id is not None:
        _check_assessment(db, audit, e, assessment_id, result, since)
    if result == FixResult.FIXED and not evidence and not files and assessment_id is None:
        raise err("client_fix.evidence_required", UNPROCESSABLE)
    if seen.share is not None and seen.share.status == FixShareStatus.SHARED:
        seen.share.status = FixShareStatus.CHECKED
        seen.share.ended_at = utcnow()
        seen.share.ended_by_user_id = actor
    row = ClientFixVerification(
        client_fix_id=e.id,
        organization_id=e.organization_id,
        audit_id=audit.id,
        result=result,
        note=note,
        evidence_ids=evidence,
        file_ids=files,
        assessment_id=assessment_id,
        verified_by_user_id=actor,
        created_at=utcnow(),
    )
    _apply(db, audit, e, row)
    return row


def _check_assessment(
    db: Session,
    audit: Audit,
    e: ClientFix,
    assessment_id: uuid.UUID,
    result: FixResult,
    since: datetime,
) -> None:
    """The control assessed again by this audit answers for the entry, if it is the
    current conclusion on the same control, was made after the non-compliance was
    reported, has a source and says the same as the verification."""
    a = db.get(ComplianceAssessment, assessment_id)
    if a is None or a.audit_id != audit.id or e.kind != FixKind.COMPLIANCE:
        raise err("client_fix.unknown_evidence", UNPROCESSABLE)
    ref = lists.fixed(db, audit).get(a.framework)
    owner = ref.owner_id if ref else None
    if requirement_key(a.framework, a.control_id, owner) != e.identity:
        raise err("client_fix.unknown_evidence", UNPROCESSABLE)
    newest_id = db.scalar(
        select(ComplianceAssessment.id)
        .where(
            ComplianceAssessment.audit_id == audit.id,
            ComplianceAssessment.framework == a.framework,
            ComplianceAssessment.control_id == a.control_id,
        )
        .order_by(ComplianceAssessment.assessed_at.desc(), ComplianceAssessment.id.desc())
        .limit(1)
    )
    has_source = db.scalar(
        select(ComplianceAssessmentSource.id)
        .where(ComplianceAssessmentSource.assessment_id == a.id)
        .limit(1)
    )
    expected = {
        FixResult.FIXED: a.status == ComplianceStatus.COMPLIANT and has_source is not None,
        FixResult.NOT_FIXED: a.status in NON_COMPLIANCE,
        FixResult.NOT_VERIFIED: True,
    }[result]
    if newest_id != a.id or not expected:
        raise err("client_fix.assessment_differs", UNPROCESSABLE)
    if a.assessed_at <= since:
        raise err("client_fix.evidence_older", UNPROCESSABLE)


def _evidence(db: Session, audit: Audit, ids: Sequence[uuid.UUID], since: datetime) -> list[str]:
    rows = db.scalars(
        select(TechnicalEvidence).where(
            TechnicalEvidence.id.in_(ids), TechnicalEvidence.audit_id == audit.id
        )
    ).all()
    if len(rows) != len(set(ids)):
        raise err("client_fix.unknown_evidence", UNPROCESSABLE)
    for ev in rows:
        if ev.validation == EvidenceValidation.REJECTED or ev.purged_at is not None:
            raise err("client_fix.unusable_evidence", UNPROCESSABLE)
        # What was collected before the problem was reported cannot show that it is gone.
        if ev.collected_at <= since:
            raise err("client_fix.evidence_older", UNPROCESSABLE)
    return [str(ev.id) for ev in rows]


def _team_files(db: Session, audit: Audit, e: ClientFix, ids: Sequence[uuid.UUID]) -> list[str]:
    usable = {
        f.id: f for f in files_of(db, e) if f.uploaded_side == "provider" and f.audit_id == audit.id
    }
    if set(ids) - set(usable):
        raise err("client_fix.unknown_evidence", UNPROCESSABLE)
    if any(
        usable[i].scan_status != DocumentScanStatus.CLEAN or usable[i].purged_at is not None
        for i in ids
    ):
        raise err("client_fix.unusable_evidence", UNPROCESSABLE)
    return [str(i) for i in dict.fromkeys(ids)]


_OF_RETEST = {
    RetestResult.FIXED: FixResult.FIXED,
    RetestResult.NOT_FIXED: FixResult.NOT_FIXED,
    RetestResult.INCONCLUSIVE: FixResult.NOT_VERIFIED,
}


def _verify_by_retest(
    db: Session, audit: Audit, e: ClientFix, row: VulnerabilityRetest, *, partly: bool = False
) -> None:
    result = _OF_RETEST[row.result]
    _apply(
        db,
        audit,
        e,
        ClientFixVerification(
            client_fix_id=e.id,
            organization_id=e.organization_id,
            audit_id=audit.id,
            # One installation of several: nothing is closed yet.
            result=FixResult.NOT_VERIFIED if partly else result,
            note=row.note,
            evidence_ids=[],
            file_ids=[],
            retest_id=row.id,
            verified_by_user_id=row.performed_by_user_id,
            created_at=utcnow(),
        ),
    )


def _apply(db: Session, audit: Audit, e: ClientFix, v: ClientFixVerification) -> None:
    db.add(v)
    db.flush()  # before the entry: the database checks the status against it
    before = e.status
    if v.result == FixResult.FIXED and before != FixStatus.VERIFIED:
        _set_status(e, FixStatus.VERIFIED, at=v.created_at)
    elif v.result == FixResult.NOT_FIXED and before != FixStatus.ACCEPTED:
        _set_status(e, FixStatus.OPEN)
    e.version += 1
    db.flush()
    # No name: the client's history does not say which auditor checked.
    _event(
        db,
        e,
        "verification",
        None,
        "provider",
        before=before,
        note=v.note,
        audit=audit.reference,
        result=v.result.value,
        verification_id=str(v.id),
    )
    owner = db.get(User, e.owner_user_id) if e.owner_user_id else None
    notifications.notify(
        db,
        [*managers(db, e.organization_id), *([owner] if owner else [])],
        NotificationKind.CLIENT_FIX_CHECKED,
        dedupe_key=f"client_fix_checked:{v.id}",
        organization_id=e.organization_id,
        params=_params(e),
        link=link(e),
    )


# --- before completion, report --------------------------------------------------------------


@dataclass(frozen=True)
class BeforeCompletion:
    to_fix: list[Source] = field(default_factory=list)  # will enter the client's list
    unverified: list[Visible] = field(default_factory=list)  # shared, never checked


def before_completion(db: Session, audit: Audit) -> BeforeCompletion:
    if audit.status in TERMINAL_STATUSES:
        return BeforeCompletion()
    return BeforeCompletion(
        # Non-compliances have their own list (``compliance.assessments``).
        to_fix=_technical_sources(db, [audit.id]),
        unverified=[
            v
            for v in shared_with(db, audit)
            if v.share is not None and v.share.status == FixShareStatus.SHARED
        ],
    )


def snapshot_section(db: Session, audit: Audit, *, compliance: bool) -> list[dict[str, Any]]:
    """Earlier problems the client showed to this audit and what this audit verified: the
    technical ones for the technical report, the non-compliances for the compliance
    report. No people, no files, no other audit."""
    shown = [
        v
        for v in shared_with(db, audit)
        if (v.seen["kind"] == FixKind.COMPLIANCE.value) == compliance
    ]
    checks = verifications(db, [v.entry_id for v in shown])
    out = []
    for v in shown:
        mine = [c for c in checks.get(v.entry_id, []) if c.audit_id == audit.id]
        last = mine[-1] if mine else None
        out.append(
            {
                "reference": v.seen["label"],
                "kind": v.seen["kind"],
                "title": v.seen["title"],
                "target": v.seen["target"],
                "severity": v.seen["severity"],
                **({"conclusion": v.seen.get("conclusion")} if compliance else {}),
                "result": last.result.value if last else None,
                "note": last.note if last else None,
                "checked_at": last.created_at.isoformat() if last else None,
                "evidence": evidence_count(last) if last else 0,
            }
        )
    return out


# --- a known vulnerability changes ----------------------------------------------------------


def on_kev(db: Session, vuln: Vulnerability) -> int:
    """The vulnerability is now known to be exploited: tell the clients who still have it.
    Once per entry and listing; nothing else changes."""
    sent = 0
    for e in db.scalars(
        select(ClientFix).where(
            ClientFix.vulnerability_id == vuln.id, ClientFix.status != FixStatus.VERIFIED
        )
    ).all():
        since = vuln.kev_date_added.isoformat() if vuln.kev_date_added else "?"
        _event(db, e, "kev_listed", None, "system", cve=vuln.cve_id, since=since)
        owner = db.get(User, e.owner_user_id) if e.owner_user_id else None
        sent += notifications.notify(
            db,
            [*managers(db, e.organization_id), *([owner] if owner else [])],
            NotificationKind.CLIENT_FIX_KEV,
            dedupe_key=f"client_fix_kev:{e.id}:{since}",
            organization_id=e.organization_id,
            params={**_params(e), "cve": vuln.cve_id},
            link=link(e),
        )
    return sent


# --- counters and reminders -----------------------------------------------------------------


def dashboard_counters(db: Session, org_ids: list[uuid.UUID]) -> dict[str, int]:
    if not org_ids:
        return {}
    o = ClientFixOccurrence
    rank = case({s: i for s, i in _RANK.items()}, value=o.severity, else_=len(_RANK))
    last = (
        select(o.client_fix_id, o.severity)
        .where(o.organization_id.in_(org_ids))
        .ext(distinct_on(o.client_fix_id))
        .order_by(o.client_fix_id, o.concluded_at.desc(), rank)
        .subquery()
    )
    active = ClientFix.status.in_(list(ACTIVE))
    opened, high, late, declared = db.execute(
        select(
            func.count().filter(active),
            func.count().filter(active, last.c.severity.in_([Severity.CRITICAL, Severity.HIGH])),
            # as in ``overdue``
            func.count().filter(
                ClientFix.status.in_(list(TO_DO)), ClientFix.due_date < date.today()
            ),
            func.count().filter(ClientFix.status == FixStatus.DECLARED_FIXED),
        )
        .select_from(ClientFix)
        .outerjoin(last, last.c.client_fix_id == ClientFix.id)
        .where(ClientFix.organization_id.in_(org_ids))
    ).one()
    return {
        "client_fixes_open": opened,
        "client_fixes_high": high,
        "client_fixes_overdue": late,
        "client_fixes_declared": declared,
    }


def overdue(e: ClientFix, today: date) -> bool:
    return e.status in TO_DO and e.due_date is not None and e.due_date < today


def remind(db: Session, today: date) -> int:
    """Daily. The de-duplication key names the date and the step: once per person each."""
    sent = 0
    people: dict[uuid.UUID, tuple[list[User], set[uuid.UUID]]] = {}
    for e in db.scalars(select(ClientFix).where(ClientFix.status.in_(list(ACTIVE)))).all():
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
                NotificationKind.CLIENT_FIX_OWNER_MISSING,
                dedupe_key=f"client_fix_owner_missing:{e.id}:{e.owner_user_id}",
                organization_id=org,
                params=_params(e),
                link=link(e),
            )
        if e.status in TO_DO and e.due_date is not None and e.due_date <= today + timedelta(days=7):
            late = e.due_date < today
            sent += notifications.notify(
                db,
                [*to, *admins] if late else to,
                NotificationKind.CLIENT_FIX_DUE,
                dedupe_key=(
                    f"client_fix_due:{e.id}:{e.due_date.isoformat()}:{'late' if late else 'soon'}"
                ),
                organization_id=org,
                params={**_params(e), "due": e.due_date.isoformat()},
                link=link(e),
            )
    db.commit()
    return sent
