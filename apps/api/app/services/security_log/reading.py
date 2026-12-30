"""Which events of the log somebody is shown, and what they are shown of each.

An organisation sees what was recorded for it, and what was recorded for others or for
nobody but is about it. Before migration 0025 only the first was kept; for those earlier
events the second is found through the audit they name, and for sign-ins through the time
the person had access. What cannot be told is not shown.

Every rule on the kinds of events is in ``app/core/security_log.py``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import (
    CTE,
    ColumnElement,
    Select,
    String,
    and_,
    case,
    cast,
    exists,
    func,
    not_,
    or_,
    select,
    union_all,
)
from sqlalchemy.orm import InstrumentedAttribute, Session, aliased

from app.core import security_log as kinds
from app.core.i18n import get_locale, t
from app.core.rbac import OrganizationKind
from app.models import (
    Agent,
    Asset,
    Audit,
    AuditEvent,
    AuditEventOrganization,
    AuditTeamEvent,
    AuditTeamMember,
    ClientFix,
    ClientRisk,
    LibraryDocument,
    Membership,
    Organization,
    SecurityLogState,
    TechnicalTask,
    User,
)
from app.models import PlatformAdminGrant as Grant
from app.schemas.audits import LogActorKind, OrgRef
from app.schemas.security_log import AuditEventOut
from app.services.security_log.about import as_uuid

E = AuditEvent
# Two servers' clocks do not differ by more. Used only to start reading near a date.
CLOCKS = timedelta(days=1)


@dataclass(frozen=True)
class Filters:
    since: datetime | None = None
    until: datetime | None = None  # not included
    category: kinds.LogCategory | None = None
    outcome: str | None = None
    audit_id: uuid.UUID | None = None
    person_id: uuid.UUID | None = None  # who did it, or to whom it was done
    before_id: int | None = None


def state(db: Session) -> SecurityLogState:
    row = db.get(SecurityLogState, 1)
    assert row is not None  # written by migration 0025
    return row


# --- which events -------------------------------------------------------------------------


def _by_platform() -> ColumnElement[bool]:
    """Recorded with the event; for an earlier one, whether the account had the right then,
    or has it now and nothing says since when."""
    # Whether anything is known at all is asked first: the two lists are short and read
    # once, the period is looked up only for the few events of somebody in them.
    known = select(Grant.user_id).where(Grant.user_id.is_not(None), Grant.accepted_at.is_not(None))
    now = select(User.id).where(User.is_platform_admin.is_(True))
    return func.coalesce(
        E.by_platform_admin,
        or_(
            and_(
                E.actor_user_id.in_(known),
                exists().where(
                    Grant.user_id == E.actor_user_id,
                    Grant.accepted_at <= E.occurred_at,
                    or_(Grant.closed_at.is_(None), Grant.closed_at > E.occurred_at),
                ),
            ),
            and_(E.actor_user_id.in_(now), E.actor_user_id.not_in(known)),
        ),
        False,
    )


def _spans(org_id: uuid.UUID) -> CTE:
    """From when to when each person had access, as far as it is known: a time before an
    interruption is left out."""
    given_again = (
        select(E.target_id.label("target_id"), func.max(E.occurred_at).label("at"))
        .where(
            E.organization_id == org_id,
            or_(
                E.action == "membership.reactivate",
                and_(
                    E.action == "membership.update",
                    E.details[("changes", "is_active", "to")].astext == "true",
                ),
            ),
        )
        .group_by(E.target_id)
        .subquery()
    )
    return (
        select(
            Membership.user_id.label("user_id"),
            func.coalesce(given_again.c.at, Membership.created_at).label("since"),
            case(
                (Membership.is_active.is_(True), None),
                else_=func.coalesce(Membership.deactivated_at, Membership.created_at),
            ).label("until"),
        )
        .outerjoin(given_again, given_again.c.target_id == cast(Membership.user_id, String))
        .where(Membership.organization_id == org_id)
        .cte("spans")
    )


def _in_span(spans: CTE, user_id: ColumnElement[Any]) -> ColumnElement[bool]:
    return exists().where(
        spans.c.user_id == user_id,
        E.occurred_at >= spans.c.since,
        or_(spans.c.until.is_(None), E.occurred_at <= spans.c.until),
    )


def _narrow(
    stmt: Select[Any], db: Session, f: Filters, actions: Iterable[str], *, named: bool = True
) -> Select[Any]:
    wanted = set(actions)
    if f.category is not None:
        wanted = {a for a in wanted if kinds.KINDS[a].category == f.category}
    stmt = stmt.where(E.action.in_(sorted(wanted)))
    if f.since is not None:
        first = db.scalar(
            select(E.id)
            .where(E.occurred_at >= f.since - CLOCKS)
            .order_by(E.occurred_at, E.id)
            .limit(1)
        )
        stmt = stmt.where(E.occurred_at >= f.since)
        if first is not None:
            stmt = stmt.where(E.id >= first)
    if f.until is not None:
        stmt = stmt.where(E.occurred_at < f.until)
    if f.outcome is not None:
        stmt = stmt.where(E.outcome == f.outcome)
    if f.audit_id is not None:
        stmt = stmt.where(E.details["audit_id"].astext == str(f.audit_id))
    if f.person_id is not None:
        acted = E.actor_user_id == f.person_id
        if named:  # or searching for a name would tell which administrator it was
            acted = and_(acted, not_(_by_platform()))
        stmt = stmt.where(or_(acted, E.target_id == str(f.person_id)))
    if f.before_id is not None:
        stmt = stmt.where(E.id < f.before_id)
    return stmt


def of_organization(db: Session, org: Organization, f: Filters) -> list[Select[Any]]:
    """The numbers of the events the organisation is shown, as separate queries that
    never give the same one twice. Each can use its own index."""
    client = org.kind == OrganizationKind.CLIENT
    last = state(db).last_event_id
    ids = select(E.id)

    own = ids.where(E.organization_id == org.id)
    if client:
        # Files the audit team put in internal conversations, or at vulnerabilities that
        # are not confirmed, were once recorded for the client.
        own = own.where(
            or_(
                E.id > last,
                E.action != "document.scan",
                and_(
                    E.target_type != "vulnerability_document",
                    func.coalesce(E.details["owner_kind"].astext, "") != "CONVERSATION",
                ),
            )
        )
    out = [_narrow(own, db, f, kinds.OWN_CLIENT if client else kinds.OWN_FIRM)]
    about = ids.join(AuditEventOrganization, AuditEventOrganization.event_id == E.id).where(
        AuditEventOrganization.organization_id == org.id
    )
    if f.before_id is not None:
        about = about.where(AuditEventOrganization.event_id < f.before_id)
    out.append(_narrow(about, db, f, kinds.ABOUT_ORGANIZATION))
    if last == 0:
        return out

    earlier = ids.where(E.id <= last)
    others = E.organization_id.is_distinct_from(org.id)
    spans = _spans(org.id)
    members = select(Membership.user_id).where(Membership.organization_id == org.id)
    out += [
        _narrow(
            earlier.where(
                E.organization_id.is_(None),
                E.actor_user_id.in_(members),
                _in_span(spans, E.actor_user_id),  # type: ignore[arg-type]
            ),
            db,
            f,
            kinds.OF_ACCOUNTS,
        ),
        _narrow(
            earlier.where(
                E.organization_id.is_(None),
                exists().where(
                    cast(spans.c.user_id, String) == E.target_id,
                    E.occurred_at >= spans.c.since,
                    or_(spans.c.until.is_(None), E.occurred_at <= spans.c.until),
                ),
            ),
            db,
            f,
            kinds.EARLIER_OF_PERSONS,
        ),
        _narrow(earlier.where(others, E.target_id == str(org.id)), db, f, kinds.EARLIER_OF_LINKS),
    ]
    if client:
        audits = select(cast(Audit.id, String)).where(Audit.client_organization_id == org.id)
        out.append(
            _narrow(
                earlier.where(others, E.details["audit_id"].astext.in_(audits)),
                db,
                f,
                kinds.EARLIER_OF_AUDITS,
            )
        )
    return out


def of_platform(
    db: Session, organization_id: uuid.UUID | None, f: Filters, prefix: str | None = None
) -> list[Select[Any]]:
    stmt = select(E.id)
    if prefix:
        stmt = stmt.where(E.action.startswith(prefix, autoescape=True))
    if organization_id is not None:
        stmt = stmt.where(E.organization_id == organization_id)
    return [_narrow(stmt, db, f, kinds.PLATFORM, named=False)]


def newest(db: Session, parts: Sequence[Select[Any]], limit: int | None) -> list[AuditEvent]:
    """The newest events of all the parts. ``limit`` empty: all of them."""
    if limit is not None:
        parts = [select(p.order_by(E.id.desc()).limit(limit).subquery()) for p in parts]
    ids = union_all(*parts).subquery()
    stmt = select(E).where(E.id.in_(select(ids.c[0]))).order_by(E.id.desc())
    return list(db.scalars(stmt.limit(limit)))


def count(db: Session, parts: Sequence[Select[Any]]) -> int:
    ids = union_all(*parts).subquery()
    return db.scalar(select(func.count()).select_from(ids)) or 0


# --- one audit's history ------------------------------------------------------------------


def history_filter(audit: Audit, *, as_client: bool) -> ColumnElement[bool]:
    """What a reader of an audit sees of the events that name it. The audit team's work is
    shown to the team; the client sees its own, and what was addressed to it or touched
    its data (R118)."""
    named = and_(E.details["audit_id"].astext == str(audit.id), E.action.in_(sorted(kinds.KINDS)))
    if not as_client:
        return named
    client = audit.client_organization_id
    return and_(
        named,
        or_(
            and_(
                E.organization_id == client,
                E.action.in_(sorted(kinds.OWN_CLIENT)),
                or_(
                    E.action != "document.scan",
                    E.target_type != "vulnerability_document",
                ),
                func.coalesce(E.details["owner_kind"].astext, "") != "CONVERSATION",
            ),
            E.action.in_(sorted(kinds.CLIENT_HISTORY)),
            and_(
                E.action.in_(sorted(kinds.ABOUT_ORGANIZATION)),
                exists().where(
                    AuditEventOrganization.event_id == E.id,
                    AuditEventOrganization.organization_id == client,
                ),
            ),
        ),
    )


# --- how they are shown -------------------------------------------------------------------

_NAMES: dict[str, tuple[type[Any], InstrumentedAttribute[Any]]] = {
    "asset": (Asset, Asset.name),
    "agent": (Agent, Agent.name),
    "library_document": (LibraryDocument, LibraryDocument.title),
    "client_risk": (ClientRisk, ClientRisk.title),
    "client_fix": (ClientFix, ClientFix.title),
}


class Presenter:
    """Turns events into what one reader may see of them."""

    def __init__(self, db: Session, org: Organization | None, events: Sequence[AuditEvent]):
        """``org``: the organisation that reads; empty for a platform administrator."""
        self.db = db
        self.org = org
        self.locale = get_locale()
        targets: dict[str, set[uuid.UUID]] = {}
        audits: set[uuid.UUID] = set()
        for e in events:
            target = as_uuid(e.target_id)
            if e.target_type and target:
                targets.setdefault(e.target_type, set()).add(target)
            if found := as_uuid(e.details.get("audit_id")):
                audits.add(found)
        audits |= targets.get("audit", set())
        people = {e.actor_user_id for e in events if e.actor_user_id} | targets.get("user", set())
        self.users: dict[uuid.UUID, User] = {
            u.id: u for u in db.scalars(select(User).where(User.id.in_(people)))
        }
        # Since when, and until when, somebody was a platform administrator.
        self.grants: dict[uuid.UUID, list[tuple[datetime, datetime | None]]] = {}
        for user_id, start, stop in db.execute(
            select(Grant.user_id, Grant.accepted_at, Grant.closed_at).where(
                Grant.user_id.in_(people), Grant.accepted_at.is_not(None)
            )
        ):
            if user_id is not None and start is not None:
                self.grants.setdefault(user_id, []).append((start, stop))
        self.renames = self._renames(people, min((e.id for e in events), default=0))
        self.memberships: dict[uuid.UUID, dict[uuid.UUID, str]] = {}
        for user_id, org_id, name in db.execute(
            select(Membership.user_id, Organization.id, Organization.name)
            .join(Organization, Organization.id == Membership.organization_id)
            .where(Membership.user_id.in_(people))
        ):
            self.memberships.setdefault(user_id, {})[org_id] = name
        self.audits = {
            a.id: a.reference for a in db.scalars(select(Audit).where(Audit.id.in_(audits)))
        }
        self.partners = self._partners()
        self.organizations: dict[uuid.UUID, str] = {
            i: n
            for i, n in db.execute(
                select(Organization.id, Organization.name).where(
                    Organization.id.in_(
                        targets.get("organization", set())
                        | {e.organization_id for e in events if e.organization_id}
                    )
                )
            )
        }
        self.names: dict[tuple[str, uuid.UUID], str] = {}
        for kind, (model, column) in _NAMES.items():
            if targets.get(kind):
                for i, n in db.execute(select(model.id, column).where(model.id.in_(targets[kind]))):
                    self.names[kind, i] = n
        if tasks := targets.get("technical_task"):
            for i, n in db.execute(
                select(TechnicalTask.id, Asset.name)
                .join(Asset, Asset.id == TechnicalTask.asset_id)
                .where(TechnicalTask.id.in_(tasks))
            ):
                self.names["technical_task", i] = n

    def _renames(
        self, people: set[uuid.UUID], first: int
    ) -> dict[uuid.UUID, list[tuple[int, str | None]]]:
        """When each person changed their name since the first of these events, and what it
        was before: read from the log itself, where nobody can change it (R125)."""
        out: dict[uuid.UUID, list[tuple[int, str | None]]] = {}
        for i, user_id, before in self.db.execute(
            select(E.id, E.actor_user_id, E.details["from"].astext)
            .where(
                E.actor_user_id.in_(people),
                E.id >= first,
                or_(
                    E.action == "user.name_change",
                    # Until Sprint 21: that it changed, but not from what.
                    and_(
                        E.action == "user.profile_update",
                        E.details["fields"].contains(["full_name"]),
                    ),
                ),
            )
            .order_by(E.id)
        ):
            out.setdefault(user_id, []).append((i, before))
        return out

    def _name(self, user: User, e: AuditEvent) -> tuple[str, str | None, bool]:
        """What the person was called when it happened, today's name if it is another, and
        whether that cannot be told. A removed person has no other name than the code."""
        changes = [] if user.removed_at else self.renames.get(user.id, [])
        for i, before in changes:
            if i < e.id:
                continue
            if before is None:
                return user.full_name, None, True
            return before, user.full_name if user.full_name != before else None, False
        return user.full_name, None, False

    def _partners(self) -> set[uuid.UUID]:
        """The other side of this organisation's relationships, ended ones included."""
        if self.org is None:
            return set()
        from app.models import ProviderClientLink as Link

        mine = self.org.id
        rows = self.db.execute(
            select(Link.provider_organization_id, Link.client_organization_id).where(
                or_(Link.provider_organization_id == mine, Link.client_organization_id == mine)
            )
        )
        return {i for row in rows for i in row if i != mine}

    def _platform(self, e: AuditEvent) -> bool:
        if e.by_platform_admin is not None:
            return e.by_platform_admin
        user = self.users.get(e.actor_user_id) if e.actor_user_id else None
        if user is None:
            return False
        if had := self.grants.get(user.id):
            return any(a <= e.occurred_at and (b is None or b > e.occurred_at) for a, b in had)
        return user.is_platform_admin

    def _elsewhere(self, e: AuditEvent) -> str | None:
        """The other organisation somebody who acted belongs to, if this one may know it."""
        theirs = self.memberships.get(e.actor_user_id, {}) if e.actor_user_id else {}
        assert self.org is not None
        if e.organization_id not in (None, self.org.id):
            return theirs.get(e.organization_id)
        return next((n for i, n in sorted(theirs.items()) if i in self.partners), None)

    def _target_name(self, e: AuditEvent) -> tuple[str | None, str | None]:
        """With today's name, if it is a person who has another one now."""
        target = as_uuid(e.target_id)
        if e.target_type == "user" and target is not None:
            user = self.users.get(target)
            if user is None:
                return None, None
            ours = self.org is None or self.org.id in self.memberships.get(target, {})
            if not ours and not e.action.startswith("team."):
                return None, None
            return self._name(user, e)[:2]
        return self._thing_name(e), None

    def _thing_name(self, e: AuditEvent) -> str | None:
        target = as_uuid(e.target_id)
        if target is None or e.target_type is None:
            return None
        if e.target_type == "organization":
            return self.organizations.get(target)
        if e.target_type == "audit":
            return self.audits.get(target)
        return self.names.get((e.target_type, target))

    def out(self, e: AuditEvent) -> AuditEventOut:
        kind = kinds.KINDS[e.action]
        user = self.users.get(e.actor_user_id) if e.actor_user_id else None
        audit_id = as_uuid(e.details.get("audit_id")) or (
            as_uuid(e.target_id) if e.target_type == "audit" else None
        )
        name, name_now, unsure = self._name(user, e) if user else (None, None, False)
        named = {"actor_name": name, "actor_name_now": name_now, "actor_name_unsure": unsure}
        target_name, target_now = self._target_name(e)
        shown = AuditEventOut(
            id=e.id,
            occurred_at=e.occurred_at,
            category=kind.category,
            action=e.action,
            what=t(f"log.{e.action}", self.locale),
            outcome=e.outcome,
            actor_kind=LogActorKind.NOBODY,
            actor_name=None,
            actor_email=None,
            actor_organization=None,
            target_type=e.target_type,
            target_id=e.target_id,
            target_name=target_name,
            target_name_now=target_now,
            audit_id=audit_id if audit_id in self.audits else None,
            audit_reference=self.audits.get(audit_id) if audit_id else None,
            ip_address=None,
            browser=None,
            details=e.details,
        )
        if (
            e.action in ("user.name_change", "user.email_change")
            and user is not None
            and user.removed_at
        ):
            shown.details = {}  # the names of somebody who was removed
        open_ = {"ip_address": e.ip_address, "browser": e.user_agent}
        if self.org is None:
            who = LogActorKind.PLATFORM_ADMIN if self._platform(e) else LogActorKind.PERSON
            return shown.model_copy(
                update={
                    **open_,
                    **named,
                    "actor_kind": who if user or e.actor_email else LogActorKind.NOBODY,
                    "actor_email": e.actor_email,
                    "organization": OrgRef(
                        id=e.organization_id, name=self.organizations[e.organization_id]
                    )
                    if e.organization_id in self.organizations
                    else None,
                }
            )
        recorded_here = e.organization_id == self.org.id
        of_others = e.organization_id is not None and not recorded_here
        allowed = kinds.shown_details(e.action, of_others=of_others)
        shown.details = {k: v for k, v in shown.details.items() if k in allowed}
        if self._platform(e):
            shown.actor_kind = LogActorKind.PLATFORM_ADMIN
        elif e.actor_user_id is None:
            if recorded_here:  # an agent, or somebody who could not sign in here
                shown.actor_email = e.actor_email
                shown = shown.model_copy(update=open_)
        elif self.org.id in self.memberships.get(e.actor_user_id, {}):
            shown.actor_kind = LogActorKind.PERSON
            shown.actor_email = e.actor_email
            shown = shown.model_copy(update={**open_, **named})
        elif user is not None and (firm := self._elsewhere(e)):
            shown.actor_kind = LogActorKind.PERSON
            shown.actor_organization = firm
            shown = shown.model_copy(update=named)
        else:
            shown.actor_kind = LogActorKind.OTHER
        return shown


def page(db: Session, org: Organization, f: Filters, limit: int | None) -> list[AuditEventOut]:
    events = newest(db, of_organization(db, org, f), limit)
    presenter = Presenter(db, org, events)
    return [presenter.out(e) for e in events]


def platform_page(
    db: Session, organization_id: uuid.UUID | None, f: Filters, limit: int, prefix: str | None
) -> list[AuditEventOut]:
    events = newest(db, of_platform(db, organization_id, f, prefix), limit)
    presenter = Presenter(db, None, events)
    return [presenter.out(e) for e in events]


# --- what it can be searched by -----------------------------------------------------------


def people(db: Session, org: Organization) -> list[tuple[uuid.UUID, str, str | None]]:
    """The organisation's people, and for a client those of the firms who worked on its
    audits."""
    own = db.execute(
        select(User.id, User.full_name)
        .join(Membership, Membership.user_id == User.id)
        .where(Membership.organization_id == org.id)
    ).all()
    out: dict[uuid.UUID, tuple[str, str | None]] = {i: (n, None) for i, n in own}
    if org.kind == OrganizationKind.CLIENT:
        firm = aliased(Organization)
        team = (
            select(AuditTeamMember.user_id, AuditTeamMember.audit_id)
            .union(select(AuditTeamEvent.member_user_id, AuditTeamEvent.audit_id))
            .subquery()
        )
        for i, n, f in db.execute(
            select(User.id, User.full_name, firm.name)
            .join(team, team.c.user_id == User.id)
            .join(Audit, Audit.id == team.c.audit_id)
            .join(firm, firm.id == Audit.provider_organization_id)
            .where(Audit.client_organization_id == org.id)
            .distinct()
        ):
            out.setdefault(i, (n, f))
    return sorted(((i, n, f) for i, (n, f) in out.items()), key=lambda p: (p[2] or "", p[1]))


def audits(db: Session, org: Organization) -> list[Audit]:
    column = (
        Audit.client_organization_id
        if org.kind == OrganizationKind.CLIENT
        else Audit.provider_organization_id
    )
    return list(db.scalars(select(Audit).where(column == org.id).order_by(Audit.created_at.desc())))
