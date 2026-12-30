"""Somebody leaves an organisation: what is open in their name goes to a colleague.

Allowed at once, with or without a successor (Q6): what nobody takes is left without an
owner, and the people responsible are told. ``membership_departures`` keeps what was
handed over to whom, in figures; the history of every item has its own entry.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Mapping

from fastapi import status
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind, TeamRole
from app.core.errors import AppError
from app.core.rbac import OrganizationKind, Permission
from app.models import Audit, MembershipDeparture, Organization
from app.services import notifications
from app.services.operations.common import client_member
from app.services.people import open_work


def check_successors(
    db: Session,
    org: Organization,
    leaving: uuid.UUID,
    successors: Mapping[str, uuid.UUID | None],
) -> None:
    for kind, user_id in successors.items():
        if kind not in open_work.BY_KEY:
            raise AppError("validation.invalid_choice", status.HTTP_422_UNPROCESSABLE_CONTENT)
        if user_id is not None and (
            user_id == leaving or client_member(db, org.id, user_id) is None
        ):
            raise AppError("departure.invalid_successor", status.HTTP_422_UNPROCESSABLE_CONTENT)


def hand_over(
    db: Session,
    org: Organization,
    user_id: uuid.UUID,
    actor: uuid.UUID,
    successors: Mapping[str, uuid.UUID | None],
) -> MembershipDeparture:
    """In the transaction that ends the membership, after it: the person is no longer
    somebody who can own anything here."""
    items = []
    taken: Counter[uuid.UUID] = Counter()
    left = 0
    left_in: Counter[uuid.UUID] = Counter()  # by audit
    for kind in open_work.KINDS:
        if org.kind not in kind.sides:
            continue
        to = successors.get(kind.key)
        rows = open_work.rows(db, kind, org.id, user_id, lock=True)
        given = 0
        for row in rows:
            # A meeting goes on without them: nothing is left to do.
            if kind.give(db, row, to, actor):
                given += 1
            elif kind.key != "meetings":
                left += 1
                for part in row:
                    if isinstance(part, Audit):
                        left_in[part.id] += 1
        if rows:
            items.append(
                {
                    "kind": kind.key,
                    "count": len(rows),
                    "given": given,
                    "successor_id": str(to) if to and given else None,
                }
            )
            if to:
                taken[to] += given
    departure = MembershipDeparture(
        organization_id=org.id, user_id=user_id, actor_user_id=actor, items=items
    )
    db.add(departure)
    db.flush()
    _tell(db, org, departure, actor, taken, left, left_in)
    return departure


def tell_open(
    db: Session, org: Organization, user_id: uuid.UUID, actor: uuid.UUID, key: str
) -> int:
    """Access ended without a hand-over, perhaps only for a while: nothing changes hands,
    but those responsible learn what is left in this person's name."""
    count = sum(len(items) for items in open_work.of(db, org, user_id).values())
    if count:
        notifications.notify(
            db,
            notifications.org_users_with(db, org.id, Permission.MEMBERS_MANAGE),
            NotificationKind.WORK_WITHOUT_OWNER,
            dedupe_key=f"work_without_owner:{org.id}:{user_id}:{key}",
            organization_id=org.id,
            params={"count": count, "where": org.name},
            link=f"/app/members?org={org.id}",
            actor_id=actor,
        )
    return count


def _tell(
    db: Session,
    org: Organization,
    departure: MembershipDeparture,
    actor: uuid.UUID,
    taken: Counter[uuid.UUID],
    left: int,
    left_in: Counter[uuid.UUID],
) -> None:
    """No names: a notification outlives the account it would name."""
    from app.models import User

    home = "/app/client" if org.kind == OrganizationKind.CLIENT else "/app/auditor"
    for user_id, count in taken.items():
        user = db.get(User, user_id)
        if user is not None and count:
            notifications.notify(
                db,
                [user],
                NotificationKind.WORK_HANDED_OVER,
                dedupe_key=f"work_handed_over:{departure.id}",
                organization_id=org.id,
                params={"count": count, "organization": org.name},
                link=home,
                actor_id=actor,
            )
    if left:
        notifications.notify(
            db,
            notifications.org_users_with(db, org.id, Permission.MEMBERS_MANAGE),
            NotificationKind.WORK_WITHOUT_OWNER,
            dedupe_key=f"work_without_owner:{departure.id}",
            organization_id=org.id,
            params={"count": left, "where": org.name},
            link=f"/app/members?org={org.id}",
            actor_id=actor,
        )
    for audit_id, count in left_in.items():
        audit = db.get(Audit, audit_id)
        assert audit is not None
        notifications.notify(
            db,
            notifications.team_users(db, audit_id, [TeamRole.LEAD_AUDITOR]),
            NotificationKind.WORK_WITHOUT_OWNER,
            dedupe_key=f"work_without_owner:{departure.id}:{audit_id}",
            audit_id=audit_id,
            params={"count": count, "where": audit.reference},
            link=f"/app/audits/{audit_id}/operations",
            actor_id=actor,
        )
