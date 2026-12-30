"""Sprint 19 — people leaving, under real concurrency.

Same method as tests/test_report_concurrency.py: committed data, one connection per
request, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_people_concurrency.py
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.db.session import get_engine
from app.models import (
    Membership,
    Organization,
    PersonRemoval,
    PersonRemovalEvent,
    User,
    UserSession,
)
from app.services import administrators
from app.services.people import open_work, removal
from tests.conftest import API, PASSWORD, LoggedIn
from tests.test_audits import Engagement, create_audit, link, privileged  # noqa: F401
from tests.test_operations import new_request
from tests.test_report_concurrency import (  # noqa: F401
    app,
    connection,
    db,
    deadlocks,
    race,
    twin,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)


def test_two_administrators_cannot_deactivate_each_other(
    make_org: Any,
    privileged: Any,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    def once() -> None:
        org = make_org(OrganizationKind.CLIENT)
        a, b = privileged(org, Role.CLIENT_ADMIN), privileged(org, Role.CLIENT_ADMIN)
        root = privileged(None, None, platform_admin=True)
        db.commit()
        base = f"/organizations/{org.id}/members"
        out = race(
            [
                lambda: a.patch(f"{base}/{b.user.id}", json={"is_active": False}),
                lambda: b.patch(f"{base}/{a.user.id}", json={"is_active": False}),
                # and an account closed at the same moment, on the platform's side
                lambda: root.post(f"/admin/users/{a.user.id}/deactivate"),
            ]
        )
        for r in out:
            assert not isinstance(r, Exception), repr(r)
        got = [r.status_code for r in out]
        # Either b goes (and then nobody may touch a), or a does, once or twice over.
        assert (got[0] == 200) != (200 in got[1:]), got
        db.expire_all()
        assert administrators.without_admin(db, [org.id]) == set()

    for _ in range(4):
        once()


# --- a removal, and whatever happens to the same person at the same moment -------------


def due(
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
    user: User,
    roots: tuple[LoggedIn, LoggedIn],
) -> uuid.UUID:
    """Approved, and its day has come."""
    row = removal.request(db, user, roots[0].user, "Asked in writing to be forgotten")
    db.commit()
    removal.prepare(db, row, user, roots[0].user)
    db.commit()
    removal.approve(db, row, user, roots[1].user)
    db.commit()
    return row.id


@pytest.fixture
def roots(privileged: Any) -> tuple[LoggedIn, LoggedIn]:  # noqa: F811
    return tuple(privileged(None, None, platform_admin=True) for _ in "ab")  # type: ignore[return-value]


def carry_out() -> dict[str, int]:
    with Session(get_engine(), expire_on_commit=False) as own:
        return removal.run_due(own)


def answers(out: list[Any]) -> list[Any]:
    for r in out:
        assert not isinstance(r, Exception), repr(r)
        assert getattr(r, "status_code", 200) < 500, r.text
    return out


@pytest.fixture
def leaver(
    make_org: Any,
    make_user: Any,
    db: Session,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Callable[[], tuple[Organization, User]]]:
    monkeypatch.setattr(get_settings(), "person_removal_wait_days", -1)
    monkeypatch.setattr(get_settings(), "login_rate_limit_per_minute", 100_000)
    monkeypatch.setattr(get_settings(), "login_ip_rate_limit_per_minute", 100_000)
    made: list[uuid.UUID] = []

    def make() -> tuple[Organization, User]:
        org = make_org(OrganizationKind.CLIENT)
        user = make_user(org, Role.CLIENT_USER)
        db.execute(update(Membership).where(Membership.user_id == user.id).values(is_active=False))
        db.commit()
        made.append(user.id)
        return org, user

    yield make
    # Whatever the order was, nobody was left between the two.
    db.expire_all()
    for user_id in made:
        person = db.get(User, user_id)
        assert person is not None
        if person.removed_at is not None:
            assert person.password_hash is None and not person.is_active
            left = select(UserSession.id).where(UserSession.user_id == user_id)
            assert db.scalars(left).all() == []
            active = select(Membership.id).where(
                Membership.user_id == user_id, Membership.is_active.is_(True)
            )
            assert db.scalars(active).all() == []


def test_a_removal_against_a_sign_in(
    app: Any,  # noqa: F811
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
    roots: tuple[LoggedIn, LoggedIn],
    leaver: Any,
) -> None:
    def once() -> None:
        _org, user = leaver()
        due(db, privileged, user, roots)
        body = {"email": user.email, "password": PASSWORD}
        clients = [TestClient(app, base_url="http://testserver") for _ in range(4)]
        out = answers(
            race(
                [
                    carry_out,
                    *(
                        lambda c=c: c.post(f"{API}/auth/login", json=body)  # type: ignore[misc]
                        for c in clients
                    ),
                ]
            )
        )
        assert out[0]["done"] == 1
        for c in clients:  # a session opened just before is gone with the account
            assert c.get(f"{API}/users/me").status_code == 401

    for _ in range(5):
        once()


def test_a_removal_against_a_new_place_in_an_organisation(
    make_org: Any,
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
    roots: tuple[LoggedIn, LoggedIn],
    leaver: Any,
) -> None:
    def once() -> None:
        org, user = leaver()
        other = make_org(OrganizationKind.CLIENT)
        here, there = privileged(org, Role.CLIENT_ADMIN), privileged(other, Role.CLIENT_ADMIN)
        address = user.email
        rid = due(db, privileged, user, roots)
        out = answers(
            race(
                [
                    carry_out,
                    lambda: here.patch(
                        f"/organizations/{org.id}/members/{user.id}", json={"is_active": True}
                    ),
                    lambda: there.post(
                        f"/organizations/{other.id}/invitations",
                        json={"email": address, "full_name": "Invited Again", "role": "viewer"},
                    ),
                ]
            )
        )
        db.expire_all()
        row = db.get(PersonRemoval, rid)
        assert row is not None
        gone = row.status == "DONE"
        assert out[0] == {"done": int(gone), "blocked": int(not gone), "failed": 0}
        if gone:
            assert out[1].status_code in (404, 409)
            if out[2].status_code == 201:  # the address was free by then: somebody new
                assert out[2].json()["user_id"] != str(user.id)
        else:  # access came first, and the removal waits for it to end
            assert row.blocked and "membership" in row.blocked

    for _ in range(5):
        once()


def test_a_removal_against_its_cancellation(
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
    roots: tuple[LoggedIn, LoggedIn],
    leaver: Any,
) -> None:
    def once() -> None:
        _org, user = leaver()
        rid = due(db, privileged, user, roots)
        where = f"/admin/people/removals/{rid}/cancel"
        out = answers(
            race([carry_out, carry_out, *(lambda s=s: s.post(where) for s in roots)])  # type: ignore[misc]
        )
        db.expire_all()
        row = db.get(PersonRemoval, rid)
        assert row is not None
        won = [r.status_code for r in out[2:]].count(200)
        assert out[0]["done"] + out[1]["done"] + won == 1
        assert row.status == ("CANCELLED" if won else "DONE")
        ends = db.scalars(
            select(PersonRemovalEvent.kind).where(
                PersonRemovalEvent.removal_id == rid,
                PersonRemovalEvent.kind.in_(("done", "cancelled")),
            )
        ).all()
        assert len(ends) == 1

    for _ in range(6):
        once()


def test_leaving_against_new_work(
    db: Session,  # noqa: F811
    make_org: Any,
    make_user: Any,
    privileged: Any,  # noqa: F811
    session_for: Any,
) -> None:
    """New work given while somebody leaves goes to the successor, is refused, or is still
    listed in the leaver's name and can be handed over: it is never lost from sight."""

    def once() -> None:
        provider, client = make_org(OrganizationKind.PROVIDER), make_org(OrganizationKind.CLIENT)
        link(db, provider, client)
        e = Engagement(
            provider=provider,
            client=client,
            lead=privileged(provider, Role.LEAD_AUDITOR),
            auditor=privileged(provider, Role.AUDITOR),
            client_admin=privileged(client, Role.CLIENT_ADMIN),
            client_user=session_for(make_user(client, Role.CLIENT_USER)),
        )
        aid = create_audit(e)["id"]
        user, heir = e.client_user.user, e.client_admin.user
        for n in range(2):
            new_request(e, aid, title=f"Before {n}", assignee_user_id=str(user.id))
        db.commit()
        where = f"/organizations/{client.id}/members/{user.id}"
        body = {
            "kind": "document",
            "title": "Meanwhile",
            "audience": "client",
            "assignee_user_id": str(user.id),
        }
        leads = [twin(e.lead) for _ in range(3)]
        out = answers(
            race(
                [
                    lambda: e.client_admin.post(
                        f"{where}/leave", json={"successors": {"requests": str(heir.id)}}
                    ),
                    *(
                        lambda s=s: s.post(f"/audits/{aid}/requests", json=body)  # type: ignore[misc]
                        for s in leads
                    ),
                ]
            )
        )
        assert out[0].status_code == 200, out[0].text
        made = [r.status_code for r in out[1:]].count(201)
        db.expire_all()
        with_heir = len(open_work.of(db, client, heir.id).get("requests", []))
        still = e.client_admin.get(f"{where}/open-work").json()["total"]
        assert with_heir + still == 2 + made
        r = e.client_admin.post(f"{where}/leave", json={"successors": {"requests": str(heir.id)}})
        assert r.status_code == 200
        assert e.client_admin.get(f"{where}/open-work").json()["total"] == 0

    for _ in range(4):
        once()
