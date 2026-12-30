"""Sprint 21 — accounts and platform administrators, under real concurrency.

Same method as tests/test_report_concurrency.py: committed data, one connection per
request, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_own_account_concurrency.py
"""

from __future__ import annotations

import os
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.models import EmailChange, Membership, PlatformAdminGrant, User, UserSession
from app.services import email_change, platform_admins, recovery_codes
from tests.conftest import API
from tests.test_audits import privileged  # noqa: F401
from tests.test_own_account import proof
from tests.test_people_concurrency import answers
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
BASE = "/admin/platform-admins"
WHY = "Replaces a colleague who leaves"


@pytest.fixture(autouse=True)
def roomy(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "login_rate_limit_per_minute",
        "login_ip_rate_limit_per_minute",
        "mfa_rate_limit_per_minute",
        "rate_limit_sensitive_per_minute",
        "rate_limit_recovery_per_hour",
        "rate_limit_admin_per_minute",
    ):
        monkeypatch.setattr(get_settings(), name, 100_000)


def nobody(db: Session) -> None:  # noqa: F811
    """Only those who have the right: somebody removed by another test cannot be changed."""
    db.execute(update(User).where(User.is_platform_admin.is_(True)).values(is_platform_admin=False))


@pytest.fixture(autouse=True)
def alone(db: Session) -> None:  # noqa: F811
    """Administrators of other tests would make "the last one" impossible to reach."""
    nobody(db)
    db.commit()


def active(db: Session) -> int:  # noqa: F811
    db.expire_all()
    n = db.scalar(
        select(func.count()).where(User.is_platform_admin.is_(True), User.is_active.is_(True))
    )
    return int(n or 0)


def anyone(app: Any) -> TestClient:  # noqa: F811
    return TestClient(app, base_url="http://testserver")


def ready(db: Session, user: User, address: str) -> email_change.Asked:  # noqa: F811
    asked = email_change.ask(db, user, address)
    db.commit()
    return asked


def test_two_accounts_take_the_same_address(
    app: Any,  # noqa: F811
    make_org: Any,
    make_user: Any,
    db: Session,  # noqa: F811
) -> None:
    before = deadlocks(db)

    def once() -> None:
        org = make_org(OrganizationKind.CLIENT)
        address = f"same-{uuid.uuid4().hex[:8]}@example.com"
        links = [ready(db, make_user(org, Role.CLIENT_USER), address).confirm for _ in "abc"]
        out = answers(
            race(
                [
                    lambda t=t: anyone(app).post(  # type: ignore[misc]
                        f"{API}/auth/email-change/confirm", json={"token": t}
                    )
                    for t in links
                ]
            )
        )
        assert sorted(r.status_code for r in out) == [200, 409, 409]
        db.expire_all()
        assert len(db.scalars(select(User).where(User.email == address)).all()) == 1

    for _ in range(4):
        once()
    assert deadlocks(db) == before


def test_confirmed_and_stopped_at_the_same_moment(
    app: Any,  # noqa: F811
    make_user: Any,
    db: Session,  # noqa: F811
) -> None:
    before = deadlocks(db)

    def once() -> None:
        user = make_user()
        old, new = user.email, f"n-{uuid.uuid4().hex[:8]}@example.com"
        asked = ready(db, user, new)
        calls = [("confirm", asked.confirm)] * 2 + [("stop", asked.stop)] * 2
        out = answers(
            race(
                [
                    lambda w=w, t=t: anyone(app).post(  # type: ignore[misc]
                        f"{API}/auth/email-change/{w}", json={"token": t}
                    )
                    for w, t in calls
                ]
            )
        )
        won = [i for i, r in enumerate(out) if r.status_code < 300]
        assert len(won) == 1, [r.status_code for r in out]
        db.expire_all()
        row = db.scalars(select(EmailChange).where(EmailChange.user_id == user.id)).one()
        done = won[0] < 2
        assert (row.outcome, user.email) == (("done", new) if done else ("stopped", old))

    for _ in range(4):
        once()
    assert deadlocks(db) == before


def test_one_recovery_code_signs_in_once(
    make_user: Any,
    session_for: Any,
    db: Session,  # noqa: F811
) -> None:
    def once() -> None:
        user = make_user()
        code = recovery_codes.renew(db, user.id)[0]
        db.commit()
        waiting = [session_for(user, verify_mfa=False) for _ in range(4)]
        out = answers(
            race(
                [
                    lambda s=s: s.post("/auth/mfa/verify", json={"code": code})  # type: ignore[misc]
                    for s in waiting
                ]
            )
        )
        assert sorted(r.status_code for r in out) == [200, 401, 401, 401]

    for _ in range(3):
        once()


def test_two_administrators_leave_at_once(
    privileged: Any,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    before = deadlocks(db)

    def once() -> None:
        nobody(db)
        a, b = (privileged(None, None, platform_admin=True) for _ in "ab")
        db.commit()
        bodies = [proof(db, s, reason=WHY) for s in (a, b)]
        db.commit()
        out = answers(
            race(
                [
                    lambda: a.post(f"{BASE}/users/{a.user.id}/end", json=bodies[0]),
                    lambda: b.post(f"{BASE}/users/{b.user.id}/end", json=bodies[1]),
                ]
            )
        )
        assert sorted(r.status_code for r in out) == [204, 409]
        assert active(db) == 1

    for _ in range(4):
        once()
    assert deadlocks(db) == before


def test_each_takes_the_right_of_the_other(
    privileged: Any,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    before = deadlocks(db)

    def once() -> None:
        nobody(db)
        a, b = (privileged(None, None, platform_admin=True) for _ in "ab")
        bodies = [proof(db, s, reason=WHY) for s in (a, b)]
        db.commit()
        out = answers(
            race(
                [
                    lambda: a.post(f"{BASE}/users/{b.user.id}/end", json=bodies[0]),
                    lambda: b.post(f"{BASE}/users/{a.user.id}/end", json=bodies[1]),
                    # and an account closed on the same side, the way of Sprint 03
                    lambda: twin(a).post(f"/admin/users/{b.user.id}/deactivate"),
                ]
            )
        )
        assert active(db) == 1, [r.status_code for r in out]

    for _ in range(4):
        once()
    assert deadlocks(db) == before


def test_accepted_while_an_organisation_gives_access(
    make_org: Any,
    make_user: Any,
    privileged: Any,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    """The two roles are never mixed, whichever comes first."""
    before = deadlocks(db)
    one, two = (privileged(None, None, platform_admin=True) for _ in "ab")

    def once() -> None:
        org = make_org(OrganizationKind.CLIENT)
        admin, person = privileged(org, Role.CLIENT_ADMIN), privileged(None, None)
        grant = platform_admins.propose(
            db, one.user, email=person.user.email, full_name="", locale="ro", reason=WHY
        )
        platform_admins.approve(db, two.user, grant.id)
        body = proof(db, person)
        db.commit()
        invite = {"email": person.user.email, "full_name": "Mara Ilie", "role": "client_user"}
        answers(
            race(
                [
                    lambda: person.post("/users/me/platform-admin/accept", json=body),
                    lambda: admin.post(f"/organizations/{org.id}/invitations", json=invite),
                ]
            )
        )
        db.expire_all()
        access = db.scalar(select(func.count()).where(Membership.user_id == person.user.id))
        assert person.user.is_platform_admin == (access == 0)

    for _ in range(4):
        once()
    assert deadlocks(db) == before


def test_approved_twice_and_withdrawn_at_once(
    privileged: Any,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    before = deadlocks(db)
    one, two, three = (privileged(None, None, platform_admin=True) for _ in "abc")

    def once() -> None:
        address = f"n-{uuid.uuid4().hex[:8]}@example.com"
        grant = platform_admins.propose(
            db, one.user, email=address, full_name="Mara Ilie", locale="ro", reason=WHY
        )
        bodies = [proof(db, s) for s in (two, three)]
        db.commit()
        path = f"{BASE}/{grant.id}"
        out = answers(
            race(
                [
                    lambda: two.post(f"{path}/approve", json=bodies[0]),
                    lambda: three.post(f"{path}/approve", json=bodies[1]),
                    lambda: one.post(f"{path}/refuse", json={}),
                ]
            )
        )
        got = [r.status_code for r in out]
        assert got[:2].count(204) <= 1, got
        db.expire_all()
        row = db.get(PlatformAdminGrant, grant.id)
        assert row is not None and row.outcome == ("withdrawn" if got[2] == 204 else None)
        assert row.accepted_at is None
        accounts = db.scalars(select(User).where(User.email == address)).all()
        assert len(accounts) == got[:2].count(204)
        assert not any(u.is_platform_admin for u in accounts)
        assert (
            db.scalars(
                select(UserSession).where(UserSession.user_id.in_([u.id for u in accounts]))
            ).all()
            == []
        )

    for _ in range(4):
        once()
    assert deadlocks(db) == before
