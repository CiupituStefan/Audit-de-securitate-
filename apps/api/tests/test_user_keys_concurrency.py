"""Sprint 22 — keys, with committed data and requests at the same moment.

CA_RUN_CONCURRENCY=1 pytest tests/test_user_keys_concurrency.py
"""

from __future__ import annotations

import os
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.accounts import KEYS_MAX, WRONG_ANSWERS
from app.core.config import get_settings
from app.models import AuditEvent, UserKey, UserSession
from tests.conftest import API, LoggedIn
from tests.soft_key import SoftKey
from tests.test_report_concurrency import app, connection, db, deadlocks, race  # noqa: F401
from tests.test_user_keys import KEYS, Add, add, by_code, by_key, options, unhurried  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6


@pytest.fixture
def me(db: Session, make_user: Any, session_for: Any) -> LoggedIn:  # noqa: F811
    s: LoggedIn = session_for(make_user())
    db.commit()
    return s


def codes(out: list[Any]) -> list[int]:
    for r in out:
        assert not isinstance(r, BaseException), repr(r)
    return sorted(r.status_code for r in out)


def another(s: LoggedIn) -> TestClient:
    """The same session from a second window."""
    c = TestClient(s.client.app, base_url="http://testserver")
    c.cookies.update(s.client.cookies)
    return c


def at_once(s: LoggedIn, calls: list[tuple[str, dict[str, Any]]]) -> list[Any]:
    return race(
        [
            lambda c=another(s), p=path, b=body: c.post(f"{API}{p}", json=b, headers=s.headers())
            for path, body in calls
        ]
    )


def test_one_answer_opens_one_session(db: Session, me: LoggedIn, add: Add) -> None:  # noqa: F811
    key = add(me)
    before = deadlocks(db)
    asked = me.client.post(f"{API}/auth/key/options").json()["options"]
    out = at_once(me, [("/auth/key", key.get(asked))] * N)
    assert codes(out) == [200] + [401] * (N - 1)
    proof = by_key(me, key)
    out = at_once(me, [("/users/me/recovery-codes", proof)] * N)
    assert codes(out) == [200] + [400] * (N - 1)
    assert deadlocks(db) == before


def test_the_last_two_keys_removed_at_once(db: Session, me: LoggedIn, add: Add) -> None:  # noqa: F811
    """While codes are off two stay, whoever is first."""
    first = add(me, "First")
    add(me, "Second")
    add(me, "Third")
    assert me.post(f"{KEYS}/codes-off", json=by_key(me, first)).status_code == 200
    before = deadlocks(db)
    ids = [k["id"] for k in me.get(KEYS).json()["keys"]]
    # All made before, by one key that counts: handed over in the order it counted.
    out = at_once(me, [(f"{KEYS}/{i}/remove", by_key(me, first)) for i in ids])
    codes(out)
    db.expire_all()
    left = db.scalar(select(func.count()).where(UserKey.user_id == me.user.id))
    assert left == 2
    assert deadlocks(db) == before


def test_codes_turned_off_while_a_key_is_removed(
    db: Session,  # noqa: F811
    me: LoggedIn,
    add: Add,  # noqa: F811
) -> None:
    """Never codes off with one key."""
    for _ in range(4):
        first = add(me, synced=True, counts=False)
        add(me)
        [_, two] = me.get(KEYS).json()["keys"]
        out = at_once(
            me,
            [
                (f"{KEYS}/codes-off", by_key(me, first)),
                (f"{KEYS}/{two['id']}/remove", by_key(me, first)),
            ],
        )
        assert codes(out) == [200, 409]
        state = me.get(KEYS).json()
        assert (state["codes_off"], len(state["keys"])) in ((True, 2), (False, 1))
        if state["codes_off"]:
            assert me.post(f"{KEYS}/codes-on", json=by_key(me, first)).status_code == 200
        for shown in state["keys"]:
            r = me.post(f"{KEYS}/{shown['id']}/remove", json=by_code(db, me))
            assert r.status_code == 200, r.text
            db.commit()


def test_no_more_than_ten(db: Session, me: LoggedIn, add: Add) -> None:  # noqa: F811
    first = add(me, synced=True, counts=False)
    for _ in range(KEYS_MAX - 3):
        add(me)
    db.commit()
    made = [
        (KEYS, SoftKey().create(options(me, f"{KEYS}/new", **by_key(me, first)))) for _ in range(N)
    ]
    assert codes(at_once(me, made)) == [201] * 2 + [409] * (N - 2)


def test_many_guesses_at_once_end_the_session(
    db: Session,  # noqa: F811
    me: LoggedIn,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R133: no more than five are looked at, however many are sent together."""
    monkeypatch.setattr(get_settings(), "mfa_max_failures_per_hour", 1000)
    body = {"current_password": "x", "new_password": "Other-Horse-77!"}
    out = at_once(me, [("/auth/password/change", body)] * 12)
    assert codes(out) == [400] * (WRONG_ANSWERS - 1) + [401] * (12 - WRONG_ANSWERS + 1)
    tried = db.scalar(
        select(func.count()).where(
            AuditEvent.actor_user_id == me.user.id,
            AuditEvent.action == "auth.password_change",
        )
    )
    assert tried == WRONG_ANSWERS
    assert (
        db.scalar(
            select(func.count()).where(
                UserSession.user_id == me.user.id, UserSession.revoked_at.is_(None)
            )
        )
        == 0
    )
