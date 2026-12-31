"""Sprint 22 — passkeys and security keys."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.accounts import KEYS_MAX
from app.core.config import get_settings
from app.core.rbac import Role
from app.core.security import hash_token
from app.db.base import utcnow
from app.models import AuditEvent, User, UserKey, UserKeyChallenge, UserSession
from app.services import recovery_codes, user_keys
from app.services.people import places, terms
from tests.conftest import API, PASSWORD, LoggedIn
from tests.soft_key import SoftKey, b64
from tests.test_account_changes import mails  # noqa: F401
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_data_export import code_for, path
from tests.test_own_account import Mails, refusal

KEYS = "/users/me/keys"
Add = Callable[..., SoftKey]


@pytest.fixture(autouse=True)
def unhurried(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "rate_limit_sensitive_per_minute",
        "mfa_rate_limit_per_minute",
        "mfa_ip_rate_limit_per_minute",
        "login_ip_rate_limit_per_minute",
        "login_rate_limit_per_minute",
    ):
        monkeypatch.setattr(get_settings(), name, 1000)


def by_code(db: Session, s: LoggedIn) -> dict[str, Any]:
    return {"password": PASSWORD, "code": code_for(db, s.user)}


def options(s: LoggedIn, where: str, **body: Any) -> dict[str, Any]:
    r = s.post(where, json=body or None)
    assert r.status_code == 200, r.text
    out: dict[str, Any] = r.json()["options"]
    return out


def by_key(s: LoggedIn, key: SoftKey) -> dict[str, Any]:
    return {"password": PASSWORD, "key": key.get(options(s, f"{KEYS}/confirm"))}


@pytest.fixture
def add(db: Session) -> Add:
    def _add(s: LoggedIn, name: str = "Test key", **how: Any) -> SoftKey:
        key = SoftKey(**how)
        r = s.post(KEYS, json=key.create(options(s, f"{KEYS}/new", **by_code(db, s)), name))
        assert r.status_code == 201, r.text
        return key

    return _add


def anonymous(app: Any) -> TestClient:
    return TestClient(app, base_url="http://testserver")


def ask_alone(c: TestClient) -> dict[str, Any]:
    r = c.post(f"{API}/auth/key/options")
    assert r.status_code == 200, r.text
    out: dict[str, Any] = r.json()["options"]
    return out


def alone(c: TestClient, key: SoftKey, **said: Any) -> Any:
    return c.post(f"{API}/auth/key", json=key.get(ask_alone(c), **said))


def reasons(db: Session, action: str) -> list[str]:
    return list(
        db.scalars(
            select(AuditEvent.details["reason"].astext)
            .where(AuditEvent.action == action, AuditEvent.outcome == "failure")
            .order_by(AuditEvent.id)
        )
    )


def after_password(session_for: Any, user: User) -> LoggedIn:
    s: LoggedIn = session_for(user, verify_mfa=False)
    assert s.body["status"] == "mfa_required"
    return s


# --- adding, listing, removing -------------------------------------------------------------


def test_a_key_is_added_used_and_removed(
    eng: Engagement,  # noqa: F811
    db: Session,
    app: Any,
    add: Add,
    session_for: Any,
    mails: Mails,  # noqa: F811
) -> None:
    me = eng.client_user
    assert me.get(KEYS).json() == {
        "keys": [],
        "codes_off": False,
        "can_add": True,
        "can_turn_codes_off": False,
        "can_remove": True,
    }
    asked = options(me, f"{KEYS}/new", **by_code(db, me))
    assert asked["rp"] == {"id": "localhost", "name": "CYBERAUDIT PRO"}
    assert asked["attestation"] == "none"  # the make of the device is not asked for
    key = SoftKey(synced=True)
    r = me.post(KEYS, json=key.create(asked, "  My phone "))
    assert r.status_code == 201, r.text
    [shown] = r.json()["keys"]
    assert shown["name"] == "My phone" and shown["synced"] and shown["alone"]
    assert shown["last_used_at"] is None
    assert [m[:2] for m in mails] == [(me.user.email, "key_added")] and "My phone" in mails[0][2]
    # The next one is asked not to be this one.
    asked = options(me, f"{KEYS}/new", **by_code(db, me))
    assert [c["id"] for c in asked["excludeCredentials"]] == [b64(key.id)]

    assert alone(anonymous(app), key).status_code == 200
    assert me.get(KEYS).json()["keys"][0]["last_used_at"] is not None
    r = me.patch(f"{KEYS}/{shown['id']}", json={"name": "Old phone"})
    assert r.json()["keys"][0]["name"] == "Old phone"

    other = session_for(me.user)
    r = me.post(f"{KEYS}/{shown['id']}/remove", json=by_code(db, me))
    assert r.status_code == 200 and r.json()["keys"] == []
    # Perhaps it was stolen: what it opened is closed.
    assert other.get("/users/me").status_code == 401 and me.get(KEYS).status_code == 200
    assert mails[-1][1] == "key_removed" and "Old phone" in mails[-1][2]
    assert alone(anonymous(app), key).status_code == 401


def test_adding_and_removing_ask_who_it_is(
    eng: Engagement,  # noqa: F811
    db: Session,
    add: Add,
) -> None:
    me = eng.client_user
    add(me)
    key_id = me.get(KEYS).json()["keys"][0]["id"]
    for where in (f"{KEYS}/new", f"{KEYS}/{key_id}/remove"):
        assert refusal(me.post(where, json={"password": PASSWORD})) == (400, "auth.code_needed")
        assert refusal(me.post(where, json={"password": "x", "code": code_for(db, me.user)})) == (
            400,
            "auth.current_password_invalid",
        )
    # A key made without asking first, and one answered in another session.
    made = SoftKey().create({"challenge": b64(b"x" * 32), "user": {"id": b64(b"u")}})
    assert refusal(me.post(KEYS, json=made)) == (400, "auth.key_invalid")
    made = SoftKey().create(
        options(eng.client_admin, f"{KEYS}/new", **by_code(db, eng.client_admin))
    )
    assert refusal(me.post(KEYS, json=made)) == (400, "auth.key_invalid")
    assert reasons(db, "auth.key_added") == ["unknown_challenge", "other_purpose"]
    assert len(me.get(KEYS).json()["keys"]) == 1


def test_a_key_made_wrongly_is_refused(eng: Engagement, db: Session) -> None:  # noqa: F811
    me = eng.client_user

    def begin() -> dict[str, Any]:
        return options(me, f"{KEYS}/new", **by_code(db, me))

    good = SoftKey()
    asked = begin()
    assert me.post(KEYS, json=good.create(asked)).status_code == 201
    assert refusal(me.post(KEYS, json=good.create(asked))) == (400, "auth.key_invalid")  # once
    assert refusal(me.post(KEYS, json=good.create(begin()))) == (409, "keys.already")
    for wrong in (
        SoftKey(origin="https://localhost.example.com").create(begin()),
        SoftKey(rp_id="example.com").create(begin()),
        SoftKey().create(begin()) | {"attestation": b64(b"\xff\xff")},
        SoftKey().create(begin()) | {"id": b64(b"another")},
        SoftKey().create(begin()) | {"client_data": b64(b"[]")},
        SoftKey().create(begin(), type="webauthn.get"),
        SoftKey().create(begin(), crossOrigin=True),
    ):
        assert refusal(me.post(KEYS, json=wrong)) == (400, "auth.key_invalid")
    late = begin()
    db.execute(update(UserKeyChallenge).values(expires_at=utcnow()))
    db.commit()
    assert refusal(me.post(KEYS, json=SoftKey().create(late))) == (400, "auth.key_invalid")
    assert reasons(db, "auth.key_added")[-1] == "too_late"
    assert me.post(KEYS, json=SoftKey().create(begin(), "two\nlines")).status_code == 422
    assert len(me.get(KEYS).json()["keys"]) == 1


def test_ten_at_most(eng: Engagement, db: Session, add: Add) -> None:  # noqa: F811
    me = eng.client_user
    begun = options(me, f"{KEYS}/new", **by_code(db, me))
    for n in range(KEYS_MAX):
        add(me, f"Key {n}")
    assert me.get(KEYS).json()["can_add"] is False
    r = me.post(f"{KEYS}/new", json=by_code(db, me))
    assert refusal(r) == (409, "keys.limit")
    assert refusal(me.post(KEYS, json=SoftKey().create(begun))) == (409, "keys.limit")


def test_the_keys_of_others_are_not_there(eng: Engagement, db: Session, add: Add) -> None:  # noqa: F811
    add(eng.client_admin)
    theirs = eng.client_admin.get(KEYS).json()["keys"][0]["id"]
    me = eng.client_user
    assert me.patch(f"{KEYS}/{theirs}", json={"name": "Mine"}).status_code == 404
    assert me.post(f"{KEYS}/{theirs}/remove", json=by_code(db, me)).status_code == 404
    assert me.get(KEYS).json()["keys"] == []


# --- in place of the code ------------------------------------------------------------------


def test_a_key_after_the_password(
    eng: Engagement,  # noqa: F811
    db: Session,
    add: Add,
    session_for: Any,
) -> None:
    me = eng.client_user
    s = after_password(session_for, me.user)
    assert s.body["has_keys"] is False
    assert refusal(s.post("/auth/mfa/key/options")) == (409, "keys.none")
    # One that does not check the person is enough here: the password was given.
    key = add(me, verifies=False)
    s = after_password(session_for, me.user)
    assert s.body["has_keys"] is True
    asked = options(s, "/auth/mfa/key/options")
    assert [c["id"] for c in asked["allowCredentials"]] == [b64(key.id)]
    r = s.post("/auth/mfa/key", json=key.get(asked, handle=False))
    assert r.status_code == 200 and r.json()["status"] == "authenticated"
    assert s.get("/users/me").status_code == 200
    mine = [x for x in s.get("/users/me/sessions").json() if x["current"]]
    assert [x["mfa_method"] for x in mine] == ["key"]


def test_another_persons_key_does_not_help(
    eng: Engagement,  # noqa: F811
    add: Add,
    session_for: Any,
) -> None:
    add(eng.client_user)
    theirs = add(eng.client_admin)
    s = after_password(session_for, eng.client_user.user)
    asked = options(s, "/auth/mfa/key/options")
    assert refusal(s.post("/auth/mfa/key", json=theirs.get(asked))) == (401, "auth.key_invalid")
    assert s.get("/users/me").status_code == 403


def test_a_key_confirms_an_action(
    eng: Engagement,  # noqa: F811
    db: Session,
    add: Add,
) -> None:
    me = eng.client_user
    key = add(me)
    used = by_key(me, key)
    assert me.post("/users/me/recovery-codes", json=used).status_code == 200
    r = me.post("/users/me/recovery-codes", json=used)
    assert refusal(r) == (400, "auth.key_invalid")  # once
    # The password is still asked for, and one proof, not two and not none.
    r = me.post("/users/me/recovery-codes", json=by_key(me, key) | {"password": "x"})
    assert refusal(r) == (400, "auth.current_password_invalid")
    for body in ({"password": PASSWORD}, by_key(me, key) | {"code": "123456"}):
        assert me.post("/users/me/recovery-codes", json=body).status_code == 422
    # An answer given for signing in is not one for confirming, nor the other way round.
    other = {"password": PASSWORD, "key": key.get(ask_alone(me.client))}
    assert refusal(me.post("/users/me/recovery-codes", json=other)) == (400, "auth.key_invalid")
    r = me.client.post(f"{API}/auth/key", json=by_key(me, key)["key"])
    assert refusal(r) == (401, "auth.key_invalid")
    event = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.action == "auth.identity_confirm", AuditEvent.outcome == "success")
        .order_by(AuditEvent.id.desc())
    ).first()
    assert event and event.details == {"for": "person.recovery_codes", "method": "key"}


def test_a_key_replaces_the_authenticator_and_exports(
    eng: Engagement,  # noqa: F811
    add: Add,
) -> None:
    me = eng.client_admin
    key = add(me)
    proof = by_key(me, key)
    r = me.post("/auth/mfa/replace", json={"current_password": PASSWORD, "key": proof["key"]})
    assert r.status_code == 200, r.text
    r = me.post(path(eng.client), json=by_key(me, key) | {"lang": "ro"})
    assert r.status_code == 201, r.text


# --- without a password --------------------------------------------------------------------


def test_a_passkey_signs_in_alone(
    eng: Engagement,  # noqa: F811
    db: Session,
    app: Any,
    add: Add,
) -> None:
    key = add(eng.client_user)
    c = anonymous(app)
    asked = ask_alone(c)
    assert asked["userVerification"] == "required" and not asked.get("allowCredentials")
    r = c.post(f"{API}/auth/key", json=key.get(asked))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "authenticated"
    assert r.json()["user"]["email"] == eng.client_user.user.email
    assert c.get(f"{API}/users/me").status_code == 200
    # The cookies are those of any sign-in: writing needs the second one.
    assert c.patch(f"{API}/users/me", json={"locale": "en"}).status_code == 403


def test_every_refusal_looks_the_same(
    eng: Engagement,  # noqa: F811
    db: Session,
    app: Any,
    add: Add,
) -> None:
    user = eng.client_user.user
    good = add(eng.client_user)
    c = anonymous(app)
    answers = []

    # unknown key; one that only was touched; a false page; another address; a frame
    answers.append(alone(c, SoftKey()))
    good.verifies = False
    answers.append(alone(c, good))
    good.verifies, good.origin = True, "https://cyberaudit.example.com"
    answers.append(alone(c, good))
    good.origin, good.rp_id = "http://localhost:3000", "example.com"
    answers.append(alone(c, good))
    good.rp_id = "localhost"
    answers.append(alone(c, good, crossOrigin=True))
    # signed by somebody else, with another's name on it, and used twice
    forged = SoftKey()
    forged.id, forged.user_handle, forged.count = good.id, good.user_handle, 1000
    answers.append(alone(c, forged))
    handle, good.user_handle = good.user_handle, b64(uuid.uuid4().bytes)
    answers.append(alone(c, good))
    good.user_handle = handle
    asked = ask_alone(c)
    assert c.post(f"{API}/auth/key", json=good.get(asked)).status_code == 200
    answers.append(c.post(f"{API}/auth/key", json=good.get(asked)))
    late = ask_alone(c)
    db.execute(update(UserKeyChallenge).values(expires_at=utcnow() - timedelta(seconds=1)))
    db.commit()
    answers.append(c.post(f"{API}/auth/key", json=good.get(late)))
    # an account that is locked or closed
    for change in (
        {"locked_until": utcnow() + timedelta(minutes=5)},
        {"locked_until": None, "is_active": False},
    ):
        db.execute(update(User).where(User.id == user.id).values(**change))
        db.commit()
        answers.append(alone(c, good))
    # nonsense
    nonsense = good.get(ask_alone(c))
    answers.append(c.post(f"{API}/auth/key", json=nonsense | {"authenticator_data": b64(b"x")}))
    answers.append(c.post(f"{API}/auth/key", json=nonsense | {"client_data": b64(b"\xff{")}))

    assert {(a.status_code, a.text) for a in answers} == {(401, answers[0].text)}
    assert reasons(db, "auth.key_sign_in") == [
        "unknown_key",
        "invalid",
        "other_page",
        "invalid",
        "other_page",
        "invalid",
        "other_account",
        "unknown_challenge",
        "too_late",
        "locked",
        "disabled",
        "invalid",
        "malformed",
    ]


def test_a_copied_key_is_refused_and_told(
    eng: Engagement,  # noqa: F811
    db: Session,
    app: Any,
    add: Add,
    mails: Mails,  # noqa: F811
) -> None:
    key = add(eng.client_user)
    c = anonymous(app)
    for _ in range(3):
        assert alone(c, key).status_code == 200
    key.count -= 2  # the copy, made two sign-ins ago
    assert refusal(alone(c, key)) == (401, "auth.key_invalid")
    assert reasons(db, "auth.key_sign_in") == ["counter"]
    assert mails[-1][:2] == (eng.client_user.user.email, "key_copied")
    assert db.scalar(select(func.count()).where(AuditEvent.action == "auth.key_copied")) == 1
    # Those that are synced do not count at all, and that is fine.
    synced = add(eng.client_admin, synced=True, counts=False)
    assert [alone(c, synced).status_code for _ in range(2)] == [200, 200]


def test_a_flood_is_limited(
    eng: Engagement,  # noqa: F811
    app: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(get_settings(), "login_ip_rate_limit_per_minute", 3)
    c = anonymous(app)
    codes = [c.post(f"{API}/auth/key/options").status_code for _ in range(8)]
    assert (
        codes[-1] == 429
        and c.post(f"{API}/auth/key", json=SoftKey().get({"challenge": b64(b"x")})).status_code
        == 429
    )


def test_the_second_proof_does_not_use_up_the_codes(
    eng: Engagement,  # noqa: F811
    add: Add,
    session_for: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = add(eng.client_user)
    s = after_password(session_for, eng.client_user.user)
    asked = options(s, "/auth/mfa/key/options")
    # Somebody who signs in and confirms a few things with a key in one minute is not stopped.
    monkeypatch.setattr(get_settings(), "mfa_rate_limit_per_minute", 1)
    assert s.post("/auth/mfa/key", json=key.get(asked)).status_code == 200
    for _ in range(3):
        assert s.post("/users/me/recovery-codes", json=by_key(s, key)).status_code == 200
    monkeypatch.setattr(get_settings(), "rate_limit_sensitive_per_minute", 1)
    s = after_password(session_for, eng.client_user.user)
    assert s.post("/auth/mfa/key/options").status_code == 429
    assert s.post("/auth/mfa/key", json=key.get(asked)).status_code == 429


# --- only with a key -----------------------------------------------------------------------


def test_without_codes_a_false_page_has_nothing_to_ask_for(
    eng: Engagement,  # noqa: F811
    db: Session,
    add: Add,
    session_for: Any,
    mails: Mails,  # noqa: F811
) -> None:
    me = eng.client_user
    first = add(me, "First")
    off, on = f"{KEYS}/codes-off", f"{KEYS}/codes-on"
    assert refusal(me.post(off, json=by_key(me, first))) == (409, "keys.two_needed")
    add(me, "Second")
    assert me.get(KEYS).json()["can_turn_codes_off"] is True
    assert refusal(me.post(off, json=by_code(db, me))) == (400, "keys.with_a_key")
    r = me.post(off, json=by_key(me, first))
    assert r.status_code == 200 and r.json()["codes_off"] is True and not r.json()["can_remove"]
    assert mails[-1][1] == "codes_off"

    # Neither when signing in nor inside.
    s = after_password(session_for, me.user)
    assert s.body["codes_off"] is True
    r = s.post("/auth/mfa/verify", json={"code": code_for(db, me.user)})
    assert refusal(r) == (401, "auth.codes_off")
    assert s.get("/users/me").status_code == 403
    r = me.post("/users/me/recovery-codes", json=by_code(db, me))
    assert refusal(r) == (400, "auth.codes_off")
    r = s.post("/auth/mfa/key", json=first.get(options(s, "/auth/mfa/key/options")))
    assert r.status_code == 200

    # Two stay.
    for shown in me.get(KEYS).json()["keys"]:
        r = me.post(f"{KEYS}/{shown['id']}/remove", json=by_key(me, first))
        assert refusal(r) == (409, "keys.two_stay")
    assert me.post(on, json=by_key(me, first)).json()["codes_off"] is False
    assert refusal(me.post(on, json=by_key(me, first))) == (409, "keys.codes_not_off")
    assert me.post("/users/me/recovery-codes", json=by_code(db, me)).status_code == 200
    assert mails[-2][1] == "codes_on"


def test_with_all_keys_lost_a_recovery_code_leads_back(
    eng: Engagement,  # noqa: F811
    db: Session,
    add: Add,
    session_for: Any,
) -> None:
    me = eng.client_user
    first = add(me, "First")
    add(me, "Second")
    codes = me.post("/users/me/recovery-codes", json=by_key(me, first)).json()["recovery_codes"]
    assert me.post(f"{KEYS}/codes-off", json=by_key(me, first)).status_code == 200

    s = after_password(session_for, me.user)
    assert s.post("/auth/mfa/verify", json={"code": codes[0]}).status_code == 200
    just = {"password": PASSWORD}
    assert s.get("/users/me/security").json()["recovery_sign_in"] is True
    # A new key at once, or codes again and the lost keys away.
    assert s.post(KEYS, json=SoftKey().create(options(s, f"{KEYS}/new", **just))).status_code == 201
    assert s.post(f"{KEYS}/codes-on", json=just).json()["codes_off"] is False
    for shown in s.get(KEYS).json()["keys"]:
        assert s.post(f"{KEYS}/{shown['id']}/remove", json=just).status_code == 200
    # Not for what has nothing to do with the loss.
    assert s.post("/users/me/recovery-codes", json=just).status_code == 422
    s.user = me.user
    assert s.post("/users/me/recovery-codes", json=by_code(db, s)).status_code == 200


def test_without_a_password(
    eng: Engagement,  # noqa: F811
    db: Session,
    app: Any,
    add: Add,
) -> None:
    """Somebody who only has the company account."""
    me = eng.client_user
    me.user.password_hash = None
    db.commit()
    key = add(me)
    assert (
        me.post("/users/me/recovery-codes", json={"key": by_key(me, key)["key"]}).status_code == 200
    )
    assert alone(anonymous(app), key).status_code == 200


# --- administrators ------------------------------------------------------------------------


def test_a_reset_takes_the_keys_as_well(
    eng: Engagement,  # noqa: F811
    db: Session,
    app: Any,
    add: Add,
    privileged: Any,  # noqa: F811
) -> None:
    me = eng.client_user
    first = add(me)
    add(me)
    assert me.post(f"{KEYS}/codes-off", json=by_key(me, first)).status_code == 200
    admin = privileged(None, None, platform_admin=True)
    body = {"reason": "phone and keys lost, checked by video"}
    assert admin.post(f"/admin/users/{me.user.id}/mfa-reset", json=body).status_code == 200
    db.expire_all()
    assert db.scalar(select(func.count()).where(UserKey.user_id == me.user.id)) == 0
    assert me.user.codes_off_at is None
    assert alone(anonymous(app), first).status_code == 401
    event = db.scalars(select(AuditEvent).where(AuditEvent.action == "admin.user_mfa_reset")).one()
    assert event.details["keys_removed"] == 2


def test_administrators_may_have_to_use_a_key(
    eng: Engagement,  # noqa: F811
    db: Session,
    app: Any,
    add: Add,
    session_for: Any,
    privileged: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = privileged(None, None, platform_admin=True)
    with pytest.raises(RuntimeError, match="two keys"):
        monkeypatch.setattr(get_settings(), "platform_admin_key_required", True)
        user_keys.assert_administrators_can_enter(db)
    # Their own account stays open, to add one; nothing else.
    assert admin.get("/auth/session").json()["key_required"] is True
    for where in ("/admin/users", "/organizations", "/audits", f"/organizations/{eng.client.id}"):
        assert refusal(admin.get(where)) == (403, "auth.key_required"), where
    first = add(admin)
    with pytest.raises(RuntimeError):
        user_keys.assert_administrators_can_enter(db)
    add(admin)
    user_keys.assert_administrators_can_enter(db)
    assert admin.get("/admin/users").status_code == 403  # this session began without one

    c = anonymous(app)
    r = alone(c, first)
    assert r.status_code == 200 and r.json()["key_required"] is False
    assert c.get(f"{API}/admin/users").status_code == 200
    s = after_password(session_for, admin.user)
    s.post("/auth/mfa/key", json=first.get(options(s, "/auth/mfa/key/options")))
    assert s.get("/admin/users").status_code == 200
    # Everybody else as before.
    assert eng.client_user.get("/auth/session").json()["key_required"] is False
    assert eng.client_user.get(f"/organizations/{eng.client.id}").status_code == 200
    # Somebody who is no longer active does not count.
    admin.user.is_active = False
    db.flush()
    with pytest.raises(RuntimeError):
        user_keys.assert_administrators_can_enter(db)


def test_an_sso_only_organisation_stays_closed_to_a_passkey(
    eng: Engagement,  # noqa: F811
    db: Session,
    app: Any,
    add: Add,
) -> None:
    """As it is to a password (Sprint 13): open only to its own administrators."""
    keys = {s.user.id: add(s) for s in (eng.client_user, eng.client_admin)}
    eng.client.sso_required = True
    db.commit()
    seen = {}
    for user_id, key in keys.items():
        r = alone(anonymous(app), key)
        assert r.status_code == 200, r.text
        seen[user_id] = len(r.json()["user"]["memberships"])
    assert seen == {eng.client_user.user.id: 0, eng.client_admin.user.id: 1}


# --- what is held --------------------------------------------------------------------------


def test_what_the_person_and_the_log_see(
    eng: Engagement,  # noqa: F811
    db: Session,
    add: Add,
    privileged: Any,  # noqa: F811
) -> None:
    me = eng.client_user
    before = {p.category: p.count for p in places.of(db, me.user)}
    add(me, "Blue key")
    after = {p.category: p.count for p in places.of(db, me.user)}
    assert after["sign_in"] == before["sign_in"] + 1
    mine = me.get("/users/me/security/events").json()
    assert "auth.key_added" in [e["action"] for e in mine]
    boss = privileged(eng.client, Role.CLIENT_ADMIN)
    log = boss.get(f"/organizations/{eng.client.id}/audit-events").text
    assert "auth.key_added" in log and "Blue key" not in log


def test_open_questions_are_deleted(eng: Engagement, db: Session, add: Add) -> None:  # noqa: F811
    me = eng.client_user
    add(me)
    options(me, f"{KEYS}/confirm")
    ask_alone(me.client)
    assert terms.purge(db)["key_challenges"] == 0
    assert terms.purge(db)["key_challenges"] == 0
    db.execute(update(UserKeyChallenge).values(expires_at=utcnow() - timedelta(minutes=1)))
    db.commit()
    assert terms.purge(db)["key_challenges"] == 2
    # Nothing in the database is of use to whoever reads it.
    key = db.scalars(select(UserKey)).one()
    assert key.public_key and not hasattr(key, "private_key")


def test_a_recovery_sign_in_is_noted_for_its_session_only(
    eng: Engagement,  # noqa: F811
    db: Session,
    session_for: Any,
) -> None:
    me = eng.client_user
    code = recovery_codes.renew(db, me.user.id)[0]
    db.commit()
    s = after_password(session_for, me.user)
    assert s.post("/auth/mfa/verify", json={"code": code}).status_code == 200
    token = hash_token(s.client.cookies.get(get_settings().session_cookie_name) or "")
    row = db.scalars(select(UserSession).where(UserSession.token_hash == token)).one()
    assert row.mfa_method == "recovery_code"
    assert refusal(me.post(f"{KEYS}/new", json={"password": PASSWORD})) == (400, "auth.code_needed")
