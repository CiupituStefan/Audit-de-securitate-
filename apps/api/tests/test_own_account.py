"""Sprint 21 — a person changes the address of their account, renews the recovery codes and
sees what the log says about the account."""

from __future__ import annotations

import re
import uuid
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.accounts import EmailChangeOutcome
from app.core.audit_domain import NotificationKind, TokenPurpose
from app.core.config import get_settings
from app.core.security import hash_token
from app.core.sso import LinkMethod
from app.db.base import utcnow
from app.models import (
    AuditEvent,
    EmailChange,
    Membership,
    MfaRecoveryCode,
    Notification,
    SsoIdentity,
    User,
    UserSession,
)
from app.services import account_tokens, email_change, recovery_codes
from app.services.people import places, removal
from tests.conftest import PASSWORD, LoggedIn
from tests.test_account_changes import mails  # noqa: F401
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_data_export import code_for
from tests.test_security_log import log

API = "/api/v1"
TO = "new.address@example.com"
Mails = list[tuple[str, str, str]]


def proof(db: Session, s: LoggedIn, **more: Any) -> dict[str, Any]:
    return {"password": PASSWORD, "code": code_for(db, s.user), **more}


def refusal(r: Any) -> tuple[int, str]:
    return r.status_code, r.json()["error"]["code"]


def ask(db: Session, s: LoggedIn, address: str = TO) -> Any:
    return s.post("/users/me/email-change", json=proof(db, s, email=address))


def recorded(s: LoggedIn, org: Any, action: str) -> list[dict[str, Any]]:
    return [e for e in log(s, org) if e["action"] == action]


def token_in(mails: Mails, name: str) -> str:  # noqa: F811
    body = next(b for _, n, b in mails if n == name)
    return body.split("#token=")[1].split()[0]


def follow(client: TestClient, what: str, token: str) -> Any:
    return client.post(f"{API}/auth/email-change/{what}", json={"token": token})


def told(db: Session, user: User, kind: NotificationKind) -> list[Notification]:
    return list(
        db.scalars(
            select(Notification).where(Notification.user_id == user.id, Notification.kind == kind)
        )
    )


def sessions(db: Session, user: User) -> int:
    open_ = UserSession.revoked_at.is_(None)
    return len(db.scalars(select(UserSession).where(UserSession.user_id == user.id, open_)).all())


# ------------------------------------------------------------------ the address


def test_the_address_changes_only_when_the_new_one_is_proven(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me, old = eng.client_user, eng.client_user.user.email
    reset = account_tokens.issue(db, me.user, TokenPurpose.PASSWORD_RESET)
    r = ask(db, me, " New.Address@Example.com ")
    assert r.status_code == 201, r.text
    assert r.json()["new_email"] == TO
    assert [(to, n) for to, n, _ in mails] == [
        (old, "email_change_requested"),
        (TO, "email_change_confirm"),
    ]
    # Each mailbox gets its own link only, and nothing that could sign anybody in.
    confirm, stop = (
        token_in(mails, "email_change_confirm"),
        token_in(mails, "email_change_requested"),
    )
    assert confirm not in mails[0][2] and stop not in mails[1][2]
    assert old not in mails[1][2] and PASSWORD not in mails[0][2] + mails[1][2]
    assert re.search(r"\d+\.\d+\.\d+\.\d+", mails[0][2] + mails[1][2]) is None
    assert "/confirm-email#token=" in mails[1][2] and "/stop-email-change#token=" in mails[0][2]
    kept = db.scalars(select(EmailChange)).one()
    assert (kept.confirm_hash, kept.stop_hash) == (hash_token(confirm), hash_token(stop))
    # Nothing yet.
    assert me.get("/users/me").json()["email"] == old
    assert me.get("/users/me/security").json()["email_change"]["new_email"] == TO
    assert recorded(eng.client_admin, eng.client, "user.email_change") == []

    r = follow(client, "confirm", confirm)
    assert (r.status_code, r.json()) == (200, {"email": TO})
    db.refresh(me.user)
    assert me.user.email == TO
    assert mails[-1][:2] == (old, "email_changed") and TO in mails[-1][2]
    # Everybody signs in again, with the new address.
    assert sessions(db, me.user) == 0
    assert me.get("/users/me").status_code == 401
    for address, status in ((old, 401), (TO, 200)):
        r = client.post(f"{API}/auth/login", json={"email": address, "password": PASSWORD})
        assert r.status_code == status, address
    # What was sent to the old mailbox no longer works, and neither link works twice.
    for what, token in (("confirm", confirm), ("stop", stop)):
        assert refusal(follow(client, what, token)) == (400, "auth.token_invalid")
    r = client.post(
        f"{API}/auth/password/reset", json={"token": reset, "new_password": "Other-Horse-77!"}
    )
    assert refusal(r) == (400, "auth.token_invalid")


def test_the_administrators_are_told_and_the_log_keeps_the_address(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me, old = eng.client_user, eng.client_user.user.email
    me.user.full_name = "Ioana Pop"
    ask(db, me)
    assert told(db, eng.client_admin.user, NotificationKind.MEMBER_EMAIL_CHANGED) == []
    mails_before = len(mails)
    follow(client, "confirm", token_in(mails, "email_change_confirm"))
    (row,) = told(db, eng.client_admin.user, NotificationKind.MEMBER_EMAIL_CHANGED)
    assert row.params["name"] == "Ioana Pop" and row.organization_id == eng.client.id
    assert old not in str(row.params) and TO not in str(row.params)
    assert row.in_app and [n for _, n, _ in mails[mails_before:]] == ["email_changed"]
    text = eng.client_admin.get("/notifications").json()
    assert "Ioana Pop" in str(text)
    for other in (eng.lead, eng.auditor):  # another organisation
        assert told(db, other.user, NotificationKind.MEMBER_EMAIL_CHANGED) == []
    (event,) = recorded(eng.client_admin, eng.client, "user.email_change")
    assert event["details"] == {"from": old, "to": TO}
    # What did not change anything stays between the person and the platform.
    kinds = {e["action"] for e in log(eng.client_admin, eng.client)}
    assert "user.email_change_request" not in kinds


def test_a_name_change_is_told_in_the_application(
    eng: Engagement,  # noqa: F811
    db: Session,
    mails: Mails,  # noqa: F811
) -> None:
    me = eng.client_user
    me.user.full_name = "Ioana Pop"
    db.commit()
    assert me.patch("/users/me", json={"full_name": "Ioana Rusu"}).status_code == 200
    (row,) = told(db, eng.client_admin.user, NotificationKind.MEMBER_NAME_CHANGED)
    assert (row.params["from"], row.params["to"]) == ("Ioana Pop", "Ioana Rusu")
    assert mails == [] and told(db, me.user, NotificationKind.MEMBER_NAME_CHANGED) == []
    listed = eng.client_admin.get("/notifications").json()
    assert "Ioana Pop" in str(listed) and "Ioana Rusu" in str(listed)


def test_the_old_address_stops_it(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me, old = eng.client_user, eng.client_user.user.email
    ask(db, me)
    assert follow(client, "stop", token_in(mails, "email_change_requested")).status_code == 204
    r = follow(client, "confirm", token_in(mails, "email_change_confirm"))
    assert refusal(r) == (400, "auth.token_invalid")
    db.refresh(me.user)
    assert me.user.email == old
    assert sessions(db, me.user) == 0  # whoever asked is out as well
    assert db.scalars(select(EmailChange.outcome)).all() == [EmailChangeOutcome.STOPPED]


@pytest.mark.parametrize("how", ["change", "reset", "authenticator"])
def test_a_new_password_or_authenticator_ends_what_waits(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    session_for: Any,
    make_user: Any,
    mails: Mails,  # noqa: F811
    how: str,
) -> None:
    """Whoever asked knew the password: when the owner replaces it, their link ends too."""
    me, old, new = eng.client_user, eng.client_user.user.email, "Other-Horse-77!"
    assert ask(db, me).status_code == 201
    confirm = token_in(mails, "email_change_confirm")
    if how == "change":
        body = {"current_password": PASSWORD, "new_password": new}
        assert me.post("/auth/password/change", json=body).status_code == 204
    elif how == "reset":
        reset = account_tokens.issue(db, me.user, TokenPurpose.PASSWORD_RESET)
        db.commit()
        r = client.post(f"{API}/auth/password/reset", json={"token": reset, "new_password": new})
        assert r.status_code == 204, r.text
    else:
        r = session_for(make_user(platform_admin=True)).post(
            f"/admin/users/{me.user.id}/mfa-reset", json={"reason": "Checked on the phone"}
        )
        assert r.status_code == 200, r.text
    assert refusal(follow(client, "confirm", confirm)) == (400, "auth.token_invalid")
    db.refresh(me.user)
    assert me.user.email == old
    assert db.scalars(select(EmailChange)).one().outcome == "withdrawn"


def test_an_address_in_use_is_never_said_to_be(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me, other = eng.client_user, eng.lead.user
    free, taken = ask(db, me), None
    mails.clear()
    taken = ask(db, me, other.email)
    assert (free.status_code, set(free.json())) == (taken.status_code, set(taken.json()))
    assert [(to, n) for to, n, _ in mails] == [
        (me.user.email, "email_change_requested"),
        (other.email, "email_change_taken"),
    ]
    assert "#token=" not in mails[1][2] and me.user.email not in mails[1][2]
    assert me.user.full_name not in mails[1][2].replace(other.full_name, "", 1)


def test_an_address_taken_meanwhile(
    eng: Engagement,  # noqa: F811
    make_user: Any,
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me, old = eng.client_user, eng.client_user.user.email
    ask(db, me)
    make_user(eng.client).email = TO
    db.commit()
    token = token_in(mails, "email_change_confirm")
    assert refusal(follow(client, "confirm", token)) == (409, "email_change.taken")
    assert refusal(follow(client, "confirm", token)) == (400, "auth.token_invalid")
    db.refresh(me.user)
    assert me.user.email == old and me.get("/users/me").status_code == 200
    assert "email_changed" not in [n for _, n, _ in mails]


def test_a_link_ends_with_its_day_a_newer_request_or_the_person(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me = eng.client_user
    ask(db, me)
    first = token_in(mails, "email_change_confirm")
    mails.clear()
    ask(db, me, "second@example.com")
    assert follow(client, "confirm", first).status_code == 400
    second = token_in(mails, "email_change_confirm")
    db.execute(
        update(EmailChange)
        .where(EmailChange.outcome.is_(None))
        .values(expires_at=utcnow() - timedelta(seconds=1))
    )
    db.commit()
    assert follow(client, "confirm", second).status_code == 400
    assert me.get("/users/me/security").json()["email_change"] is None
    mails.clear()
    ask(db, me, "third@example.com")

    def give_up() -> int:
        return me.client.delete(f"{API}/users/me/email-change", headers=me.headers()).status_code

    assert (give_up(), give_up()) == (204, 404)
    assert follow(client, "confirm", token_in(mails, "email_change_confirm")).status_code == 400
    assert follow(client, "stop", token_in(mails, "email_change_requested")).status_code == 400
    rows = db.scalars(select(EmailChange.outcome).order_by(EmailChange.requested_at)).all()
    assert rows == ["replaced", "expired", "withdrawn"]


def test_who_may_ask(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me = eng.client_user
    path = "/users/me/email-change"
    wrong = {**proof(db, me, email=TO), "password": "Wrong-Horse-1!"}
    assert refusal(me.post(path, json=wrong)) == (400, "auth.current_password_invalid")
    wrong = {**proof(db, me, email=TO), "code": "000000"}
    assert refusal(me.post(path, json=wrong)) == (400, "auth.mfa_invalid_code")
    assert refusal(ask(db, me, me.user.email.upper())) == (422, "email_change.same")
    assert client.post(f"{API}{path}", json=wrong).status_code in (401, 403)
    assert mails == [] and db.scalars(select(EmailChange)).all() == []
    # A company's sign-in service does not decide about the account outside the company.
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == me.user.id)
        .values(auth_method="sso", sso_organization_id=eng.client.id)
    )
    db.commit()
    assert ask(db, me).status_code == 403


def test_too_many_requests(
    eng: Engagement,  # noqa: F811
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
    mails: Mails,  # noqa: F811
) -> None:
    monkeypatch.setattr(get_settings(), "rate_limit_recovery_per_hour", 2)
    got = [ask(db, eng.client_user, f"n{i}@example.com").status_code for i in range(3)]
    assert got == [201, 201, 429]


def test_a_closed_account_does_not_change(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me = eng.client_user
    ask(db, me)
    me.user.is_active = False
    db.commit()
    for what, name in (("confirm", "email_change_confirm"), ("stop", "email_change_requested")):
        assert follow(client, what, token_in(mails, name)).status_code == 400


def test_the_company_account_stays_linked(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me = eng.client_user
    link = SsoIdentity(
        organization_id=eng.client.id,
        user_id=me.user.id,
        issuer="https://id.example.com",
        subject="s-1",
        email=me.user.email,
        method=LinkMethod.CONFIRMED,
    )
    db.add(link)
    db.commit()
    ask(db, me)
    assert follow(client, "confirm", token_in(mails, "email_change_confirm")).status_code == 200
    db.refresh(link)
    assert link.removed_at is None and link.user_id == me.user.id


def test_requests_are_deleted_after_their_term(eng: Engagement, db: Session) -> None:  # noqa: F811
    now, user = utcnow(), eng.client_user.user

    def row(asked: int, outcome: str | None) -> uuid.UUID:
        at = now - timedelta(days=asked)
        c = EmailChange(
            user_id=user.id,
            old_email=user.email,
            new_email=TO,
            confirm_hash=uuid.uuid4().hex,
            stop_hash=uuid.uuid4().hex,
            requested_at=at,
            expires_at=at + timedelta(days=1),
            closed_at=at if outcome else None,
            outcome=outcome,
        )
        db.add(c)
        db.flush()
        return c.id

    gone, recent, late = row(100, "done"), row(10, "done"), row(2, None)
    assert email_change.purge(db, now - timedelta(days=90)) == 1
    db.expire_all()
    left = {c.id: c.outcome for c in db.scalars(select(EmailChange))}
    assert gone not in left and left == {recent: "done", late: "expired"}


# ------------------------------------------------------------------ recovery codes


def test_new_codes_end_the_old_ones(
    eng: Engagement,  # noqa: F811
    db: Session,
    session_for: Any,
    mails: Mails,  # noqa: F811
) -> None:
    me = eng.client_user
    before = recovery_codes.renew(db, me.user.id)
    db.commit()
    wrong = {"password": PASSWORD, "code": "000000"}
    assert me.post("/users/me/recovery-codes", json=wrong).status_code == 400
    r = me.post("/users/me/recovery-codes", json=proof(db, me))
    assert r.status_code == 200, r.text
    codes = r.json()["recovery_codes"]
    assert len(codes) == len(set(codes)) == 10 and not set(codes) & set(before)
    assert r.headers["Cache-Control"] == "no-store"
    ((to, name, body),) = mails
    assert (to, name) == (me.user.email, "recovery_codes_renewed")
    assert not [c for c in codes if c in body]
    assert me.get("/users/me/security").json()["recovery_codes_left"] == 10
    # Neither the answer to the page nor the log holds a code.
    said = str(me.get("/users/me/security").json()) + str(log(eng.client_admin, eng.client))
    assert not [c for c in codes if c in said]
    kept = db.scalars(select(MfaRecoveryCode.code_hash)).all()
    assert not set(kept) & set(codes)
    again = session_for(me.user, verify_mfa=False)
    assert again.post("/auth/mfa/verify", json={"code": before[0]}).status_code == 401
    assert again.post("/auth/mfa/verify", json={"code": codes[0]}).status_code == 200


def test_a_code_used_is_told_and_the_last_ones_warn(
    eng: Engagement,  # noqa: F811
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
    session_for: Any,
    mails: Mails,  # noqa: F811
) -> None:
    monkeypatch.setattr(get_settings(), "mfa_rate_limit_per_minute", 100)
    me = eng.client_user
    codes = recovery_codes.renew(db, me.user.id)
    db.commit()
    for i, code in enumerate(codes[:8], start=1):
        s = session_for(me.user, verify_mfa=False)
        assert s.post("/auth/mfa/verify", json={"code": code}).status_code == 200
        to, name, body = mails[-1]
        assert (to, name) == (me.user.email, "recovery_code_used")
        assert f": {10 - i}." in body and code not in body
        low = told(db, me.user, NotificationKind.RECOVERY_CODES_LOW)
        assert len(low) == (1 if i == 8 else 0), i
    state = me.get("/users/me/security").json()
    assert (state["recovery_codes_left"], state["recovery_codes_few"]) == (2, True)
    (shown,) = me.get("/notifications").json()["items"]
    assert ": 2." in shown["text"] and shown["link"] == "/app/settings#recovery-codes"
    s = session_for(me.user, verify_mfa=False)
    assert s.post("/auth/mfa/verify", json={"code": codes[0]}).status_code == 401  # once each
    assert len(mails) == 8


# ------------------------------------------------------------------ what the log says of me


def test_my_events_are_mine(eng: Engagement, db: Session, session_for: Any) -> None:  # noqa: F811
    me, colleague = eng.client_user, eng.client_admin
    me.client.post(f"{API}/auth/login", json={"email": me.user.email, "password": "Wrong-1!"})
    colleague.patch("/users/me", json={"full_name": "Somebody Else"})
    got = me.get("/users/me/security/events").json()
    assert {e["action"] for e in got} >= {"auth.login", "auth.mfa_verify"}
    assert "failure" in {e["outcome"] for e in got if e["action"] == "auth.login"}
    assert "user.name_change" not in {e["action"] for e in got}
    assert all(e["what"] and not e["what"].startswith("log.") for e in got)
    ids = {e["id"] for e in got}
    mine = db.scalars(select(AuditEvent.id).where(AuditEvent.actor_user_id == me.user.id)).all()
    assert ids <= set(mine)
    # In pages.
    first = me.get("/users/me/security/events", params={"limit": 1}).json()
    rest = me.get(
        "/users/me/security/events", params={"limit": 100, "before_id": first[0]["id"]}
    ).json()
    assert {e["id"] for e in first + rest} == ids


def test_what_an_administrator_did_is_shown_without_who(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
    session_for: Any,
) -> None:
    root = privileged(None, None, platform_admin=True)
    root.user.full_name = "Root Person"
    user = eng.client_user.user
    assert root.post(f"/admin/users/{user.id}/deactivate").status_code == 200
    assert root.post(f"/admin/users/{user.id}/reactivate").status_code == 200
    db.expire_all()
    me = session_for(user, None)
    got = [e for e in me.get("/users/me/security/events").json() if e["by_administrator"]]
    assert len(got) == 2
    assert all(e["ip_address"] is None and e["browser"] is None for e in got)
    assert "Root Person" not in str(got) and root.user.email not in str(got)


# ------------------------------------------------------------------ and when they leave


def test_after_a_removal_no_earlier_name_or_address_is_shown(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    make_user: Any,
    monkeypatch: pytest.MonkeyPatch,
    mails: Mails,  # noqa: F811
) -> None:
    monkeypatch.setattr(get_settings(), "person_removal_wait_days", -1)
    me, colleague = eng.client_user, eng.client_admin
    me.user.full_name, me.user.email = "Zenobia Veche", "zenobia.veche@example.com"
    db.commit()
    assert me.patch("/users/me", json={"full_name": "Zenobia Noua"}).status_code == 200
    ask(db, me, "zenobia.noua@example.com")
    assert follow(client, "confirm", token_in(mails, "email_change_confirm")).status_code == 200
    db.execute(update(Membership).where(Membership.user_id == me.user.id).values(is_active=False))
    db.commit()
    db.expire_all()
    # Where the person appears is looked for under every name.
    found = {p.category: p.count for p in places.of(db, me.user)}
    assert (found["links"] or 0) >= 1
    one, two = make_user(platform_admin=True), make_user(platform_admin=True)
    row = removal.request(db, me.user, one, "Asked in writing to be forgotten")
    db.commit()
    removal.prepare(db, row, me.user, one)
    db.commit()
    removal.approve(db, row, me.user, two)
    db.commit()
    assert removal.run_due(db)
    db.expire_all()
    assert db.get(User, me.user.id).removed_at is not None  # type: ignore[union-attr]
    assert db.scalars(select(EmailChange)).all() == []
    events = log(colleague, eng.client)
    # The address a person signed in with stays where the log recorded it, as proof
    # (docs/PERSONAL_DATA.md); no name and no change of either is shown.
    assert {e.pop("actor_email") for e in events if "zenobia" in str(e["actor_email"])}
    shown = str(events) + str(colleague.get("/notifications").json())
    params = str(db.scalars(select(Notification.params)).all())
    assert "user.name_change" in shown and "user.email_change" in shown
    for text in (shown, params):
        found_at = text.lower().find("zenobia")
        assert found_at == -1, text[max(0, found_at - 200) : found_at + 80]
