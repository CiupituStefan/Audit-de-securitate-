"""Sprint 19 — where a person appears, their own copy, and removing them from the platform.

The central test gives one person a name that occurs nowhere else, lets them work through a
whole engagement up to a published report, removes them, and then reads every text and JSON
column of the database: the name may be left only where ``app/core/personal_data.py`` says.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import ARRAY, JSON, String, cast, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind, TokenPurpose
from app.core.config import get_settings
from app.core.personal_data import COLUMNS, Held, RemovalStatus
from app.core.rbac import OrganizationKind, Role
from app.core.vuln import RemediationStatus, VulnStatus
from app.db.base import Base, utcnow
from app.models import (
    Asset,
    AuditEvent,
    LegalHold,
    Membership,
    Notification,
    PersonRemoval,
    PersonRemovalEvent,
    Remediation,
    ReportVersion,
    SsoIdentity,
    User,
    UserSession,
    VulnerabilityMatch,
)
from app.services import account_tokens, notifications
from app.services.people import removal
from app.services.people.places import person_fields
from app.services.people.search import SOURCES
from tests.conftest import PASSWORD, LoggedIn
from tests.test_access_after_leaving import last_event, mine
from tests.test_audits import Engagement, create_audit, eng, link, privileged  # noqa: F401
from tests.test_dashboards_volume import methodology  # noqa: F401
from tests.test_data_export import code_for, error, rich  # noqa: F401
from tests.test_operations import new_request
from tests.test_reports import Rep, cloud, rep, sandbox  # noqa: F401

NAME, ADDRESS = "Zenobia Quillfeather", "zenobia.quillfeather@example.com"
WHY = "Asked in writing to be forgotten"
KEPT = {Held.TEXT, Held.HISTORY, Held.PUBLISHED, Held.FILE, Held.PERSON}


def proof(db: Session, s: LoggedIn, **more: Any) -> dict[str, Any]:
    return {"password": PASSWORD, "code": code_for(db, s.user), **more}


def rename(db: Session, user: User) -> None:
    user.full_name, user.email = NAME, ADDRESS
    db.commit()


@pytest.fixture
def roots(privileged: Any) -> tuple[LoggedIn, LoggedIn]:  # noqa: F811
    return (
        privileged(None, None, platform_admin=True),
        privileged(None, None, platform_admin=True),
    )


@pytest.fixture
def no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """The day has come. The setting itself does not allow this (``ge=1``)."""
    monkeypatch.setattr(get_settings(), "person_removal_wait_days", -1)


@pytest.fixture
def letters(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    sent: list[tuple[str, str]] = []

    def keep(to: str, subject: str, body: str, *, template: str, **kw: Any) -> bool:
        assert "{" not in subject + body
        sent.append((to, template))
        return True

    monkeypatch.setattr(notifications, "_enqueue_email", keep)
    return sent


def end_membership(db: Session, user: User) -> None:
    db.execute(update(Membership).where(Membership.user_id == user.id).values(is_active=False))
    db.commit()
    db.expire_all()


def ask(db: Session, s: LoggedIn, user: User) -> str:
    r = s.post(f"/admin/people/users/{user.id}/removal", json=proof(db, s, reason=WHY))
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


def step(db: Session, s: LoggedIn, rid: str, what: str) -> Any:
    return s.post(f"/admin/people/removals/{rid}/{what}", json=proof(db, s))


def agree(db: Session, roots: tuple[LoggedIn, LoggedIn], user: User) -> str:  # noqa: F811
    rid = ask(db, roots[0], user)
    r = step(db, roots[0], rid, "prepare")
    assert r.status_code == 200, r.text
    r = step(db, roots[1], rid, "approve")
    assert r.status_code == 200 and r.json()["status"] == "SCHEDULED", r.text
    return rid


# --- everything the database says -----------------------------------------------------


def named_in(db: Session, *words: str) -> dict[tuple[str, str], int]:
    """Every text or JSON column of every table that holds one of the words."""
    out = {}
    for t in Base.metadata.sorted_tables:
        for c in t.columns:
            if not isinstance(c.type, String | JSON | ARRAY):
                continue
            where = [func.strpos(func.lower(cast(c, String)), w.lower()) > 0 for w in words]
            for w in where:
                n = db.scalar(select(func.count()).select_from(t).where(w)) or 0
                if n:
                    out[(t.name, c.name)] = out.get((t.name, c.name), 0) + n
    return out


def fingerprints(db: Session) -> dict[str, set[str]]:
    return {
        t.name: {
            hashlib.sha256(row.encode()).hexdigest()
            for row in db.scalars(text(f'SELECT to_jsonb(x)::text FROM "{t.name}" x'))  # noqa: S608
        }
        for t in Base.metadata.sorted_tables
    }


def held_as(table: str, column: str) -> Held:
    return next(h for h, columns in COLUMNS[table].items() if column in columns.split())


@pytest.fixture
def named(rep: Rep, db: Session) -> User:  # noqa: F811
    """Before anything happens in the engagement."""
    rename(db, rep.e.client_admin.user)
    return rep.e.client_admin.user


def test_after_a_removal_the_name_is_only_where_the_list_says(
    named: User,
    rich: Rep,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
    roots: tuple[LoggedIn, LoggedIn],
    no_wait: None,
    letters: list[tuple[str, str]],
) -> None:
    e, aid = rich.e, rich.audit_id
    second = privileged(e.client, Role.CLIENT_ADMIN)
    # The fields made for a person, a company account, and a message about them to others.
    asset = db.scalars(select(Asset).where(Asset.organization_id == e.client.id)).first()
    assert asset is not None
    asset.owner_name, asset.owner_email = NAME, ADDRESS
    db.add(
        SsoIdentity(
            organization_id=e.client.id,
            user_id=named.id,
            issuer="https://idp.example.com",
            subject="zenobia.quillfeather",
            email=ADDRESS,
            method="invitation",
        )
    )
    account_tokens.issue(db, named, TokenPurpose.PASSWORD_RESET)
    notifications.notify(
        db,
        [second.user],
        NotificationKind.DATA_EXPORT_REQUESTED,
        dedupe_key="who",
        organization_id=e.client.id,
        params={"name": NAME, "organization": e.client.name},
    )
    db.commit()

    r = second.post(f"/organizations/{e.client.id}/members/{named.id}/leave", json={})
    assert r.status_code == 200, r.text
    rid = agree(db, roots, named)
    listed = {
        (p["category"], p["area"]): p
        for p in roots[0].get(f"/admin/people/users/{named.id}/places").json()["places"]
    }
    before, was = fingerprints(db), named_in(db, NAME, ADDRESS)
    assert was[("users", "full_name")] == 1 and was[("report_versions", "snapshot")] >= 1
    assert was[("notifications", "params")] >= 1 and was[("sso_identities", "email")] == 1

    letters.clear()
    assert removal.run_due(db) == {"done": 1, "blocked": 0, "failed": 0}
    db.expire_all()

    row = db.get(PersonRemoval, uuid.UUID(rid))
    assert row is not None and row.status == RemovalStatus.DONE and row.result is not None
    left = named_in(db, NAME, ADDRESS)
    for (table, column), n in left.items():
        held = held_as(table, column)
        assert held in KEPT, f"{table}.{column} is '{held}' and still names the person"
        assert n == was[(table, column)], (table, column)
    assert {held_as(*c) for c in was} >= {Held.REPLACED, Held.DELETED, Held.HISTORY}
    # What the page announced is what happened.
    assert listed[("reports", None)]["count"] == db.scalar(
        select(func.count())
        .select_from(ReportVersion)
        .where(func.strpos(ReportVersion.snapshot, NAME) > 0)
    )
    assert listed[("sessions", None)]["count"] == row.result["sessions"] >= 1
    assert listed[("links", None)]["count"] == row.result["links"] == 1
    assert row.result["company_accounts"] == 1 and row.result["named_in_notifications"] == 1
    assert listed[("fields", None)]["count"] >= 1 and listed[("texts", None)]["count"] is None

    # Nothing else moved: reports, signatures, histories and sums are the same rows.
    after = fingerprints(db)
    changed = {t for t in before if before[t] != after[t]}
    assert changed <= {
        "users",
        "user_sessions",
        "user_tokens",
        "mfa_recovery_codes",
        "notifications",
        "notification_preferences",
        "sso_identities",
        "person_removals",
        "person_removal_events",
        "audit_events",
    }
    for table in ("audit_events", "person_removal_events"):  # added to, never changed
        assert before[table] < after[table]
    assert len(before["users"] - after["users"]) == 1

    # The account: a name nobody has, no way in, and the record of it without the name.
    db.refresh(named)
    assert named.full_name == f"Former user {row.code}"
    assert named.email == f"former-{row.code.lower()}@removed.invalid"
    assert not named.is_active and named.password_hash is None and named.removed_at is not None
    about = json.dumps([row.reason, row.result, last_event(db, "person.removed").details])
    assert NAME not in about and ADDRESS not in about
    assert letters == [(ADDRESS, "person_removal_done")]
    # Where the record is read, the code stands in the place of the name.
    page = e.lead.get(f"/audits/{aid}/requests").json()
    assert NAME not in json.dumps(page) and named.full_name in json.dumps(page)
    assert e.client_admin.get("/users/me").status_code == 401
    assert removal.run_due(db) == {"done": 0, "blocked": 0, "failed": 0}


def test_the_address_can_start_again_empty(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: Any,
    roots: tuple[LoggedIn, LoggedIn],
    no_wait: None,
    letters: list[tuple[str, str]],
) -> None:
    user = eng.client_user.user
    rename(db, user)
    end_membership(db, user)
    agree(db, roots, user)
    removal.run_due(db)
    db.expire_all()
    r = client.post("/api/v1/auth/login", json={"email": ADDRESS, "password": PASSWORD})
    assert r.status_code == 401
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/invitations",
        json={"email": ADDRESS, "full_name": NAME, "role": "viewer"},
    )
    assert r.status_code == 201 and r.json()["user_id"] != str(user.id)
    members = eng.client_admin.get(f"/organizations/{eng.client.id}/members").json()
    assert str(user.id) not in {m["user_id"] for m in members}
    assert str(user.id) not in {u["id"] for u in roots[0].get("/admin/users").json()}
    # Whoever was removed is found by nothing that acts on a person.
    base = f"/organizations/{eng.client.id}"
    for r in (
        roots[0].post(f"/admin/users/{user.id}/reactivate"),
        roots[0].get(f"/admin/people/users/{user.id}/places"),
        eng.client_admin.patch(f"{base}/members/{user.id}", json={"is_active": True}),
        eng.client_admin.get(f"{base}/members/{user.id}/open-work"),
        eng.client_admin.get(f"{base}/people/{user.id}/removal"),
    ):
        assert r.status_code == 404


def test_a_removal_that_fails_changes_nothing_and_stops_no_other(
    eng: Engagement,  # noqa: F811
    db: Session,
    roots: tuple[LoggedIn, LoggedIn],
    no_wait: None,
    letters: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first, second = eng.client_user.user, eng.auditor.user
    for user in (first, second):
        end_membership(db, user)
        agree(db, roots, user)
    name, whole = first.full_name, removal._event

    def breaks(db: Session, row: PersonRemoval, *args: Any, **kw: Any) -> None:
        whole(db, row, *args, **kw)
        if row.user_id == first.id:
            raise RuntimeError("the machine stopped")

    with monkeypatch.context() as m:
        m.setattr(removal, "_event", breaks)
        assert removal.run_due(db) == {"done": 1, "blocked": 0, "failed": 1}
    db.expire_all()
    assert first.full_name == name and first.removed_at is None and first.password_hash
    assert second.removed_at is not None
    # The next run takes it up.
    assert removal.run_due(db) == {"done": 1, "blocked": 0, "failed": 0}
    db.expire_all()
    assert first.removed_at is not None


def test_the_database_keeps_a_removed_person_out(
    eng: Engagement,  # noqa: F811
    db: Session,
    roots: tuple[LoggedIn, LoggedIn],
    no_wait: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = eng.client_user.user
    end_membership(db, user)
    rid = uuid.UUID(agree(db, roots, user))
    row = db.get(PersonRemoval, rid)
    assert row is not None

    def refused(statement: Any) -> None:
        with pytest.raises(DBAPIError), db.begin_nested():
            db.execute(statement)

    refused(update(PersonRemoval).values(execute_after=utcnow() - timedelta(days=9)))
    refused(update(PersonRemoval).values(reason="another reason altogether"))
    refused(update(PersonRemoval).values(status="PREPARED"))
    refused(text("DELETE FROM person_removals"))
    refused(update(PersonRemovalEvent).values(kind="done"))
    removal.run_due(db)
    refused(update(User).where(User.id == user.id).values(is_active=True))
    refused(update(User).where(User.id == user.id).values(full_name="Back Again"))
    refused(update(Membership).where(Membership.user_id == user.id).values(is_active=True))
    refused(
        text(
            "INSERT INTO user_sessions (id, user_id, token_hash, csrf_token_hash, mfa_verified,"
            " last_seen_at, expires_at) VALUES (gen_random_uuid(), :u, 'x', 'y', true, now(),"
            " now() + interval '1 hour')"
        ).bindparams(u=user.id)
    )
    # The waiting period is the database's business too.
    monkeypatch.setattr(get_settings(), "person_removal_wait_days", 5)
    other = eng.auditor.user
    end_membership(db, other)
    later = agree(db, roots, other)
    refused(
        update(PersonRemoval)
        .where(PersonRemoval.id == uuid.UUID(later))
        .values(status="DONE", ended_at=utcnow())
    )


# --- who decides ----------------------------------------------------------------------


def test_two_different_people_and_never_the_person(
    eng: Engagement,  # noqa: F811
    db: Session,
    roots: tuple[LoggedIn, LoggedIn],
    letters: list[tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # More confirmations in a minute than one person makes; the limit has its own tests.
    monkeypatch.setattr(get_settings(), "mfa_rate_limit_per_minute", 200)
    a, b = roots
    user = eng.client_user.user
    r = eng.client_user.post(
        "/users/me/personal-data/removal", json=proof(db, eng.client_user, reason=WHY)
    )
    assert r.status_code == 201, r.text
    assert set(r.json()) == {
        "id", "status", "requested_at", "execute_after", "ended_at", "can_cancel",
    }  # fmt: skip
    rid = r.json()["id"]
    kind = NotificationKind.PERSON_REMOVAL_REQUESTED
    assert len(mine(db, a.user, kind)) == len(mine(db, b.user, kind)) == 1
    assert user.full_name not in str(mine(db, a.user, kind)[0].params)
    assert "PERSON" not in a.get("/notifications").json()["items"][0]["text"]

    r = step(db, a, rid, "prepare")  # still a member
    assert r.status_code == 409 and error(r) == "removal.blocked"
    row = next(x for x in a.get("/admin/people/removals").json()["items"] if x["id"] == rid)
    assert row["status"] == "REQUESTED"
    assert [(s["blocker"], s["organization"]["name"]) for s in row["standing"]] == [
        ("membership", eng.client.name)
    ]
    end_membership(db, user)
    assert error(step(db, a, rid, "approve")) == "removal.state"
    assert step(db, a, rid, "prepare").status_code == 200
    assert len(mine(db, b.user, NotificationKind.PERSON_REMOVAL_PREPARED)) == 1
    r = step(db, a, rid, "approve")
    assert r.status_code == 403 and error(r) == "removal.second_person"
    r = b.post(
        f"/admin/people/removals/{rid}/approve", json={"password": "wrong", "code": "000000"}
    )
    assert r.status_code == 400
    r = step(db, b, rid, "approve")
    assert r.status_code == 200
    due = r.json()["execute_after"]
    assert due > (utcnow() + timedelta(days=13)).isoformat()
    assert [t for _to, t in letters] == ["person_removal_requested", "person_removal_scheduled"]
    assert removal.run_due(db) == {"done": 0, "blocked": 0, "failed": 0}  # its day has not come
    # The person may still stop it.
    r = eng.client_user.post("/users/me/personal-data/removal/cancel")
    assert r.status_code == 200 and r.json()["status"] == "CANCELLED"
    assert letters[-1] == (user.email, "person_removal_stopped")
    assert error(step(db, b, rid, "approve")) == "removal.state"
    kinds = [
        e.kind
        for e in db.scalars(select(PersonRemovalEvent).order_by(PersonRemovalEvent.occurred_at))
    ]
    assert kinds == ["requested", "prepared", "approved", "cancelled"]

    # A platform administrator decides about others, not about themselves.
    mine_ = b.post("/users/me/personal-data/removal", json=proof(db, b, reason=WHY)).json()["id"]
    for what in ("prepare", "approve"):
        assert error(step(db, b, mine_, what)) in {"removal.own"}
    r = b.post(f"/admin/people/removals/{mine_}/refuse", json={"note": "I changed my mind"})
    assert error(r) == "removal.own"
    r = a.post(f"/admin/people/removals/{mine_}/refuse", json={"note": "Needed until June"})
    assert r.status_code == 200 and r.json()["status"] == "REFUSED"


def test_reasons_do_not_name_the_person(
    eng: Engagement,  # noqa: F811
    db: Session,
    roots: tuple[LoggedIn, LoggedIn],
) -> None:
    user = eng.client_user.user
    rename(db, user)
    a = roots[0]
    where = f"/admin/people/users/{user.id}/removal"
    for reason in ("Quillfeather, Zenobia left in May", f"Letter from {ADDRESS.upper()} of May"):
        r = a.post(where, json=proof(db, a, reason=reason))
        assert r.status_code == 422 and error(r) == "removal.names_person"
    rid = ask(db, a, user)
    r = a.post(where, json=proof(db, a, reason=WHY))
    assert r.status_code == 409 and error(r) == "removal.already_open"
    r = a.post(f"/admin/people/removals/{rid}/refuse", json={"note": f"{NAME} is still needed"})
    assert error(r) == "removal.names_person"


def test_what_stands_in_the_way_is_looked_at_again_on_the_day(
    eng: Engagement,  # noqa: F811
    db: Session,
    roots: tuple[LoggedIn, LoggedIn],
    no_wait: None,
) -> None:
    user = eng.client_user.user
    aid = create_audit(eng)["id"]
    end_membership(db, user)
    rid = agree(db, roots, user)
    db.execute(update(Membership).where(Membership.user_id == user.id).values(is_active=True))
    db.commit()
    new_request(eng, aid, assignee_user_id=str(user.id))
    assert removal.run_due(db) == {"done": 0, "blocked": 1, "failed": 0}
    assert removal.run_due(db) == {"done": 0, "blocked": 1, "failed": 0}  # and is said once
    row = db.get(PersonRemoval, uuid.UUID(rid))
    assert row is not None and row.status == "SCHEDULED"
    assert row.blocked == ["membership", "open_work"]
    assert len(mine(db, roots[0].user, NotificationKind.PERSON_REMOVAL_BLOCKED)) == 1
    db.refresh(user)
    assert user.removed_at is None
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/members/{user.id}/leave",
        json={"successors": {"requests": str(eng.client_admin.user.id)}},
    )
    assert r.status_code == 200
    assert removal.run_due(db) == {"done": 1, "blocked": 0, "failed": 0}


@pytest.mark.parametrize("who", ["client_user", "auditor", "stranger"])
@pytest.mark.parametrize("scope", ["audit", "client"])
def test_a_legal_hold_keeps_those_who_took_part(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_user: Any,
    who: str,
    scope: str,
) -> None:
    aid = uuid.UUID(create_audit(eng)["id"])
    r = eng.lead.post(
        f"/audits/{aid}/team", json={"user_id": str(eng.auditor.user.id), "role": "auditor"}
    )
    assert r.status_code == 201
    user = make_user(eng.provider, Role.AUDITOR) if who == "stranger" else getattr(eng, who).user
    end_membership(db, user)
    db.add(
        LegalHold(
            organization_id=eng.provider.id,
            client_organization_id=eng.client.id,
            audit_id=aid if scope == "audit" else None,
            number=1,
            scope=scope,
            status="ACTIVE",
            reason="A dispute about the results",
            placed_by_user_id=eng.lead.user.id,
        )
    )
    db.flush()
    found = {s.blocker.value for s in removal.standing(db, user)}
    assert ("legal_hold" in found) == (who != "stranger")


# --- what an administrator of one organisation learns ---------------------------------


def test_an_organisation_learns_nothing_about_another(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
    roots: tuple[LoggedIn, LoggedIn],
) -> None:
    user = eng.client_user.user
    other = make_org(OrganizationKind.CLIENT, name="Another Client")
    boss = privileged(other, Role.CLIENT_ADMIN)
    base = f"/organizations/{eng.client.id}/people/{user.id}/removal"
    alone = eng.client_admin.get(base).json()
    db.add(Membership(user_id=user.id, organization_id=other.id, role="viewer"))
    db.commit()
    db.expire_all()
    assert eng.client_admin.get(base).json() == alone
    assert [s["blocker"] for s in alone["standing"]] == ["membership"]
    r = eng.client_admin.post(base, json=proof(db, eng.client_admin, reason=WHY))
    assert r.status_code == 201, r.text
    assert "Another" not in r.text and str(other.id) not in r.text
    # The other organisation sees neither the request nor who asked, and cannot stop it.
    theirs = f"/organizations/{other.id}/people/{user.id}/removal"
    assert boss.get(theirs).json()["removal"] is None
    assert boss.post(f"{theirs}/cancel").status_code == 404
    # Not a member here: not found, whoever asks and whatever exists.
    for uid in (eng.lead.user.id, uuid.uuid4()):
        assert boss.get(f"/organizations/{other.id}/people/{uid}/removal").status_code == 404
    for s, want in ((eng.client_user, 403), (eng.lead, 404)):
        assert s.get(base).status_code == want
        assert s.post(base, json=proof(db, s, reason=WHY)).status_code == want
        assert s.get("/admin/people/removals").status_code == 403
    r = eng.client_admin.post(f"{base}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "CANCELLED"
    # The platform sees all of it.
    row = roots[0].get("/admin/people/removals").json()["items"][0]
    assert row["organization"]["id"] == str(eng.client.id)


def test_people_without_an_account_are_found_in_their_fields(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    roots: tuple[LoggedIn, LoggedIn],
) -> None:
    other = make_org(OrganizationKind.CLIENT, name="Another Client")
    for org in (eng.client, other):
        db.add(
            Asset(
                organization_id=org.id,
                name="Mail server",
                asset_type="server",
                environment="production",
                criticality="high",
                source="client_declared",
                owner_name=NAME,
                owner_email=ADDRESS,
                description=f"Ask {NAME}",
            )
        )
    db.commit()
    where = f"/organizations/{eng.client.id}/people/search"
    r = eng.client_admin.post(where, json={"q": "quillfeather"})
    assert r.status_code == 200, r.text
    (item,) = r.json()["items"]
    assert item["names"] == [NAME, ADDRESS] and item["changeable"] and item["source"] == "assets"
    assert item["link"] == f"/app/assets?org={eng.client.id}&edit={item['id']}"
    assert r.json()["more"] == []
    everywhere = roots[0].post("/admin/people/search", json={"q": "zenobia"}).json()["items"]
    assert {i["organization"] for i in everywhere} == {eng.client.name, "Another Client"}
    assert eng.client_admin.post(where, json={"q": "%%%"}).json()["items"] == []
    assert eng.client_admin.post(where, json={"q": "ab"}).status_code == 422
    assert eng.client_user.post(where, json={"q": NAME}).status_code == 403
    assert eng.client_admin.post("/admin/people/search", json={"q": NAME}).status_code == 403
    # The log says that somebody searched, not for whom.
    assert NAME.lower() not in str(last_event(db, "person.search").details).lower()


# --- the person's own copy ------------------------------------------------------------


def test_a_search_shows_each_side_only_what_its_pages_show(
    rep: Rep,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    e, aid = rep.e, rep.audit_id
    match = db.get(VulnerabilityMatch, uuid.UUID(rep.match_id))
    assert match is not None and match.status == VulnStatus.POTENTIAL_MATCH
    db.add(
        Remediation(
            match_id=match.id,
            organization_id=e.client.id,
            owner_name=NAME,
            recommendation="Update it",
            priority="P2",
            status=RemediationStatus.OPEN,
        )
    )
    db.commit()
    r = e.lead.post(
        f"/audits/{aid}/compliance/assessments",
        json={
            "framework": "iso_27001",
            "control_id": "A.5.15",
            "status": "COMPLIANT",
            "justification": "Policy reviewed.",
            "observations": [
                {
                    "method": "interview",
                    "observed_on": "2026-01-15",
                    "who": NAME,
                    "text": "The access policy was shown and explained.",
                }
            ],
        },
    )
    assert r.status_code == 201, r.text

    def seen(s: LoggedIn, org: Any) -> dict[str, str]:
        r = s.post(f"/organizations/{org.id}/people/search", json={"q": NAME})
        assert r.status_code == 200, r.text
        return {i["source"]: i["link"] for i in r.json()["items"]}

    fix = f"/app/audits/{aid}/vulnerabilities/{match.id}"
    firm = {
        "remediations": fix,
        "compliance_assessment_sources": f"/app/audits/{aid}/reports/compliance",
    }
    # Whom the auditors spoke with, and a vulnerability nobody confirmed, stay with the team.
    boss = privileged(e.provider, Role.ORG_ADMIN)
    assert seen(boss, e.provider) == firm
    assert seen(e.client_admin, e.client) == {}
    match.status = VulnStatus.CONFIRMED
    db.commit()
    assert seen(e.client_admin, e.client) == {"remediations": fix}


def test_every_link_of_a_search_opens_a_page() -> None:
    pages = Path(__file__).parents[2] / "web" / "src" / "app" / "[locale]"
    exist = {
        re.sub(r"\[[^]]+\]", "*", "/" + str(p.parent.relative_to(pages)))
        for p in pages.rglob("page.tsx")
    }
    assert set(SOURCES) == set(person_fields())
    for source in SOURCES.values():
        for where in filter(None, (source.link, source.firm_link)):
            assert re.sub(r"\{[^}]+\}", "*", where.partition("?")[0]) in exist, where


def test_my_copy_holds_my_account_and_nobody_else(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    s = eng.client_user
    aid = create_audit(eng)["id"]
    new_request(eng, aid, title="Confidential list")
    assert s.get(f"/audits/{aid}").status_code == 200
    s.patch("/users/me", json={"full_name": '=HYPERLINK("http://evil.example")'})
    shown = s.get("/users/me/personal-data")
    assert shown.status_code == 200, shown.text
    assert shown.json()["wait_days"] == get_settings().person_removal_wait_days
    r = s.post("/users/me/personal-data/copy", json={"password": PASSWORD, "code": "000000"})
    assert r.status_code == 400
    r = s.post("/users/me/personal-data/copy", json=proof(db, s))
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store", r.text
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        files = {n: z.read(n).decode("utf-8-sig") for n in z.namelist()}
    data = {n[5:-5]: json.loads(v) for n, v in files.items() if n.startswith("data/")}
    assert data["account"][0]["email"] == s.user.email
    assert [m["organization"] for m in data["memberships"]] == [eng.client.name]
    assert data["sessions"] and {"user.profile_update", "person.copy"} <= {
        a["action"] for a in data["actions"]
    }
    for key, records in data.items():
        table = list(csv.DictReader(io.StringIO(files[f"tables/{key}.csv"])))
        assert len(table) == len(records), key
    assert next(csv.DictReader(io.StringIO(files["tables/account.csv"])))["full_name"][0] == "'"
    everything = "\n".join(files.values())
    for secret in (
        "Confidential list",
        s.user.password_hash or "-",
        s.user.mfa_secret_encrypted or "-",
        eng.client_admin.user.email,
        eng.lead.user.email,
        *db.scalars(select(UserSession.token_hash).where(UserSession.user_id == s.user.id)),
    ):
        assert secret not in everything
    assert last_event(db, "person.copy").actor_user_id == s.user.id


def test_a_company_session_does_not_open_the_whole_person(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    s = eng.client_user
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == s.user.id)
        .values(auth_method="sso", sso_organization_id=eng.client.id)
    )
    db.commit()
    db.expire_all()
    for r in (
        s.get("/users/me/personal-data"),
        s.post("/users/me/personal-data/copy", json=proof(db, s)),
        s.post("/users/me/personal-data/removal", json=proof(db, s, reason=WHY)),
    ):
        assert r.status_code == 403 and error(r) == "person.password_session"


def test_nothing_of_a_removal_reaches_the_client_list_of_notifications(
    eng: Engagement,  # noqa: F811
    db: Session,
    roots: tuple[LoggedIn, LoggedIn],
) -> None:
    """The three kinds of the platform are shown to its administrators only."""
    ask(db, roots[0], eng.client_user.user)
    assert roots[1].get("/notifications/unread-count").json()["unread"] == 1
    n = db.scalars(select(Notification).where(Notification.user_id == roots[1].user.id)).one()
    n.user_id = eng.client_admin.user.id
    db.commit()
    assert eng.client_admin.get("/notifications").json()["items"] == []
    assert db.scalar(select(func.count()).select_from(AuditEvent)) > 0
