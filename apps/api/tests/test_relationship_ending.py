"""Sprint 18 — the planned end of a relationship: a date, a notice, a checklist."""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.i18n import t
from app.core.rbac import Role
from app.models import AuditEvent, Notification, RelationshipEnding
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_data_export import ask, error, fetch
from tests.test_data_export import path as export_path
from tests.test_inactive_organizations import Setup, s  # noqa: F401

today = date.today


@pytest.fixture
def admin(privileged: Any) -> LoggedIn:  # noqa: F811
    return privileged(None, None, platform_admin=True)  # type: ignore[no-any-return]


def path(org: Any) -> str:
    return f"/admin/organizations/{org.id}/ending"


def plan(admin: LoggedIn, org: Any, on: date) -> Any:
    return admin.put(path(org), json={"planned_on": str(on)})


def withdraw(admin: LoggedIn, org: Any) -> Any:
    return admin.client.delete(f"{API}{path(org)}", headers=admin.headers())


def told(db: Session, who: LoggedIn) -> list[tuple[str, str]]:
    rows = db.scalars(select(Notification).where(Notification.user_id == who.user.id))
    return sorted(
        (n.kind.value, n.params["date"]) for n in rows if n.kind.value.startswith("relationship")
    )


def test_the_date_is_planned_changed_and_withdrawn(
    eng: Engagement,  # noqa: F811
    admin: LoggedIn,
    db: Session,
) -> None:
    first, second = today() + timedelta(days=30), today() + timedelta(days=60)
    r = plan(admin, eng.client, first)
    assert r.status_code == 200, r.text
    assert r.json()["plan"]["planned_on"] == str(first)
    assert r.json()["plan"]["created_by"]["id"] == str(admin.user.id)
    assert plan(admin, eng.client, first).status_code == 200  # the same date: nothing new
    assert plan(admin, eng.client, second).json()["plan"]["planned_on"] == str(second)
    page = eng.client_admin.get(export_path(eng.client)).json()
    assert page["access_ends_on"] == str(second)
    assert withdraw(admin, eng.client).json()["plan"] is None
    assert withdraw(admin, eng.client).status_code == 200  # nothing left to withdraw
    assert eng.client_admin.get(export_path(eng.client)).json()["access_ends_on"] is None

    # The client's administrators, and nobody else, with the way to their data.
    assert told(db, eng.client_admin) == [
        ("relationship_continues", str(second)),
        ("relationship_ending", str(first)),
        ("relationship_ending", str(second)),
    ]
    assert told(db, eng.client_user) == told(db, eng.lead) == []
    link = db.scalar(select(Notification.link).where(Notification.kind == "relationship_ending"))
    assert link == f"/app/data-export?org={eng.client.id}"
    rows = db.scalars(select(RelationshipEnding).order_by(RelationshipEnding.created_at)).all()
    assert [r.status for r in rows] == ["CANCELLED", "CANCELLED"]
    actions = db.scalars(
        select(AuditEvent.action)
        .where(AuditEvent.action.like("organization.ending%"))
        .order_by(AuditEvent.id)
    ).all()
    assert actions[0] == "organization.ending_planned"
    assert actions[-1] == "organization.ending_withdrawn"


def test_refusals(
    eng: Engagement,  # noqa: F811
    admin: LoggedIn,
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    r = plan(admin, eng.client, today() - timedelta(days=1))
    assert (r.status_code, error(r)) == (422, "organization.ending_in_past")
    assert plan(admin, eng.provider, today()).status_code == 404  # clients only
    assert admin.get(path(eng.provider)).status_code == 404
    boss = privileged(eng.provider, Role.ORG_ADMIN)
    for who in (eng.client_admin, eng.client_user, eng.lead, boss):
        assert who.get(path(eng.client)).status_code == 403
        assert plan(who, eng.client, today()).status_code == 403
        assert withdraw(who, eng.client).status_code == 403
    eng.client.is_active = False
    db.commit()
    assert error(plan(admin, eng.client, today())) == "organization.inactive"
    assert error(withdraw(admin, eng.client)) == "organization.inactive"


def test_the_checklist_follows_what_is_done(s: Setup, db: Session) -> None:  # noqa: F811
    org, admin = s.e.client, s.admin
    assert s.task().status_code == 201
    before = admin.get(path(org)).json()
    assert before["export"] == {"ready_at": None, "downloaded": False, "in_progress": False}
    figures = ("open_audits", "valid_authorizations", "active_agents", "live_tasks", "active_links")
    assert [before[k] for k in figures] == [1, 1, 1, 1, 1]
    export = ask(db, s.e.client_admin, org.id).json()
    seen = admin.get(path(org)).json()["export"]
    assert seen["ready_at"] and not seen["downloaded"]
    fetch(s.e.client_admin, org.id, export)
    assert admin.get(path(org)).json()["export"]["downloaded"] is True
    plan(admin, org, today())

    s.active(org, False)
    after = admin.get(path(org)).json()
    assert (after["is_active"], after["plan"], after["live_tasks"]) == (False, None, 0)
    # The rest is shown as it is: a deactivation ends no audit and revokes nothing.
    assert [after[k] for k in figures] == [1, 1, 1, 0, 1]
    row = db.scalars(select(RelationshipEnding)).one()
    assert (row.status, row.closed_by_user_id) == ("DONE", admin.user.id)
    # No access after the deactivation, not to the copy either.
    part = export_path(org.id, f"/{export['id']}/parts/1")
    assert s.e.client_admin.get(part).status_code == 404
    assert ask(db, s.e.client_admin, org.id).status_code == 404

    s.active(org, True)
    assert admin.get(path(org)).json()["plan"] is None
    assert s.e.client_admin.get(part).status_code == 200


def test_a_date_that_passes_changes_nothing(
    eng: Engagement,  # noqa: F811
    admin: LoggedIn,
    db: Session,
    monkeypatch: Any,
) -> None:
    from app.services import offboarding

    plan(admin, eng.client, today())
    monkeypatch.setattr(offboarding, "today", lambda: today() + timedelta(days=90))
    out = admin.get(path(eng.client)).json()
    assert out["is_active"] is True and out["plan"]["planned_on"] == str(today())
    assert eng.client_admin.get(export_path(eng.client)).status_code == 200


def test_messages_in_both_languages() -> None:
    for kind in ("relationship_ending", "relationship_continues"):
        texts = [
            t(f"notification.{kind}", lang, organization="Acme", date="2027-03-01")
            for lang in ("ro", "en")
        ]
        assert texts[0] != texts[1]
        assert all("Acme" in x and "2027-03-01" in x for x in texts), texts
