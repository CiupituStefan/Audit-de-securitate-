"""Sprint 20 — the security log as a file, and what the administrators are told about."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.config import get_settings
from app.core.rbac import Role
from app.db.base import utcnow
from app.models import AuditEvent, Membership, User
from app.services import account_protection
from app.services.audit import record_event
from app.services.audit_export import verify
from app.services.security_log import files
from tests.conftest import PASSWORD, LoggedIn
from tests.test_access_after_leaving import mine, outbox  # noqa: F401
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_data_export import code_for, error, unhurried  # noqa: F401
from tests.test_security_log import FROM_HOME, log, worked  # noqa: F401


def period(days: int = 2) -> dict[str, str]:
    now = utcnow()
    return {
        "since": (now - timedelta(days=days - 1)).isoformat(),
        "until": (now + timedelta(days=1)).isoformat(),
    }


def take(db: Session, s: LoggedIn, org: Any, form: str = "csv", **over: Any) -> Any:
    body = {"password": PASSWORD, "code": code_for(db, s.user), "format": form, **period(), **over}
    where = f"/organizations/{org.id}" if org else "/admin"
    return s.post(f"{where}/audit-events/file", json=body)


def lines(r: Any) -> list[dict[str, Any]]:
    assert r.status_code == 200, r.text
    return [json.loads(x)["event"] for x in r.text.splitlines()]


# --------------------------------------------------------------------------- the file


def test_the_file_holds_what_the_page_shows(
    eng: Engagement,  # noqa: F811
    worked: dict[str, Any],  # noqa: F811
    db: Session,
    unhurried: None,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(files, "BATCH", 3)  # several readings, nothing lost in between
    for who, org in ((eng.client_admin, eng.client), (eng.lead, eng.provider)):
        page = log(who, org)[::-1]
        r = take(db, who, org, "jsonl")
        events = lines(r)
        # Also the confirmation, which is one of this very organisation's events.
        assert [e["action"] for e in events[len(page) :]] == ["auth.identity_confirm"]
        assert events[: len(page)] == page
        assert verify(r.text.splitlines())[:2] == (True, len(events))
        assert r.headers["X-Content-SHA256"] == hashlib.sha256(r.content).hexdigest()
        assert r.headers["X-Log-Events"] == str(len(events))
        assert int(r.headers["Content-Length"]) == len(r.content)

        table = take(db, who, org, "csv")
        assert table.content.startswith(b"\xef\xbb\xbf")
        rows = list(csv.reader(io.StringIO(table.content.decode("utf-8-sig"))))
        assert rows[0][3] == "Ce s-a întâmplat"
        shown = [e["id"] for e in log(who, org)[::-1]]
        assert [int(x[0]) for x in rows[1:]] == shown[:-1]  # all but the file's own event


def test_a_changed_removed_or_moved_line_is_noticed(
    eng: Engagement,  # noqa: F811
    worked: dict[str, Any],  # noqa: F811
    db: Session,
    unhurried: None,  # noqa: F811
) -> None:
    r = take(db, eng.client_admin, eng.client, "jsonl")
    kept = r.text.splitlines()
    assert verify(kept)[0]
    changed = [*kept]
    changed[2] = changed[2].replace('"outcome":"success"', '"outcome":"failure"')
    assert changed != kept and verify(changed)[:2] == (False, 2)
    assert not verify(kept[:3] + kept[4:])[0]
    assert not verify([kept[1], kept[0], *kept[2:]])[0]
    # Cut at the end the chain still holds: the sum that the log keeps does not.
    assert verify(kept[:-1])[0]
    done = db.scalar(select(AuditEvent).where(AuditEvent.action == "security_log.file"))
    assert done is not None
    assert done.details["sha256"] == hashlib.sha256(r.content).hexdigest()
    assert done.details["last_hash"] == json.loads(kept[-1])["hash"]
    assert done.details["events"] == len(kept)
    assert done.organization_id == eng.client.id
    assert "security_log.file" in [e["action"] for e in log(eng.client_admin, eng.client)]


def test_filters_and_limits_of_the_file(
    eng: Engagement,  # noqa: F811
    worked: dict[str, Any],  # noqa: F811
    db: Session,
    unhurried: None,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    s, org = eng.client_admin, eng.client
    only = lines(take(db, s, org, "jsonl", category="files", person_id=str(eng.auditor.user.id)))
    assert [e["action"] for e in only] == ["request.download"]
    assert "@" not in json.dumps(only) and only[0]["ip_address"] is None
    assert lines(take(db, s, org, "jsonl", **period(1), outcome="denied")) == []
    now = utcnow()
    long = {"since": (now - timedelta(days=400)).isoformat(), "until": now.isoformat()}
    assert error(take(db, s, org, **long)) == "security_log.period_too_long"
    assert "366" in take(db, s, org, **long).json()["error"]["message"]
    back = {"since": now.isoformat(), "until": (now - timedelta(days=1)).isoformat()}
    assert error(take(db, s, org, **back)) == "security_log.period"
    assert take(db, s, org, since=None).status_code == 422
    monkeypatch.setattr(get_settings(), "security_log_file_max_events", 3)
    assert error(take(db, s, org)) == "security_log.too_many"  # not a shorter file
    assert take(db, s, org, category="files", outcome="success").status_code == 200


def test_the_file_asks_who_it_is_and_only_the_logs_readers(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
    unhurried: None,  # noqa: F811
) -> None:
    s, org = eng.client_admin, eng.client
    assert error(take(db, s, org, password="wrong")) == "auth.current_password_invalid"
    assert error(take(db, s, org, code="000000")) == "auth.mfa_invalid_code"
    code = code_for(db, s.user)
    assert take(db, s, org, code=code).status_code == 200
    body = {"password": PASSWORD, "code": code, "format": "csv", **period()}
    again = s.post(f"/organizations/{org.id}/audit-events/file", json=body)
    assert error(again) == "auth.mfa_invalid_code"  # a code is good for one file
    assert take(db, eng.client_user, org).status_code == 403
    assert take(db, eng.auditor, eng.provider).status_code == 403
    assert take(db, eng.lead, org).status_code == 404
    assert take(db, s, None).status_code == 403


def test_no_cell_is_read_as_a_formula(
    eng: Engagement,  # noqa: F811
    db: Session,
    unhurried: None,  # noqa: F811
) -> None:
    eng.client_admin.user.full_name = "=HYPERLINK(1)"
    db.flush()
    r = take(db, eng.client_admin, eng.client)
    cells = [c for row in csv.reader(io.StringIO(r.content.decode("utf-8-sig"))) for c in row]
    assert "'=HYPERLINK(1)" in cells
    assert not [c for c in cells if c[:1] in ("=", "+", "@")]


def test_the_platform_takes_its_own_list(
    eng: Engagement,  # noqa: F811
    worked: dict[str, Any],  # noqa: F811
    privileged: Any,  # noqa: F811
    db: Session,
    unhurried: None,  # noqa: F811
) -> None:
    root = privileged(None, None, platform_admin=True)
    assert root.post(f"/admin/users/{eng.client_user.user.id}/deactivate").status_code == 200
    events = lines(take(db, root, None, "jsonl"))
    assert "admin.user_deactivate" in [e["action"] for e in events]
    assert worked["id"] not in json.dumps(events)
    # Recorded for no organisation.
    assert "security_log.file" not in [e["action"] for e in log(eng.client_admin, eng.client)]


# --------------------------------------------------------------------------- notices


def second_admin(e: Engagement, privileged: Any) -> LoggedIn:  # noqa: F811
    return privileged(e.client, Role.CLIENT_ADMIN)


def test_a_new_administrator(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
    outbox: list[str],  # noqa: F811
) -> None:
    kind = NotificationKind.ADMIN_ADDED
    other, user = second_admin(eng, privileged), eng.client_user.user
    base = f"/organizations/{eng.client.id}/members"
    r = eng.client_admin.patch(f"{base}/{user.id}", json={"role": "client_admin"})
    assert r.status_code == 200, r.text
    # Whoever did it as well: it may not have been them.
    assert len(mine(db, other.user, kind)) == len(mine(db, eng.client_admin.user, kind)) == 1
    assert mine(db, user, kind) == [] and mine(db, eng.lead.user, kind) == []
    assert other.user.email in outbox
    text = other.get("/notifications").json()["items"][0]["text"]
    assert text.startswith("Test User are acum drepturi de administrator în Acme Client")

    # Stopped and given back: told again. Another role, or a refusal: nothing.
    for change, told in (
        ({"is_active": False}, 1),
        ({"is_active": True}, 2),
        ({"role": "client_user"}, 2),
        ({"role": "client_admin", "is_active": False}, 2),
    ):
        assert eng.client_admin.patch(f"{base}/{user.id}", json=change).status_code == 200
        assert len(mine(db, other.user, kind)) == told, change
    new = {"email": "new.admin@example.com", "full_name": "New Admin", "locale": "en"}
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/invitations", json={**new, "role": "client_admin"}
    )
    assert r.status_code == 201, r.text
    assert len(mine(db, other.user, kind)) == 3


def test_an_authenticator_that_was_reset_and_an_account_that_was_locked(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    root, user = privileged(None, None, platform_admin=True), eng.client_user.user
    admin = eng.client_admin.user
    r = root.post(f"/admin/users/{user.id}/mfa-reset", json={"reason": "Lost phone, checked"})
    assert r.status_code < 300, r.text
    told = mine(db, admin, NotificationKind.MEMBER_MFA_RESET)
    assert len(told) == 1 and root.user.email not in str(told[0].params)
    assert mine(db, user, NotificationKind.MEMBER_MFA_RESET) == []

    for _ in range(2):  # twice in a day is told once
        account_protection.lock_account(db, user, FROM_HOME, reason="password")
        db.flush()
    assert len(mine(db, admin, NotificationKind.MEMBER_ACCOUNT_LOCKED)) == 1
    # Somebody who left is none of theirs any more.
    row = db.scalar(select(Membership).where(Membership.user_id == eng.auditor.user.id))
    assert row is not None
    row.is_active, row.deactivated_at = False, utcnow()
    db.flush()
    account_protection.lock_account(db, eng.auditor.user, FROM_HOME, reason="password")
    db.flush()
    assert mine(db, eng.lead.user, NotificationKind.MEMBER_ACCOUNT_LOCKED) == []


def downloads(db: Session, user: User, org: Any, about: Any, n: int) -> None:
    for _ in range(n):
        record_event(
            db,
            action="request.download",
            outcome="success",
            actor_user_id=user.id,
            actor_email=user.email,
            organization_id=org.id,
            about=[about.id] if about else [],
        )
        db.flush()


def test_many_files_in_a_short_time(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(get_settings(), "many_downloads_files", 5)
    kind = NotificationKind.MANY_DOWNLOADS
    boss = privileged(eng.provider, Role.ORG_ADMIN).user
    other = make_org(name="Other Client")
    auditor, admin = eng.auditor.user, eng.client_admin.user
    auditor.full_name = "Ana Auditorescu"
    # Four of ours and four of somebody else's: the firm is told, no client is.
    downloads(db, auditor, eng.provider, eng.client, 4)
    downloads(db, auditor, eng.provider, other, 4)
    assert len(mine(db, boss, kind)) == 1 and mine(db, admin, kind) == []
    downloads(db, auditor, eng.provider, eng.client, 3)
    told = mine(db, admin, kind)
    assert len(told) == 1 and told[0].params["files"] == "5"
    text = eng.client_admin.get("/notifications").json()["items"][0]["text"]
    assert "Ana Auditorescu" in text and "Other Client" not in text
    assert "atac" not in text.lower()

    # An administrator of the platform is not named; one of ours is told of as well.
    root = privileged(None, None, platform_admin=True).user
    root.full_name = "Radu Platformescu"
    downloads(db, root, eng.client, None, 5)
    items = eng.client_admin.get("/notifications").json()["items"]
    assert [i for i in items if "de către un administrator al platformei" in i["text"]]
    assert "Radu" not in str(items)
    downloads(db, eng.client_user.user, eng.client, None, 4)
    assert len(mine(db, admin, kind)) == 2
    downloads(db, eng.client_user.user, eng.client, None, 1)
    assert len(mine(db, admin, kind)) == 3


def test_the_audit_teams_own_files_are_not_told_to_the_client(
    eng: Engagement,  # noqa: F811
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(get_settings(), "many_downloads_files", 2)
    aid = create_audit(eng)["id"]
    for _ in range(3):
        record_event(
            db,
            action="conversation.download",
            outcome="success",
            actor_user_id=eng.auditor.user.id,
            organization_id=eng.provider.id,
            details={"audit_id": aid},
        )
        db.flush()
    assert mine(db, eng.client_admin.user, NotificationKind.MANY_DOWNLOADS) == []
