"""Sprint 19 — who is told what after access ends (R105), and the last administrator (R106)."""

from __future__ import annotations

import ast
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.config import get_settings
from app.core.library import DocStatus
from app.core.rbac import OrganizationKind, Role
from app.db.base import utcnow
from app.models import (
    AuditEvent,
    LibraryDocument,
    Membership,
    Notification,
    NotificationPreference,
    Organization,
    User,
)
from app.services import notifications
from app.services.library import engagement as library
from app.services.operations import maintenance
from tests.test_audits import (  # noqa: F401
    Engagement,
    create_audit,
    eng,
    privileged,
    today,
)
from tests.test_library import new_doc
from tests.test_operations import new_request, new_task, team_add

APP = Path(notifications.__file__).parents[1]
WAYS = ("membership", "account", "organization")


def leave(db: Session, user: User, org: Organization, way: str) -> None:
    if way == "membership":
        m = db.scalar(
            select(Membership).where(
                Membership.user_id == user.id, Membership.organization_id == org.id
            )
        )
        assert m is not None
        m.is_active = False
    elif way == "account":
        user.is_active = False
    else:
        org.is_active = False
    db.flush()


def mine(db: Session, user: User, kind: NotificationKind | None = None) -> list[Notification]:
    stmt = select(Notification).where(Notification.user_id == user.id)
    if kind:
        stmt = stmt.where(Notification.kind == kind)
    return list(db.scalars(stmt))


# --------------------------------------------------------------------- R105: notifications


@pytest.fixture
def outbox(db: Session, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.invalid")
    monkeypatch.setattr(get_settings(), "notification_email_per_hour", 1000)
    monkeypatch.setattr(
        notifications, "_enqueue_email", lambda to, *a, **k: sent.append(to) or True
    )
    return sent


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("side", ["client", "provider"])
def test_no_kind_reaches_someone_without_access(
    eng: Engagement,  # noqa: F811
    db: Session,
    outbox: list[str],
    way: str,
    side: str,
) -> None:
    """Every kind, about an audit and about an organisation, in the application and by
    e-mail: told while a member, not afterwards, although the caller still names them."""
    aid = uuid.UUID(create_audit(eng)["id"])
    user = (eng.client_user if side == "client" else eng.auditor).user
    org = eng.client if side == "client" else eng.provider
    for kind in NotificationKind:  # every e-mail switched on, so none is silent by choice
        db.add(NotificationPreference(user_id=user.id, kind=kind, in_app=True, email=True))
    db.flush()

    def tell(kind: NotificationKind, when: str) -> int:
        return notifications.notify(
            db, [user], kind, dedupe_key=f"{kind}:{when}:a", audit_id=aid
        ) + notifications.notify(
            db, [user], kind, dedupe_key=f"{kind}:{when}:o", organization_id=org.id
        )

    for kind in NotificationKind:
        assert tell(kind, "before") == 2, kind
    assert outbox == [user.email] * (2 * len(NotificationKind))
    leave(db, user, org, way)
    outbox.clear()
    for kind in NotificationKind:
        assert tell(kind, "after") == 0, kind
    assert outbox == []
    assert len(mine(db, user)) == 2 * len(NotificationKind)


def test_an_organization_is_not_reached_through_another(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
) -> None:
    """Being a member elsewhere, or on the other side, opens nothing."""
    other = make_org(OrganizationKind.CLIENT)
    aid = uuid.UUID(create_audit(eng)["id"])
    db.add(Membership(user_id=eng.client_user.user.id, organization_id=other.id, role="viewer"))
    leave(db, eng.client_user.user, eng.client, "membership")
    for where in ({"audit_id": aid}, {"organization_id": eng.client.id}):
        assert not notifications.notify(
            db,
            [eng.client_user.user],
            NotificationKind.TASK_ASSIGNED,
            dedupe_key="other",
            **where,  # type: ignore[arg-type]
        )
    # What concerns the client's own organisation does not reach the audit's team.
    assert not notifications.notify(
        db,
        [eng.lead.user],
        NotificationKind.CLIENT_FIX_DUE,
        dedupe_key="other-side",
        audit_id=aid,
        organization_id=eng.client.id,
    )


def test_every_notification_names_its_audit_or_organization() -> None:
    """Without either there is nothing to check the access against."""
    calls, bare = 0, []
    for path in APP.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name != "notify" or path.name == "render.py":  # a method of ReportLab
                continue
            calls += 1
            if not {"audit_id", "organization_id"} & {k.arg for k in node.keywords}:
                bare.append(f"{path.relative_to(APP)}:{node.lineno}")
    assert calls > 60 and bare == []


@pytest.mark.parametrize("way", ["membership", "organization"])
def test_earlier_notifications_disappear_with_the_access(
    eng: Engagement,  # noqa: F811
    db: Session,
    way: str,
) -> None:
    aid = create_audit(eng)["id"]
    new_request(eng, aid, title="Confidential list")
    s = eng.client_user
    page = s.get("/notifications").json()
    assert page["unread"] == 1 and "Confidential list" in page["items"][0]["text"]
    nid = page["items"][0]["id"]
    leave(db, s.user, eng.client, way)
    db.expire_all()
    page = s.get("/notifications").json()
    assert page["items"] == [] and page["unread"] == 0
    assert s.get("/notifications/unread-count").json()["unread"] == 0
    assert s.post(f"/notifications/{nid}/read").status_code == 404
    if way == "membership":  # and come back with it
        m = db.scalar(select(Membership).where(Membership.user_id == s.user.id))
        assert m is not None
        m.is_active = True
        db.flush()
        db.expire_all()
        assert s.get("/notifications").json()["unread"] == 1


def test_reminders_go_to_those_responsible_when_the_assignee_left(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    aid = create_audit(eng)["id"]
    team_add(eng, aid, eng.auditor.user.id, "auditor")
    soon = str(today() + timedelta(days=1))
    new_request(eng, aid, assignee_user_id=str(eng.client_user.user.id), due_date=soon)
    new_task(eng, aid, assignee_user_id=str(eng.auditor.user.id), due_date=soon)
    leave(db, eng.client_user.user, eng.client, "membership")
    leave(db, eng.auditor.user, eng.provider, "membership")
    maintenance.run(db)
    due = NotificationKind.DEADLINE_APPROACHING
    assert mine(db, eng.client_user.user, due) == [] and mine(db, eng.auditor.user, due) == []
    assert len(mine(db, eng.client_admin.user, due)) == 1  # the request
    assert len(mine(db, eng.lead.user, due)) >= 1  # the task


def test_a_document_without_its_owner_reminds_the_administrators(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    doc = new_doc(
        eng.client_admin,
        eng.client.id,
        owner_user_id=str(eng.client_user.user.id),
        review_date=str(today() + timedelta(days=3)),
    )
    d = db.get(LibraryDocument, uuid.UUID(doc["id"]))
    assert d is not None
    d.status = DocStatus.ACTIVE
    leave(db, eng.client_user.user, eng.client, "membership")
    library.due_reminders(db, utcnow().date())
    kind = NotificationKind.DOCUMENT_REVIEW_DUE
    assert mine(db, eng.client_user.user, kind) == []
    assert len(mine(db, eng.client_admin.user, kind)) == 1


# ---------------------------------------------------------------- R106: last administrator

REASON = "The administrator's account was taken over"


def last_event(db: Session, action: str) -> AuditEvent:
    e = db.scalar(
        select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id.desc())
    )
    assert e is not None
    return e


@pytest.mark.parametrize("change", [{"is_active": False}, {"role": "client_user"}])
def test_the_last_client_administrator_stays(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
    change: dict[str, Any],
) -> None:
    url = f"/organizations/{eng.client.id}/members/{eng.client_admin.user.id}"
    admin = privileged(None, None, platform_admin=True)
    r = admin.patch(url, json=change)
    assert r.status_code == 409 and r.json()["error"]["code"] == "membership.last_admin"
    # An emergency: with a reason, recorded, and visible in the list of organisations.
    r = admin.patch(url, json={**change, "reason": REASON})
    assert r.status_code == 200, r.text
    e = db.scalars(
        select(AuditEvent).where(AuditEvent.target_id == str(eng.client_admin.user.id))
    ).all()
    assert any(x.details.get("last_admin") and x.details["reason"] == REASON for x in e)
    orgs = {o["id"]: o for o in admin.get("/admin/organizations").json()}
    assert orgs[str(eng.client.id)]["without_admin"] is True
    assert orgs[str(eng.provider.id)]["without_admin"] is True  # the fixture has none


def test_with_a_second_administrator_nothing_changes(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    second = privileged(eng.client, Role.CLIENT_ADMIN)
    base = f"/organizations/{eng.client.id}/members"
    r = second.patch(f"{base}/{eng.client_admin.user.id}", json={"is_active": False})
    assert r.status_code == 200
    # Another administrator whose account is closed cannot act: they do not count.
    third = privileged(eng.client, Role.CLIENT_ADMIN)
    third.user.is_active = False
    db.flush()
    admin = privileged(None, None, platform_admin=True)
    r = admin.patch(f"{base}/{second.user.id}", json={"is_active": False})
    assert r.status_code == 409


def test_only_a_platform_administrator_may_go_on(
    eng: Engagement,  # noqa: F811
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    org = make_org(OrganizationKind.CLIENT)
    boss, other = privileged(org, Role.ORG_ADMIN), privileged(org, Role.ORG_ADMIN)
    base = f"/organizations/{org.id}/members"
    assert boss.patch(f"{base}/{other.user.id}", json={"is_active": False}).status_code == 200
    manager = privileged(org, Role.CLIENT_ADMIN)
    r = manager.patch(f"{base}/{boss.user.id}", json={"is_active": False, "reason": REASON})
    assert r.status_code == 403


def test_deactivating_an_account_checks_every_organization(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    second = make_org(OrganizationKind.CLIENT)
    user = eng.client_admin.user
    db.add(Membership(user_id=user.id, organization_id=second.id, role=Role.CLIENT_ADMIN))
    db.flush()
    admin = privileged(None, None, platform_admin=True)
    names = {o["name"] for o in admin.get(f"/admin/users/{user.id}/impact").json()["last_admin_of"]}
    assert names == {eng.client.name, second.name}
    url = f"/admin/users/{user.id}/deactivate"
    r = admin.post(url)
    assert r.status_code == 409 and r.json()["error"]["code"] == "admin.last_org_admin"
    assert second.name in r.json()["error"]["message"]
    assert admin.post(url, json={"reason": "short"}).status_code == 422
    db.refresh(user)
    assert user.is_active
    r = admin.post(url, json={"reason": REASON})
    assert r.status_code == 200 and r.json()["is_active"] is False
    e = last_event(db, "admin.user_deactivate")
    assert e.details["reason"] == REASON and len(e.details["last_admin_of"]) == 2
    # Only for platform administrators, and an unknown person is not found.
    assert eng.lead.get(f"/admin/users/{user.id}/impact").status_code == 403
    assert admin.get(f"/admin/users/{uuid.uuid4()}/impact").status_code == 404
    assert db.scalar(select(func.count()).select_from(Organization).where(Organization.is_active))
