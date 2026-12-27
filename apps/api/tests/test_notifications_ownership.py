"""Sprint 03 — notifications, DNS TXT / IP ownership verification, account tokens."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind, TokenPurpose
from app.core.rbac import Role
from app.db.base import utcnow
from app.models import DomainVerification, Notification, UserToken
from app.services import account_tokens, lifecycle, notifications, ownership
from tests.conftest import API, PASSWORD
from tests.test_audits import (  # noqa: F401  (pytest fixtures)
    SCOPE,
    Engagement,
    approve_scope,
    approved_authorization,
    create_audit,
    eng,
    make_asset,
    privileged,
    today,
)


def notes(db: Session, user_id: object, kind: str | None = None) -> list[Notification]:
    stmt = select(Notification).where(Notification.user_id == user_id)
    if kind:
        stmt = stmt.where(Notification.kind == kind)
    return list(db.scalars(stmt))


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------


def test_workflow_events_notify_the_right_people(eng: Engagement, db: Session) -> None:
    aid = create_audit(eng)["id"]
    v = eng.lead.post(f"/audits/{aid}/scope/versions", json=SCOPE).json()
    eng.lead.post(f"/audits/{aid}/scope/versions/{v['id']}/submit")
    # Client approvers are told; the submitter (actor) is not.
    assert len(notes(db, eng.client_admin.user.id, "scope_submitted")) == 1
    assert notes(db, eng.lead.user.id, "scope_submitted") == []
    assert notes(db, eng.client_user.user.id, "scope_submitted") == []  # no approve right
    r = eng.client_admin.post(
        f"/audits/{aid}/scope/versions/{v['id']}/reject", json={"note": "Too broad"}
    )
    assert r.status_code == 200
    assert len(notes(db, eng.lead.user.id, "scope_rejected")) == 1


def test_no_duplicate_notifications_for_the_same_operation(eng: Engagement, db: Session) -> None:
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid)
    asset = make_asset(eng.client_admin, eng.client)
    r = eng.lead.post(
        f"/audits/{aid}/authorizations",
        json={
            "client_signatory_name": "Maria Ionescu",
            "provider_responsible_user_id": str(eng.lead.user.id),
            "issued_on": str(today()),
            "valid_from": str(today()),
            "valid_until": str(today() + timedelta(days=10)),
            "asset_ids": [asset["id"]],
        },
    )
    auth_id = r.json()["id"]
    from tests.test_audits import PDF

    eng.lead.post(
        f"/audits/{aid}/authorizations/{auth_id}/documents",
        files={"file": ("a.pdf", PDF, "application/pdf")},
    )
    for _ in range(3):  # double clicks / retries
        assert eng.lead.post(f"/audits/{aid}/authorizations/{auth_id}/submit").status_code == 200
    assert len(notes(db, eng.client_admin.user.id, "authorization_submitted")) == 1
    # Calling notify again with the same operation key creates nothing.
    created = notifications.notify(
        db,
        [eng.client_admin.user],
        NotificationKind.AUTHORIZATION_SUBMITTED,
        dedupe_key=f"authorization_submitted:{auth_id}:submit",
    )
    assert created == 0
    sent_emails = db.scalar(
        select(func.count()).select_from(Notification).where(Notification.emailed.is_(True))
    )
    assert sent_emails is not None


def test_notification_api_is_per_user(eng: Engagement, db: Session) -> None:
    aid = create_audit(eng)["id"]
    v = eng.lead.post(f"/audits/{aid}/scope/versions", json=SCOPE).json()
    eng.lead.post(f"/audits/{aid}/scope/versions/{v['id']}/submit")
    page = eng.client_admin.get("/notifications").json()
    assert page["unread"] == 1 and page["items"][0]["kind"] == "scope_submitted"
    assert "spre aprobarea" in page["items"][0]["text"]  # rendered in the user's locale
    nid = page["items"][0]["id"]
    # Another user can neither see nor mark it.
    assert eng.lead.get("/notifications").json()["items"] == [] or all(
        i["id"] != nid for i in eng.lead.get("/notifications").json()["items"]
    )
    assert eng.lead.post(f"/notifications/{nid}/read").status_code == 404
    assert eng.client_admin.post(f"/notifications/{nid}/read").status_code == 204
    assert eng.client_admin.get("/notifications/unread-count").json()["unread"] == 0


def test_preferences_control_delivery(eng: Engagement, db: Session) -> None:
    r = eng.client_admin.client.put(
        f"{API}/notifications/preferences",
        json=[{"kind": "scope_submitted", "in_app": False, "email": False}],
        headers=eng.client_admin.headers(),
    )
    assert r.status_code == 200
    prefs = {p["kind"]: p for p in r.json()}
    assert prefs["scope_submitted"] == {"kind": "scope_submitted", "in_app": False, "email": False}
    assert prefs["scope_approved"]["in_app"] is True
    aid = create_audit(eng)["id"]
    v = eng.lead.post(f"/audits/{aid}/scope/versions", json=SCOPE).json()
    eng.lead.post(f"/audits/{aid}/scope/versions/{v['id']}/submit")
    # Recorded (for de-duplication) but neither listed nor emailed.
    rows = notes(db, eng.client_admin.user.id, "scope_submitted")
    assert len(rows) == 1 and rows[0].in_app is False and rows[0].emailed is False
    assert eng.client_admin.get("/notifications").json()["items"] == []


def test_expiry_warning_is_sent_once(eng: Engagement, db: Session) -> None:
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid)
    asset = make_asset(eng.client_admin, eng.client)
    approved_authorization(eng, aid, [asset["id"]], valid_until=today() + timedelta(days=5))
    assert lifecycle.warn_expiring_authorizations(db) >= 1
    assert lifecycle.warn_expiring_authorizations(db) == 0
    assert len(notes(db, eng.lead.user.id, "authorization_expiring")) == 1
    assert len(notes(db, eng.client_admin.user.id, "authorization_expiring")) == 1


def test_assignment_and_status_notifications(eng: Engagement, db: Session, privileged: Any) -> None:
    aid = create_audit(eng)["id"]
    member = privileged(eng.provider, Role.AUDITOR)
    eng.lead.post(f"/audits/{aid}/team", json={"user_id": str(member.user.id), "role": "observer"})
    assert len(notes(db, member.user.id, "audit_assigned")) == 1
    eng.lead.post(f"/audits/{aid}/scope/versions", json=SCOPE)
    eng.lead.post(f"/audits/{aid}/transitions", json={"to_status": "PENDING_APPROVAL"})
    assert len(notes(db, member.user.id, "audit_status_changed")) == 1
    assert notes(db, eng.lead.user.id, "audit_status_changed") == []  # actor


# ---------------------------------------------------------------------------
# Domain verification (DNS TXT)
# ---------------------------------------------------------------------------


@pytest.fixture
def dns(monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    """Fake resolver: ``answers[name]`` is a list of TXT strings, an exception, or absent."""
    answers: dict[str, Any] = {}
    queried: list[str] = []

    def lookup(name: str) -> ownership.TxtAnswer:
        queried.append(name)
        value = answers.get(name)
        if value is None:
            raise ownership.LookupNotFoundError("test-resolver")
        if isinstance(value, Exception):
            raise value
        return ownership.TxtAnswer(records=value, resolver="test-resolver")

    monkeypatch.setattr(ownership, "lookup_txt", lookup)
    return answers, queried


def _challenge(eng: Engagement, domain: str = "acme.example") -> dict[str, Any]:
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/ownership/domains", json={"domain": domain}
    )
    assert r.status_code == 201, r.text
    return r.json()


def _check(eng: Engagement, vid: str):  # type: ignore[no-untyped-def]
    return eng.client_admin.post(f"/organizations/{eng.client.id}/ownership/domains/{vid}/check")


def test_dns_challenge_token_is_unique_and_temporary(eng: Engagement) -> None:
    a, b = _challenge(eng), _challenge(eng, "other.example")
    assert a["record_value"] != b["record_value"]
    assert a["record_value"].startswith("cyberaudit-verification=")
    assert a["record_name"] == "_cyberaudit-challenge.acme.example"
    assert a["status"] == "pending"
    from datetime import datetime

    expires = datetime.fromisoformat(a["expires_at"])
    assert timedelta(hours=71) < expires - utcnow() <= timedelta(hours=72)


def test_domain_existing_in_dns_is_not_enough(eng: Engagement, dns: Any) -> None:
    answers, queried = dns
    v = _challenge(eng)
    # The domain resolves and has TXT records, but not at the challenge name.
    answers["acme.example"] = ["v=spf1 -all"]
    r = _check(eng, v["id"]).json()
    assert r["status"] == "pending" and r["checks"][0]["outcome"] == "not_found"
    assert queried == ["_cyberaudit-challenge.acme.example"]
    # A record at the right name with the wrong value is a mismatch.
    answers["_cyberaudit-challenge.acme.example"] = ["cyberaudit-verification=someone-else"]
    r = _check(eng, v["id"]).json()
    assert r["status"] == "pending" and r["checks"][0]["outcome"] == "mismatch"
    # Resolver failures are errors, never success.
    answers["_cyberaudit-challenge.acme.example"] = ownership.LookupFailedError("timeout")
    r = _check(eng, v["id"]).json()
    assert r["status"] == "pending" and r["checks"][0]["outcome"] == "error"
    # Exact token -> verified, with evidence and full history.
    answers["_cyberaudit-challenge.acme.example"] = ["unrelated", v["record_value"]]
    r = _check(eng, v["id"]).json()
    assert r["status"] == "verified" and r["valid_until"]
    assert [c["outcome"] for c in r["checks"]] == ["verified", "error", "mismatch", "not_found"]
    assert v["record_value"] in r["checks"][0]["evidence"]["records"]
    # Once verified it is not re-checked through the challenge.
    assert _check(eng, v["id"]).status_code == 409


def test_expired_token_cannot_verify(eng: Engagement, dns: Any, db: Session) -> None:
    answers, _ = dns
    v = _challenge(eng)
    row = db.get(DomainVerification, __import__("uuid").UUID(v["id"]))
    assert row is not None
    row.expires_at = utcnow() - timedelta(minutes=1)
    db.flush()
    answers["_cyberaudit-challenge.acme.example"] = [v["record_value"]]
    r = _check(eng, v["id"]).json()
    assert r["status"] == "expired" and r["checks"][0]["outcome"] == "expired"
    assert _check(eng, v["id"]).status_code == 409


def test_ownership_changes_are_client_side_only(eng: Engagement, privileged: Any) -> None:
    base = f"/organizations/{eng.client.id}/ownership"
    # Linked provider can read but not create challenges or attestations.
    assert eng.lead.get(f"{base}/domains").status_code == 200
    assert eng.lead.post(f"{base}/domains", json={"domain": "acme.example"}).status_code == 403
    assert (
        eng.client_user.post(f"{base}/domains", json={"domain": "acme.example"}).status_code == 403
    )
    admin = privileged(None, None, platform_admin=True)
    assert admin.post(f"{base}/domains", json={"domain": "acme.example"}).status_code == 403
    # Invalid domains are refused.
    for bad in ("localhost", "*.acme.example", "not a domain"):
        assert eng.client_admin.post(f"{base}/domains", json={"domain": bad}).status_code == 422


def test_ip_attestation_requires_document_and_second_person(
    eng: Engagement, privileged: Any, db: Session
) -> None:
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid)
    asset = make_asset(eng.client_admin, eng.client)
    approved_authorization(eng, aid, [asset["id"]])
    base = f"/organizations/{eng.client.id}/ownership"
    docs = eng.client_admin.get(f"{base}/documents").json()
    assert docs, "a clean document is available as evidence"
    body = {
        "cidr": "10.0.0.0/24",
        "document_id": docs[0]["id"],
        "authorized_person_name": "Maria Ionescu",
        "statement": "Acme operates this range under its own allocation.",
    }
    # A document of another organisation (or unknown id) is refused.
    other = {**body, "document_id": "00000000-0000-0000-0000-000000000000"}
    assert eng.client_admin.post(f"{base}/ip-ranges", json=other).status_code == 422
    att = eng.client_admin.post(f"{base}/ip-ranges", json=body).json()
    assert att["status"] == "pending"
    # Pending attestations do not open the gate.
    assert not ownership.asset_control_verified(db, eng.client.id, "10.0.0.10", None)
    # The submitter cannot confirm their own attestation.
    r = eng.client_admin.post(f"{base}/ip-ranges/{att['id']}/confirm", json={})
    assert r.status_code == 403 and r.json()["error"]["code"] == "approval.self_approval"
    second = privileged(eng.client, Role.CLIENT_ADMIN)
    assert second.post(f"{base}/ip-ranges/{att['id']}/reject", json={}).status_code == 422
    r = second.post(f"{base}/ip-ranges/{att['id']}/confirm", json={"note": "Checked RIPE"})
    assert r.status_code == 200 and r.json()["status"] == "confirmed"
    assert ownership.asset_control_verified(db, eng.client.id, "10.0.0.10", None)
    assert not ownership.asset_control_verified(db, eng.client.id, "10.0.1.10", None)
    # Revocation closes it again.
    eng.client_admin.post(f"{base}/ip-ranges/{att['id']}/revoke")
    assert not ownership.asset_control_verified(db, eng.client.id, "10.0.0.10", None)


def test_ownership_covers_subdomains_only(db: Session) -> None:
    assert ownership.domain_covers("portal.acme.example", "acme.example")
    assert ownership.domain_covers("acme.example", "acme.example")
    assert not ownership.domain_covers("evilacme.example", "acme.example")
    assert not ownership.domain_covers("acme.example.evil.test", "acme.example")


# ---------------------------------------------------------------------------
# Password reset & invitations
# ---------------------------------------------------------------------------


def test_password_reset_flow(eng: Engagement, client: Any, db: Session, monkeypatch: Any) -> None:
    sent: list[str] = []
    monkeypatch.setattr(
        account_tokens, "send_password_reset", lambda user, token: sent.append(token)
    )
    user = eng.client_user.user
    r = client.post(f"{API}/auth/password/forgot", json={"email": user.email})
    assert r.status_code == 202 and r.content == b""
    # Unknown accounts get the very same answer.
    r2 = client.post(f"{API}/auth/password/forgot", json={"email": "nobody@nowhere.example.com"})
    assert r2.status_code == 202 and r2.content == b""
    assert len(sent) == 1
    token = sent[0]
    stored = db.scalar(select(UserToken).where(UserToken.user_id == user.id))
    assert stored is not None and token not in stored.token_hash  # only a hash is stored
    new_pw = "Brand-New-Passw0rd!"
    weak = client.post(f"{API}/auth/password/reset", json={"token": token, "new_password": "short"})
    assert weak.status_code == 422
    ok = client.post(f"{API}/auth/password/reset", json={"token": token, "new_password": new_pw})
    assert ok.status_code == 204
    # Single use; old sessions revoked; new password works, old one does not.
    again = client.post(f"{API}/auth/password/reset", json={"token": token, "new_password": new_pw})
    assert again.status_code == 400 and again.json()["error"]["code"] == "auth.token_invalid"
    assert eng.client_user.get("/auth/session").status_code == 401
    assert (
        client.post(
            f"{API}/auth/login", json={"email": user.email, "password": PASSWORD}
        ).status_code
        == 401
    )
    assert (
        client.post(f"{API}/auth/login", json={"email": user.email, "password": new_pw}).status_code
        == 200
    )


def test_expired_and_superseded_tokens_are_refused(
    eng: Engagement, client: Any, db: Session
) -> None:
    user = eng.client_user.user
    first = account_tokens.issue(db, user, TokenPurpose.PASSWORD_RESET)
    second = account_tokens.issue(db, user, TokenPurpose.PASSWORD_RESET)
    body = {"new_password": "Brand-New-Passw0rd!"}
    r = client.post(f"{API}/auth/password/reset", json={"token": first, **body})
    assert r.status_code == 400  # superseded by the newer token
    row = db.scalar(
        select(UserToken).where(UserToken.user_id == user.id, UserToken.used_at.is_(None))
    )
    assert row is not None
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.flush()
    r = client.post(f"{API}/auth/password/reset", json={"token": second, **body})
    assert r.status_code == 400
    # A reset token is not an invitation token and vice versa.
    third = account_tokens.issue(db, user, TokenPurpose.PASSWORD_RESET)
    assert (
        client.post(f"{API}/auth/invitations/accept", json={"token": third, **body}).status_code
        == 400
    )


def test_invitation_acceptance(eng: Engagement, client: Any, monkeypatch: Any) -> None:
    sent: list[str | None] = []
    monkeypatch.setattr(
        account_tokens, "send_invitation", lambda user, org, token: sent.append(token)
    )
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/invitations",
        json={
            "email": "invitee@acme.example.com",
            "full_name": "Invited Person",
            "role": "client_user",
        },
    )
    assert r.status_code == 201
    token = sent[0]
    assert token
    # The invitee cannot log in before choosing a password.
    login = {"email": "invitee@acme.example.com", "password": "Chosen-Passw0rd-1!"}
    assert client.post(f"{API}/auth/login", json=login).status_code == 401
    r = client.post(
        f"{API}/auth/invitations/accept", json={"token": token, "new_password": login["password"]}
    )
    assert r.status_code == 204
    assert client.post(f"{API}/auth/login", json=login).status_code == 200
    members = eng.client_admin.get(f"/organizations/{eng.client.id}/members").json()
    invitee = next(m for m in members if m["email"] == "invitee@acme.example.com")
    assert invitee["invitation_pending"] is False and invitee["role"] == "client_user"
