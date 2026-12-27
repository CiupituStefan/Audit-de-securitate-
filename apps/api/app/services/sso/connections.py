"""Connection versions: draft, test, approval by a second administrator, disabling."""

from __future__ import annotations

import uuid
from datetime import date
from typing import Any

from fastapi import status
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.audit_domain import NotificationKind
from app.core.sso import DOMAINS_MAX, ConnectionStatus
from app.db.base import utcnow
from app.models import Organization, SsoActiveDomain, SsoConnection, User
from app.services import notifications
from app.services.operations.common import check_version, err
from app.services.sessions import revoke_sso_sessions
from app.services.sso import outbound
from app.services.sso.common import (
    approvers,
    current,
    event,
    is_public_domain,
    link,
    lock_org,
    managers,
    proofs,
    proven_until,
)

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT


def _domains(values: list[str]) -> list[str]:
    domains = sorted(set(values))
    if not 1 <= len(domains) <= DOMAINS_MAX:
        raise err("sso.domains_count", UNPROCESSABLE, maximum=DOMAINS_MAX)
    for d in domains:
        if is_public_domain(d):
            raise err("sso.domain_public", UNPROCESSABLE, domain=d)
    return domains


def _check_issuer(issuer: str) -> str:
    try:
        return outbound.check_url(issuer)
    except outbound.SsoFailure:
        raise err("sso.issuer_invalid", UNPROCESSABLE) from None


def _write(row: SsoConnection, values: dict[str, Any], base: SsoConnection | None) -> None:
    """Apply the settings; any edit clears the test. ``base`` is where a secret that was
    not typed comes from: reusable only for the same issuer and client, otherwise one
    administrator could have it sent to a server of their own."""
    issuer, client_id = _check_issuer(values["issuer"]), values["client_id"]
    secret: str | None = values.get("client_secret")
    if secret:
        encrypted: str | None = crypto.encrypt(secret)
    elif base is not None and (base.issuer, base.client_id) == (issuer, client_id):
        kept = base.client_secret_encrypted
        encrypted = crypto.refresh(kept) if kept else None
    else:
        encrypted = None
    if encrypted is None:
        raise err("sso.secret_required", UNPROCESSABLE)
    row.display_name = values["display_name"]
    row.issuer, row.client_id = issuer, client_id
    row.client_secret_encrypted = encrypted
    row.secret_expires_on = values.get("secret_expires_on")
    row.domains = _domains(values["domains"])
    row.sso_required = values["sso_required"]
    row.tested_at = row.tested_by_user_id = row.last_test_error = None


def _public(row: SsoConnection) -> dict[str, Any]:
    """What the history keeps of a version. Never the secret."""
    return {
        "number": row.number,
        "issuer": row.issuer,
        "client_id": row.client_id,
        "domains": row.domains,
        "sso_required": row.sso_required,
        "secret_expires_on": row.secret_expires_on.isoformat() if row.secret_expires_on else None,
    }


def create(db: Session, org_id: uuid.UUID, actor: User, values: dict[str, Any]) -> SsoConnection:
    lock_org(db, org_id)
    if current(db, org_id, ConnectionStatus.DRAFT) is not None:
        raise err("sso.draft_exists")
    last = db.scalar(
        select(func.max(SsoConnection.number)).where(SsoConnection.organization_id == org_id)
    )
    row = SsoConnection(
        organization_id=org_id,
        number=(last or 0) + 1,
        status=ConnectionStatus.DRAFT,
        author_user_id=actor.id,
        version=1,
    )
    _write(row, values, current(db, org_id, ConnectionStatus.ACTIVE))
    db.add(row)
    db.flush()
    event(db, org_id, row.id, "created", actor.id, after=row.status, details=_public(row))
    return row


def _draft(db: Session, org_id: uuid.UUID, expected: int) -> SsoConnection:
    lock_org(db, org_id)
    row = current(db, org_id, ConnectionStatus.DRAFT, lock=True)
    if row is None:
        raise err("sso.no_draft")
    check_version(row.version, expected)
    return row


def update(
    db: Session, org_id: uuid.UUID, actor: User, values: dict[str, Any], expected: int
) -> SsoConnection:
    row = _draft(db, org_id, expected)
    _write(row, values, row)
    row.author_user_id = actor.id
    row.version += 1
    db.flush()
    event(db, org_id, row.id, "edited", actor.id, details=_public(row))
    return row


def discard(db: Session, org_id: uuid.UUID, actor: User, expected: int) -> SsoConnection:
    row = _draft(db, org_id, expected)
    _close(row, ConnectionStatus.DISCARDED, actor)
    db.flush()
    event(
        db,
        org_id,
        row.id,
        "discarded",
        actor.id,
        before=ConnectionStatus.DRAFT,
        after=row.status,
    )
    return row


def _close(row: SsoConnection, state: ConnectionStatus, actor: User) -> None:
    row.status = state
    row.closed_at = utcnow()
    row.closed_by_user_id = actor.id
    row.client_secret_encrypted = None
    row.version += 1


def check_domains(db: Session, row: SsoConnection) -> None:
    """Every domain proven and none used by another organisation's connection."""
    zones = proofs(db, row.organization_id)
    for d in row.domains:
        if proven_until(d, zones) is None:
            raise err("sso.domain_not_proven", domain=d)
    taken = db.scalar(
        select(SsoActiveDomain.domain)
        .where(
            SsoActiveDomain.domain.in_(row.domains),
            SsoActiveDomain.organization_id != row.organization_id,
        )
        .limit(1)
    )
    if taken is not None:
        raise err("sso.domain_taken", domain=taken)


def ready_for_test(db: Session, org_id: uuid.UUID, expected: int) -> SsoConnection:
    row = _draft(db, org_id, expected)
    if row.secret_expires_on is not None and row.secret_expires_on <= date.today():
        raise err("sso.secret_expired")
    check_domains(db, row)
    return row


def record_test(db: Session, row: SsoConnection, actor: User, error: Any | None) -> None:
    """Outcome of a test sign-in (the caller holds the row's lock and commits)."""
    row.last_test_error = error
    row.tested_at = None if error else utcnow()
    row.tested_by_user_id = None if error else actor.id
    event(
        db,
        row.organization_id,
        row.id,
        "test_failed" if error else "tested",
        actor.id,
        details={"reason": error.value} if error else {},
    )
    if error is None:
        notifications.notify(
            db,
            [u for u in approvers(db, row.organization_id) if u.id != row.author_user_id],
            NotificationKind.SSO_APPROVAL_REQUIRED,
            dedupe_key=f"sso_approval:{row.id}:{row.version}",
            params={"name": row.display_name},
            organization_id=row.organization_id,
            link=link(row.organization_id),
            actor_id=actor.id,
        )


def approve(db: Session, org: Organization, actor: User, expected: int) -> SsoConnection:
    row = _draft(db, org.id, expected)
    if row.author_user_id is None or row.author_user_id == actor.id:
        raise err("sso.approver_is_author", status.HTTP_403_FORBIDDEN)
    if row.tested_at is None:
        raise err("sso.not_tested")
    if row.secret_expires_on is not None and row.secret_expires_on <= date.today():
        raise err("sso.secret_expired")
    check_domains(db, row)
    old = current(db, org.id, ConnectionStatus.ACTIVE, lock=True)
    closed = 0
    if old is not None:
        # First out of use, then its replacement: one active version at every moment.
        db.execute(delete(SsoActiveDomain).where(SsoActiveDomain.connection_id == old.id))
        _close(old, ConnectionStatus.REPLACED, actor)
        db.flush()
        event(
            db,
            org.id,
            old.id,
            "replaced",
            actor.id,
            before=ConnectionStatus.ACTIVE,
            after=old.status,
        )
        if (old.issuer, old.client_id) != (row.issuer, row.client_id):
            closed = revoke_sso_sessions(db, org.id)
    row.status = ConnectionStatus.ACTIVE
    row.approved_by_user_id = actor.id
    row.approved_at = utcnow()
    row.version += 1
    db.flush()
    for d in row.domains:
        # Another organisation may have taken it since the check above.
        done = db.scalar(
            insert(SsoActiveDomain)
            .values(domain=d, connection_id=row.id, organization_id=org.id)
            .on_conflict_do_nothing()
            .returning(SsoActiveDomain.domain)
        )
        if done is None:
            raise err("sso.domain_taken", domain=d)
    org.sso_required = row.sso_required
    db.flush()
    event(
        db,
        org.id,
        row.id,
        "approved",
        actor.id,
        before=ConnectionStatus.DRAFT,
        after=row.status,
        details={**_public(row), "sessions_closed": closed},
    )
    _tell(db, org.id, NotificationKind.SSO_ACTIVATED, f"sso_activated:{row.id}", row, actor)
    return row


def disable(db: Session, org: Organization, actor: User) -> tuple[SsoConnection, int]:
    """At once, by one administrator. Members sign in with a password again, so the
    requirement ends as well."""
    lock_org(db, org.id)
    row = current(db, org.id, ConnectionStatus.ACTIVE, lock=True)
    if row is None:
        raise err("sso.not_active")
    db.execute(delete(SsoActiveDomain).where(SsoActiveDomain.connection_id == row.id))
    _close(row, ConnectionStatus.DISABLED, actor)
    org.sso_required = False
    db.flush()
    # After the lock: a sign-in that was finishing has either ended (and is closed here)
    # or will find the connection disabled.
    closed = revoke_sso_sessions(db, org.id)
    event(
        db,
        org.id,
        row.id,
        "disabled",
        actor.id,
        before=ConnectionStatus.ACTIVE,
        after=row.status,
        details={"sessions_closed": closed},
    )
    _tell(db, org.id, NotificationKind.SSO_DISABLED, f"sso_disabled:{row.id}", row, actor)
    return row, closed


def lift_requirement(db: Session, org: Organization, actor: User) -> SsoConnection:
    """Password sign-in for everyone again; the connection stays in use. Asking for SSO
    again takes a new approved version."""
    lock_org(db, org.id)
    row = current(db, org.id, ConnectionStatus.ACTIVE)
    if row is None or not org.sso_required:
        raise err("sso.not_required")
    org.sso_required = False
    db.flush()
    event(db, org.id, row.id, "requirement_lifted", actor.id)
    return row


def _tell(
    db: Session,
    org_id: uuid.UUID,
    kind: NotificationKind,
    key: str,
    row: SsoConnection,
    actor: User,
) -> None:
    notifications.notify(
        db,
        managers(db, org_id),
        kind,
        dedupe_key=key,
        params={"name": row.display_name},
        organization_id=org_id,
        link=link(org_id),
        actor_id=actor.id,
    )
