"""Sign-in through an organisation's identity provider.

``start`` → the provider → ``finish`` (the callback) → the platform's authenticator.
An attempt lives on the server, is used once, for a few minutes, by the browser that
started it. No database transaction is open while the provider is contacted; what was
checked before is checked again, under lock, when the result is used.

Everything that fails raises :class:`SsoFailure`: the person sees one general message,
the audit log gets the reason.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.audit_domain import NotificationKind, TokenPurpose
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.rate_limit import get_rate_limiter
from app.core.rbac import Permission, has_permission
from app.core.security import constant_time_equals, hash_token, new_token
from app.core.sso import (
    FAILURE_ALERT_THRESHOLD,
    AttemptKind,
    ConnectionStatus,
    LinkMethod,
    SsoError,
    email_domain,
)
from app.db.base import utcnow
from app.models import (
    Membership,
    Organization,
    SsoActiveDomain,
    SsoAttempt,
    SsoConnection,
    SsoIdentity,
    User,
    UserToken,
)
from app.services import notifications
from app.services.audit import record_event
from app.services.sessions import IssuedSession, issue_session
from app.services.sso import connections, oidc
from app.services.sso.common import event, link, managers, proven_domains
from app.services.sso.outbound import SsoFailure
from app.services.users import get_user_by_email


@dataclass
class Started:
    url: str
    browser: str


@dataclass
class Finished:
    """``issued``: signed in (the authenticator comes next); ``link_token``: an existing
    account has to confirm; neither: a test succeeded."""

    connection: SsoConnection
    issued: IssuedSession | None = None
    link_token: str | None = None


def connection_for(db: Session, email: str) -> SsoConnection | None:
    """The active connection of the address's domain, if its proof still counts."""
    domain = email_domain(email)
    row = db.scalar(
        select(SsoConnection)
        .join(SsoActiveDomain, SsoActiveDomain.connection_id == SsoConnection.id)
        .join(Organization, Organization.id == SsoConnection.organization_id)
        .where(
            SsoActiveDomain.domain == domain,
            SsoConnection.status == ConnectionStatus.ACTIVE,
            Organization.is_active.is_(True),
        )
    )
    return row if row is not None and domain in proven_domains(db, row) else None


def start(
    db: Session,
    connection: SsoConnection,
    kind: AttemptKind,
    *,
    login_hint: str | None = None,
    user_id: uuid.UUID | None = None,
) -> Started:
    db.commit()  # no transaction while the provider answers
    provider = oidc.provider_for(connection.issuer, fresh=kind == AttemptKind.TEST)
    state, nonce, verifier, browser = new_token(), new_token(), new_token(), new_token()
    now = utcnow()
    db.add(
        SsoAttempt(
            kind=kind,
            connection_id=connection.id,
            connection_version=connection.version,
            state_hash=hash_token(state),
            browser_hash=hash_token(browser),
            nonce_hash=hash_token(nonce),
            verifier_encrypted=crypto.encrypt(verifier),
            user_id=user_id,
            created_at=now,
            expires_at=now + timedelta(minutes=get_settings().sso_attempt_minutes),
        )
    )
    db.commit()
    url = oidc.authorization_url(
        provider,
        client_id=connection.client_id,
        state=state,
        nonce=nonce,
        verifier=verifier,
        login_hint=login_hint,
        fresh_login=kind == AttemptKind.TEST,
    )
    return Started(url, browser)


def take_attempt(db: Session, state: str, browser: str) -> SsoAttempt:
    """The attempt this browser started, spent by this very call."""
    attempt = db.scalar(
        select(SsoAttempt).where(SsoAttempt.state_hash == hash_token(state)).with_for_update()
    )
    if attempt is None:
        raise SsoFailure(SsoError.ATTEMPT_INVALID, "unknown state")
    if attempt.used_at is not None:
        db.rollback()
        raise SsoFailure(SsoError.ATTEMPT_INVALID, "already used")
    # Spent even when refused: a state seen by another browser has leaked.
    attempt.used_at = utcnow()
    expired = attempt.expires_at <= attempt.used_at
    mine = bool(browser) and constant_time_equals(hash_token(browser), attempt.browser_hash)
    db.commit()
    if expired or not mine:
        raise SsoFailure(SsoError.ATTEMPT_INVALID, "expired" if expired else "another browser")
    return attempt


def _usable(connection: SsoConnection | None, attempt: SsoAttempt) -> SsoConnection:
    wanted = (
        ConnectionStatus.ACTIVE if attempt.kind == AttemptKind.LOGIN else ConnectionStatus.DRAFT
    )
    if (
        connection is None
        or connection.status != wanted
        or connection.version != attempt.connection_version
        or connection.client_secret_encrypted is None
    ):
        raise SsoFailure(SsoError.CONNECTION_CHANGED)
    return connection


def _locked(db: Session, attempt: SsoAttempt, *, write: bool = False) -> SsoConnection:
    row = db.scalar(
        select(SsoConnection)
        .where(SsoConnection.id == attempt.connection_id)
        .with_for_update(read=not write)
        .execution_options(populate_existing=True)
    )
    return _usable(row, attempt)


def _claims(
    connection: SsoConnection, attempt: SsoAttempt, code: str, returned_issuer: str | None
) -> oidc.Claims:
    if returned_issuer is not None and returned_issuer != connection.issuer:
        raise SsoFailure(SsoError.TOKEN_INVALID, "answer from another issuer")
    provider = oidc.provider_for(connection.issuer)
    token = oidc.exchange(
        provider,
        client_id=connection.client_id,
        client_secret=crypto.decrypt(connection.client_secret_encrypted or ""),
        code=code,
        verifier=crypto.decrypt(attempt.verifier_encrypted),
    )
    return oidc.verify(connection.issuer, connection.client_id, token, attempt.nonce_hash)


def finish(
    db: Session,
    ctx: RequestContext,
    attempt: SsoAttempt,
    *,
    code: str | None,
    error: str | None,
    issuer: str | None,
) -> Finished:
    connection = _usable(db.get(SsoConnection, attempt.connection_id), attempt)
    db.commit()  # no transaction while the provider answers
    if error is not None or not code:
        raise SsoFailure(SsoError.CANCELLED, "refused by the provider")
    claims = _claims(connection, attempt, code, issuer)
    if attempt.kind == AttemptKind.TEST:
        return _finish_test(db, attempt, claims)
    connection = _locked(db, attempt)
    return _sign_in(db, ctx, attempt, connection, claims)


# ---------------------------------------------------------------------------
# Test by an administrator
# ---------------------------------------------------------------------------


def _tester(db: Session, attempt: SsoAttempt, connection: SsoConnection) -> User:
    user = db.get(User, attempt.user_id) if attempt.user_id else None
    membership = _membership(db, attempt.user_id, connection.organization_id)
    if (
        user is None
        or not user.is_active
        or membership is None
        or not has_permission(membership.role, Permission.SSO_MANAGE)
    ):
        raise SsoFailure(SsoError.ACCOUNT_REFUSED, "no longer an administrator")
    return user


def _finish_test(db: Session, attempt: SsoAttempt, claims: oidc.Claims) -> Finished:
    connection = _locked(db, attempt, write=True)
    user = _tester(db, attempt, connection)
    domains = proven_domains(db, connection)
    oidc.check_company_account(connection.issuer, claims, domains)
    oidc.usable_email(claims, domains)
    connections.record_test(db, connection, user, None)
    db.commit()
    return Finished(connection)


def fail_test(db: Session, attempt: SsoAttempt, reason: SsoError) -> None:
    """Shows the administrator what went wrong, unless the draft changed meanwhile."""
    try:
        connection = _locked(db, attempt, write=True)
        user = _tester(db, attempt, connection)
    except SsoFailure:
        db.rollback()
        return
    connections.record_test(db, connection, user, reason)
    db.commit()


# ---------------------------------------------------------------------------
# Sign-in
# ---------------------------------------------------------------------------


def _membership(
    db: Session, user_id: uuid.UUID | None, organization_id: uuid.UUID
) -> Membership | None:
    if user_id is None:
        return None
    return db.scalar(
        select(Membership)
        .join(Organization, Organization.id == Membership.organization_id)
        .where(
            Membership.user_id == user_id,
            Membership.organization_id == organization_id,
            Membership.is_active.is_(True),
            Organization.is_active.is_(True),
        )
    )


def _eligible(db: Session, user: User | None, organization_id: uuid.UUID) -> User:
    if user is None:
        raise SsoFailure(SsoError.ACCOUNT_REFUSED, "not invited")
    if not user.is_active:
        raise SsoFailure(SsoError.ACCOUNT_REFUSED, "account disabled")
    if user.is_platform_admin:
        raise SsoFailure(SsoError.ACCOUNT_REFUSED, "platform administrator")
    if user.locked_until and user.locked_until > utcnow():
        raise SsoFailure(SsoError.ACCOUNT_REFUSED, "account locked")
    if _membership(db, user.id, organization_id) is None:
        raise SsoFailure(SsoError.ACCOUNT_REFUSED, "not a member")
    return user


def _sign_in(
    db: Session,
    ctx: RequestContext,
    attempt: SsoAttempt,
    connection: SsoConnection,
    claims: oidc.Claims,
) -> Finished:
    org_id = connection.organization_id
    domains = proven_domains(db, connection)
    oidc.check_company_account(connection.issuer, claims, domains)
    identity = db.scalar(
        select(SsoIdentity)
        .where(
            SsoIdentity.organization_id == org_id,
            SsoIdentity.issuer == connection.issuer,
            SsoIdentity.subject == claims.subject,
            SsoIdentity.removed_at.is_(None),
        )
        .with_for_update()
    )
    if identity is not None:
        # The person is the ``sub``. The address, which may change, only has to stay
        # inside the domains the organisation still proves.
        if email_domain(claims.email or identity.email) not in domains:
            raise SsoFailure(SsoError.EMAIL_DOMAIN)
        user = _eligible(db, db.get(User, identity.user_id), org_id)
        how = "linked"
    else:
        email = oidc.usable_email(claims, domains)
        user = _eligible(db, get_user_by_email(db, email), org_id)
        invitation = _invitation(db, user, org_id)
        if invitation is None:
            return _ask_to_confirm(db, ctx, attempt, connection, claims, user, email)
        # Never signed in and invited here: the company account replaces the choice of
        # a password. The link in the invitation e-mail stops working.
        invitation.used_at = utcnow()
        user.password_hash = None
        identity = _add_identity(db, connection, user, claims.subject, email, LinkMethod.INVITATION)
        how = "invitation"
    now = utcnow()
    identity.last_login_at = now
    user.last_login_at = now
    issued = issue_session(db, user, ctx, mfa_verified=False, sso_organization_id=org_id)
    record_event(
        db,
        action="auth.sso_login",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        organization_id=org_id,
        target_type="sso_connection",
        target_id=connection.id,
        details={"how": how},
    )
    db.commit()
    return Finished(connection, issued=issued)


def _invitation(db: Session, user: User, org_id: uuid.UUID) -> UserToken | None:
    if user.last_login_at is not None or user.mfa_enabled:
        return None
    return db.scalar(
        select(UserToken)
        .where(
            UserToken.user_id == user.id,
            UserToken.organization_id == org_id,
            UserToken.purpose == TokenPurpose.INVITATION.value,
            UserToken.used_at.is_(None),
            UserToken.expires_at > utcnow(),
        )
        .with_for_update()
    )


def _add_identity(
    db: Session,
    connection: SsoConnection,
    user: User,
    subject: str,
    email: str,
    method: LinkMethod,
) -> SsoIdentity:
    org_id = connection.organization_id
    # One identity per person and organisation: a new one (another provider, or an
    # account recreated there) takes the place of the old.
    replaced = db.scalar(
        update(SsoIdentity)
        .where(
            SsoIdentity.organization_id == org_id,
            SsoIdentity.user_id == user.id,
            SsoIdentity.removed_at.is_(None),
        )
        .values(removed_at=utcnow(), removed_by_user_id=user.id)
        .returning(SsoIdentity.id)
    )
    identity = SsoIdentity(
        organization_id=org_id,
        user_id=user.id,
        issuer=connection.issuer,
        subject=subject,
        email=email,
        method=method,
    )
    try:
        with db.begin_nested():
            db.add(identity)
            db.flush()
    except IntegrityError:
        # Linked at the same moment by another request.
        raise SsoFailure(SsoError.ACCOUNT_REFUSED, "linked to another account") from None
    event(
        db,
        org_id,
        identity.id,
        "linked",
        user.id,
        details={
            "user_id": str(user.id),
            "method": method.value,
            "replaced": str(replaced) if replaced else None,
        },
    )
    notifications.notify(
        db,
        [user],
        NotificationKind.SSO_LINKED,
        dedupe_key=f"sso_linked:{identity.id}",
        params={"name": connection.display_name},
        organization_id=org_id,
        link="/app/settings",
    )
    return identity


# ---------------------------------------------------------------------------
# Confirmation by an existing account
# ---------------------------------------------------------------------------


def _ask_to_confirm(
    db: Session,
    ctx: RequestContext,
    attempt: SsoAttempt,
    connection: SsoConnection,
    claims: oidc.Claims,
    user: User,
    email: str,
) -> Finished:
    token = new_token()
    row = db.get(SsoAttempt, attempt.id)
    if row is None:
        raise SsoFailure(SsoError.ATTEMPT_INVALID)
    row.link_hash = hash_token(token)
    row.link_user_id = user.id
    row.link_subject = claims.subject
    row.link_email = email
    row.expires_at = utcnow() + timedelta(minutes=get_settings().sso_attempt_minutes)
    record_event(
        db,
        action="auth.sso_link_requested",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        organization_id=connection.organization_id,
        target_type="sso_connection",
        target_id=connection.id,
    )
    db.commit()
    return Finished(connection, link_token=token)


def pending_link(
    db: Session, token: str, user_id: uuid.UUID, *, lock: bool = False
) -> tuple[SsoAttempt, SsoConnection] | None:
    """The link waiting for this person's confirmation. With ``lock`` it is held until
    the transaction ends (connection first, as everywhere)."""
    attempt = db.scalar(select(SsoAttempt).where(SsoAttempt.link_hash == hash_token(token)))
    if attempt is None or attempt.link_user_id != user_id or attempt.expires_at <= utcnow():
        return None
    try:
        if not lock:
            return attempt, _usable(db.get(SsoConnection, attempt.connection_id), attempt)
        connection = _locked(db, attempt)
    except SsoFailure:
        return None
    attempt = db.scalar(
        select(SsoAttempt)
        .where(SsoAttempt.id == attempt.id, SsoAttempt.link_hash.is_not(None))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return (attempt, connection) if attempt is not None else None


def confirm_link(db: Session, attempt: SsoAttempt, connection: SsoConnection, user: User) -> None:
    """The person proved the account with password and authenticator (the caller's
    session) and the company account at the provider (the attempt)."""
    assert attempt.link_subject is not None and attempt.link_email is not None
    _eligible(db, user, connection.organization_id)
    if email_domain(attempt.link_email) not in proven_domains(db, connection):
        raise SsoFailure(SsoError.EMAIL_DOMAIN)
    taken = db.scalar(
        select(SsoIdentity.user_id).where(
            SsoIdentity.organization_id == connection.organization_id,
            SsoIdentity.issuer == connection.issuer,
            SsoIdentity.subject == attempt.link_subject,
            SsoIdentity.removed_at.is_(None),
        )
    )
    if taken is not None and taken != user.id:
        raise SsoFailure(SsoError.ACCOUNT_REFUSED, "linked to another account")
    if taken is None:
        _add_identity(
            db, connection, user, attempt.link_subject, attempt.link_email, LinkMethod.CONFIRMED
        )
    attempt.link_hash = None


def dismiss_link(db: Session, token: str, user_id: uuid.UUID) -> None:
    db.execute(
        update(SsoAttempt)
        .where(SsoAttempt.link_hash == hash_token(token), SsoAttempt.link_user_id == user_id)
        .values(link_hash=None)
    )


# ---------------------------------------------------------------------------
# Signals to the administrators
# ---------------------------------------------------------------------------


def count_failure(db: Session, connection: SsoConnection) -> None:
    """One notice a day when a connection fails repeatedly (the caller commits)."""
    if connection.status != ConnectionStatus.ACTIVE:
        return
    failures = get_rate_limiter().incr(f"sso_fail:{connection.id}", 3600)
    if failures != FAILURE_ALERT_THRESHOLD:
        return
    notifications.notify(
        db,
        managers(db, connection.organization_id),
        NotificationKind.SSO_FAILURES,
        dedupe_key=f"sso_failures:{connection.id}:{date.today().isoformat()}",
        params={"name": connection.display_name, "count": failures},
        organization_id=connection.organization_id,
        link=link(connection.organization_id),
    )


def note_recovery_sign_in(db: Session, user: User, ctx: RequestContext) -> None:
    """A complete password sign-in of an administrator whose organisation requires SSO:
    allowed (the provider may be down), recorded, and told to the other administrators."""
    for m in user.memberships:
        org = m.organization
        if not (m.is_active and org.is_active and org.sso_required):
            continue
        if not has_permission(m.role, Permission.SSO_MANAGE):
            continue
        record_event(
            db,
            action="auth.sso_recovery_sign_in",
            outcome="success",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
            organization_id=org.id,
        )
        notifications.notify(
            db,
            managers(db, org.id),
            NotificationKind.SSO_RECOVERY_USED,
            dedupe_key=f"sso_recovery:{org.id}:{user.id}:{date.today().isoformat()}",
            params={"person": user.full_name, "organization": org.name},
            organization_id=org.id,
            link=link(org.id),
            actor_id=user.id,
        )
