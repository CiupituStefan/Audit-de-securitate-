"""Authentication: password login, TOTP MFA, sessions, password change, password reset
and invitation acceptance (Sprint 03)."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Response, status

from app.api.deps import DB, Auth, AuthPartial, Ctx, CurrentAuth
from app.api.ratelimit import Limit, SensitiveLimit, SensitivePartialLimit, enforce
from app.core import crypto, mfa
from app.core.accounts import MfaMethod
from app.core.audit_domain import TokenPurpose
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.rate_limit import get_rate_limiter
from app.core.security import hash_password, hash_token, needs_rehash, verify_password
from app.core.sso import AuthMethod
from app.db.base import utcnow
from app.models import Membership, User
from app.schemas.auth import (
    AuthStatus,
    LoginRequest,
    MembershipOut,
    MfaCodeRequest,
    MfaEnrollmentConfirmed,
    MfaEnrollmentStart,
    MfaReplaceRequest,
    PasswordChangeRequest,
    PasswordForgotRequest,
    SessionOut,
    SsoOrganization,
    TokenPasswordRequest,
    UserOut,
)
from app.schemas.people import RecoveringIn
from app.services import (
    account_protection,
    account_tokens,
    email_change,
    recovery_codes,
    stepup,
    user_keys,
)
from app.services.audit import record_event
from app.services.notifications import notify_account, notify_mfa_changed, notify_mfa_enabled
from app.services.sessions import (
    IssuedSession,
    issue_session,
    revoke_all_sessions,
    rotate_session,
    visible_memberships,
)
from app.services.sso.flow import note_recovery_sign_in
from app.services.users import get_user_by_email, lock_user, normalize_email, requires_mfa

router = APIRouter(prefix="/auth", tags=["auth"])


def user_out(user: User, memberships: list[Membership]) -> UserOut:
    """``memberships``: what the session opens (``Auth.memberships``), never all."""
    return UserOut(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        locale=user.locale,
        is_platform_admin=user.is_platform_admin,
        mfa_enabled=user.mfa_enabled,
        created_at=user.created_at,
        memberships=[
            MembershipOut(
                organization_id=m.organization_id,
                organization_name=m.organization.name,
                organization_kind=m.organization.kind,
                role=m.role,
            )
            for m in memberships
            if m.is_active and m.organization.is_active
        ],
        has_password=user.password_hash is not None,
    )


def _status_for(user: User, mfa_verified: bool) -> AuthStatus:
    if mfa_verified or not requires_mfa(user):
        return "authenticated"
    return "mfa_required" if user.mfa_enabled else "mfa_enrollment_required"


def set_session_cookies(response: Response, issued: IssuedSession) -> None:
    s = get_settings()
    max_age = int(timedelta(hours=s.session_absolute_timeout_hours).total_seconds())
    common = {
        "secure": s.cookie_secure,
        "samesite": "lax",
        "path": "/",
        "domain": s.cookie_domain,
        "max_age": max_age,
    }
    response.set_cookie(s.session_cookie_name, issued.token, httponly=True, **common)  # type: ignore[arg-type]
    # Readable by the frontend so it can echo it in X-CSRF-Token (double submit).
    response.set_cookie(s.csrf_cookie_name, issued.csrf_token, httponly=False, **common)  # type: ignore[arg-type]


def _clear_cookies(response: Response) -> None:
    s = get_settings()
    for name in (s.session_cookie_name, s.csrf_cookie_name):
        response.delete_cookie(name, path="/", domain=s.cookie_domain)


def session_out(db: DB, user: User, issued_or_auth: IssuedSession | Auth) -> SessionOut:
    if isinstance(issued_or_auth, IssuedSession):
        session, csrf = issued_or_auth.session, issued_or_auth.csrf_token
    else:
        session, csrf = issued_or_auth.session, None
    sso = session.auth_method == AuthMethod.SSO
    memberships = visible_memberships(user, session)
    # SSO: the organisation it opens, and nothing about the person's others.
    # Password: the ones it leaves closed.
    named = memberships if sso else [m for m in user.memberships if m not in memberships]
    organizations = [
        SsoOrganization(organization_id=m.organization_id, organization_name=m.organization.name)
        for m in named
        if m.is_active and m.organization.is_active
    ]
    return SessionOut(
        status=_status_for(user, session.mfa_verified),
        user=user_out(user, memberships),
        csrf_token=csrf,
        expires_at=session.expires_at,
        auth_method=session.auth_method,
        sso_organization=next(iter(organizations), None) if sso else None,
        sso_required=[] if sso else organizations,
        has_keys=user_keys.count(db, user.id) > 0,
        codes_off=user.codes_off_at is not None,
        key_required=session.mfa_verified and Auth(session=session, user=user).key_missing,
    )


@router.post("/login", response_model=SessionOut)
def login(body: LoginRequest, response: Response, db: DB, ctx: Ctx) -> SessionOut:
    settings = get_settings()
    email = normalize_email(str(body.email))
    limiter = get_rate_limiter()
    user = get_user_by_email(db, email)
    # R42: a source where this user already signed in completely has its own budget, so
    # flooding the address from elsewhere does not throttle the owner.
    known = user is not None and account_protection.is_known_source(user.id, ctx.ip_address)
    # Per IP (shared office NAT tolerated) and per address (distributed guessing of one
    # account from many IPs), Sprint 06.4 / R35.
    ip_ok = limiter.hit(f"login:ip:{ctx.ip_address}", settings.login_ip_rate_limit_per_minute, 60)
    email_key = f"login:email:{email}"
    if known:
        email_key += f":known:{account_protection.source_of(ctx.ip_address)}"
    email_ok = limiter.hit(email_key, settings.login_rate_limit_per_minute, 60)
    if not (ip_ok and email_ok):
        record_event(
            db,
            action="auth.login",
            outcome="denied",
            ctx=ctx,
            actor_email=email,
            details={"reason": "rate_limited"},
            commit=True,
        )
        raise AppError(
            "rate_limit.exceeded", status.HTTP_429_TOO_MANY_REQUESTS, headers={"Retry-After": "60"}
        )

    now = utcnow()
    if user is not None and user.locked_until and user.locked_until > now:
        verify_password(body.password, None)  # equalise timing
        record_event(
            db,
            action="auth.login",
            outcome="denied",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=email,
            details={"reason": "locked"},
            commit=True,
        )
        # Same answer as a wrong password: a lockout must not reveal that the account
        # exists (R35). The owner learns about it from the security e-mail.
        raise AppError("auth.invalid_credentials", status.HTTP_401_UNAUTHORIZED)

    # R42: a blocked source, or an unknown source while the account is under a
    # distributed attack, is refused before the password is checked (the attacker gets
    # no more guesses), with the same answer as a wrong password.
    refusal = None
    if user is not None:
        if account_protection.source_blocked(user.id, ctx.ip_address):
            refusal = "source_locked"
        elif not known and account_protection.under_attack(user.id):
            refusal = "attack_mode_unknown_source"
    if user is not None and refusal is not None:
        verify_password(body.password, None)  # equalise timing
        if refusal == "attack_mode_unknown_source":
            account_protection.register_login_failure(db, user, ctx, known_source=False)
        record_event(
            db,
            action="auth.login",
            outcome="denied",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=email,
            details={"reason": refusal},
            commit=True,
        )
        raise AppError("auth.invalid_credentials", status.HTTP_401_UNAUTHORIZED)

    # Always hash once, also for an unknown address (no timing difference).
    password_ok = verify_password(body.password, user.password_hash if user else None)
    if user is None or not password_ok:
        if user is not None:
            user.failed_login_count += 1
            account_protection.register_login_failure(db, user, ctx, known_source=known)
        record_event(
            db,
            action="auth.login",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id if user else None,
            actor_email=email,
            details={"reason": "invalid_credentials"},
            commit=True,
        )
        raise AppError("auth.invalid_credentials", status.HTTP_401_UNAUTHORIZED)

    if not user.is_active:
        record_event(
            db,
            action="auth.login",
            outcome="denied",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=email,
            details={"reason": "disabled"},
            commit=True,
        )
        raise AppError("auth.account_disabled", status.HTTP_403_FORBIDDEN)

    if user.password_hash and needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now

    issued = issue_session(db, user, ctx, mfa_verified=False)
    out = session_out(db, user, issued)
    record_event(
        db,
        action="auth.login",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=email,
        details={"next": out.status},
    )
    db.commit()
    set_session_cookies(response, issued)
    return out


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(auth: AuthPartial, response: Response, db: DB, ctx: Ctx) -> Response:
    auth.session.revoked_at = utcnow()
    record_event(
        db,
        action="auth.logout",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
    )
    db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    _clear_cookies(response)
    return response


@router.get("/session", response_model=SessionOut)
def current_session(auth: AuthPartial, db: DB) -> SessionOut:
    return session_out(db, auth.user, auth)


def mfa_rate_limit(db: DB, auth: Auth, ctx: Ctx) -> None:
    s = get_settings()
    limiter = get_rate_limiter()
    user_ok = limiter.hit(f"mfa:{auth.user.id}", s.mfa_rate_limit_per_minute, 60)
    ip_ok = limiter.hit(f"mfa:ip:{ctx.ip_address}", s.mfa_ip_rate_limit_per_minute, 60)
    if not (user_ok and ip_ok):
        record_event(
            db,
            action="auth.mfa_verify",
            outcome="denied",
            ctx=ctx,
            actor_user_id=auth.user.id,
            details={"reason": "rate_limited"},
            commit=True,
        )
        raise AppError(
            "rate_limit.exceeded", status.HTTP_429_TOO_MANY_REQUESTS, headers={"Retry-After": "60"}
        )


def second_proof_given(
    db: DB, auth: Auth, user: User, ctx: Ctx, method: MfaMethod
) -> IssuedSession:
    """The sign-in is complete."""
    issued = rotate_session(db, auth.session, ctx, mfa_method=method)
    account_protection.remember_source(user.id, ctx.ip_address)  # R42: known source
    if issued.session.auth_method == AuthMethod.PASSWORD:
        note_recovery_sign_in(db, user, ctx)
    record_event(
        db,
        action="auth.mfa_verify",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"method": method},
    )
    return issued


@router.post("/mfa/verify", response_model=SessionOut)
def mfa_verify(
    body: MfaCodeRequest, auth: AuthPartial, response: Response, db: DB, ctx: Ctx
) -> SessionOut:
    if not auth.user.mfa_enabled or not auth.user.mfa_secret_encrypted:
        raise AppError("auth.mfa_enrollment_required", status.HTTP_400_BAD_REQUEST)
    mfa_rate_limit(db, auth, ctx)
    # Held: of two sign-ins with one code at the same moment, the second is refused.
    user = lock_user(db, auth.user.id)
    if not user.mfa_enabled or not user.mfa_secret_encrypted:  # reset meanwhile
        raise AppError("auth.mfa_enrollment_required", status.HTTP_400_BAD_REQUEST)
    # With codes turned off only a recovery code is looked at (Sprint 22).
    step = (
        mfa.verify_totp(
            crypto.decrypt(user.mfa_secret_encrypted), body.code, user.mfa_last_used_step
        )
        if user.codes_off_at is None
        else None
    )
    method = MfaMethod.TOTP
    if step is not None:
        user.mfa_last_used_step = step
    elif recovery_codes.consume(db, user.id, body.code):
        method = MfaMethod.RECOVERY_CODE
    else:
        record_event(
            db,
            action="auth.mfa_verify",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
        )
        # Wrong codes per hour are capped: the cap revokes every session (this one too)
        # and locks the account with the progressive backoff (R35).
        account_protection.register_mfa_failure(db, user, ctx)
        db.commit()
        off = user.codes_off_at is not None
        raise AppError(
            "auth.codes_off" if off else "auth.mfa_invalid_code", status.HTTP_401_UNAUTHORIZED
        )
    issued = second_proof_given(db, auth, user, ctx, method)
    codes_left = recovery_codes.warn_if_few(db, user) if method == MfaMethod.RECOVERY_CODE else None
    db.commit()
    if codes_left is not None:
        notify_account(user, "recovery_code_used", left=codes_left)
    set_session_cookies(response, issued)
    return session_out(db, user, issued)


@router.post(
    "/mfa/enroll/start", response_model=MfaEnrollmentStart, dependencies=[SensitivePartialLimit]
)
def mfa_enroll_start(auth: AuthPartial, db: DB, ctx: Ctx) -> MfaEnrollmentStart:
    user = auth.user
    if user.mfa_enabled:
        raise AppError("auth.mfa_already_enabled", status.HTTP_409_CONFLICT)
    secret = mfa.generate_secret()
    user.mfa_pending_secret_encrypted = crypto.encrypt(secret)
    record_event(
        db,
        action="auth.mfa_enroll_start",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
    )
    db.commit()
    return MfaEnrollmentStart(secret=secret, otpauth_uri=mfa.provisioning_uri(secret, user.email))


@router.post(
    "/mfa/enroll/confirm",
    response_model=MfaEnrollmentConfirmed,
    dependencies=[SensitivePartialLimit],
)
def mfa_enroll_confirm(
    body: MfaCodeRequest, auth: AuthPartial, response: Response, db: DB, ctx: Ctx
) -> MfaEnrollmentConfirmed:
    user = auth.user
    # Sprint 06.3: confirming a replacement authenticator (``/mfa/replace``) needs a
    # session that already passed MFA (with the old device or a recovery code).
    replacing = user.mfa_enabled
    if replacing and not auth.session.mfa_verified:
        raise AppError("auth.mfa_already_enabled", status.HTTP_409_CONFLICT)
    if not user.mfa_pending_secret_encrypted:
        raise AppError("auth.mfa_not_started", status.HTTP_400_BAD_REQUEST)
    mfa_rate_limit(db, auth, ctx)
    secret = crypto.decrypt(user.mfa_pending_secret_encrypted)
    step = mfa.verify_totp(secret, body.code, None)
    if step is None:
        record_event(
            db,
            action="auth.mfa_enroll_confirm",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
            commit=True,
        )
        raise AppError("auth.mfa_invalid_code", status.HTTP_401_UNAUTHORIZED)
    user.mfa_secret_encrypted = crypto.refresh(user.mfa_pending_secret_encrypted)
    user.mfa_pending_secret_encrypted = None
    user.mfa_enabled = True
    user.mfa_last_used_step = step
    codes = recovery_codes.renew(db, user.id)
    issued = rotate_session(db, auth.session, ctx, mfa_method=MfaMethod.TOTP)
    account_protection.remember_source(user.id, ctx.ip_address)  # R42: known source
    revoked = 0
    if replacing:
        _end_address_change(db, ctx, user, "authenticator_replaced")  # R135
        revoked = revoke_all_sessions(db, user.id, except_id=issued.session.id)
    elif issued.session.auth_method == AuthMethod.PASSWORD:
        note_recovery_sign_in(db, user, ctx)
    record_event(
        db,
        action="auth.mfa_replaced" if replacing else "auth.mfa_enabled",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"other_sessions_revoked": revoked} if replacing else None,
    )
    db.commit()
    set_session_cookies(response, issued)
    if replacing:
        notify_mfa_changed(user, "mfa_replaced")
    else:
        notify_mfa_enabled(user)
    return MfaEnrollmentConfirmed(recovery_codes=codes)


@router.post("/mfa/replace", response_model=MfaEnrollmentStart, dependencies=[SensitiveLimit])
def mfa_replace_start(
    body: MfaReplaceRequest, auth: CurrentAuth, db: DB, ctx: Ctx
) -> MfaEnrollmentStart:
    """Sprint 06.3: replace a lost or changed authenticator. The person proves again who
    they are: the password, if there is one, and a code of the authenticator in use. Who
    lost the device signs in with a recovery code, and that counts instead for a short
    while (Sprint 22, R132, R134). The current authenticator stays in force until the new
    one is confirmed with ``/mfa/enroll/confirm``: there is no moment without MFA."""
    stepup.confirm_identity(
        db,
        auth,
        ctx,
        RecoveringIn(password=body.current_password, code=body.code, key=body.key),
        action="person.mfa_replace",
    )
    user = auth.user
    secret = mfa.generate_secret()
    user.mfa_pending_secret_encrypted = crypto.encrypt(secret)
    record_event(
        db,
        action="auth.mfa_replace_start",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
    )
    db.commit()
    return MfaEnrollmentStart(secret=secret, otpauth_uri=mfa.provisioning_uri(secret, user.email))


def _end_address_change(db: DB, ctx: Ctx, user: User, reason: str) -> None:
    """Sprint 21: no link sent before a new password works, that one included. Nor before a
    new authenticator (Sprint 22, R135)."""
    if email_change.end_waiting(db, user.id):
        record_event(
            db,
            action="user.email_change_withdraw",
            outcome="success",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
            target_type="user",
            target_id=user.id,
            details={"reason": reason},
        )


@router.post(
    "/password/change", status_code=status.HTTP_204_NO_CONTENT, dependencies=[SensitiveLimit]
)
def change_password(
    body: PasswordChangeRequest, auth: CurrentAuth, response: Response, db: DB, ctx: Ctx
) -> Response:
    account_tokens.hold_unused(db, auth.user.id)
    user = lock_user(db, auth.user.id)
    stepup.still_open(db, auth)
    if not verify_password(body.current_password, user.password_hash):
        record_event(
            db,
            action="auth.password_change",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
        )
        stepup.wrong_password(db, user, ctx)
        stepup.refuse(db, auth, user, ctx, "auth.current_password_invalid")
    auth.session.wrong_answers = 0
    user.password_hash = hash_password(body.new_password)
    account_tokens.void_unused(db, user.id)
    _end_address_change(db, ctx, user, "password_changed")
    revoked = revoke_all_sessions(db, user.id, except_id=auth.session.id)
    record_event(
        db,
        action="auth.password_change",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"other_sessions_revoked": revoked},
    )
    db.commit()
    notify_account(user, "password_changed")
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


# ---------------------------------------------------------------------------
# Account recovery and invitations (Sprint 03)
# ---------------------------------------------------------------------------


@router.post("/password/forgot", status_code=status.HTTP_202_ACCEPTED)
def forgot_password(body: PasswordForgotRequest, db: DB, ctx: Ctx) -> Response:
    """Always answers 202 with no body, so account existence is never revealed."""
    email = normalize_email(str(body.email))
    enforce(Limit.RECOVERY, db, ctx, subject=f"email:{email}")
    user = get_user_by_email(db, email)
    if user is not None and user.is_active:
        token = account_tokens.issue(db, user, TokenPurpose.PASSWORD_RESET)
        record_event(
            db,
            action="auth.password_reset_request",
            outcome="success",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
        )
        db.commit()
        account_tokens.send_password_reset(user, token)
    else:
        record_event(
            db,
            action="auth.password_reset_request",
            outcome="failure",
            ctx=ctx,
            actor_email=email,
            details={"reason": "unknown_or_inactive"},
            commit=True,
        )
    return Response(status_code=status.HTTP_202_ACCEPTED)


def _set_password_with_token(
    body: TokenPasswordRequest, db: DB, ctx: Ctx, purpose: TokenPurpose, action: str
) -> None:
    # Per token as well as per IP: repeated use of one (leaked) link is capped even when
    # it comes from many addresses (R35).
    enforce(Limit.RECOVERY, db, ctx, subject=f"token:{hash_token(body.token)[:24]}")
    row = account_tokens.consume(db, body.token, purpose)
    user = db.get(User, row.user_id) if row is not None else None
    if row is None or user is None or not user.is_active:
        record_event(
            db,
            action=action,
            outcome="failure",
            ctx=ctx,
            details={"reason": "invalid_token"},
            commit=True,
        )
        raise AppError("auth.token_invalid", status.HTTP_400_BAD_REQUEST)
    # Somebody who accepts an invitation chooses their first password: nothing to tell them.
    first = purpose == TokenPurpose.INVITATION and user.last_login_at is None
    user = lock_user(db, user.id)
    user.password_hash = hash_password(body.new_password)
    account_tokens.void_unused(db, user.id)
    _end_address_change(db, ctx, user, "password_changed")
    user.failed_login_count = 0
    user.locked_until = None
    revoked = revoke_all_sessions(db, user.id)
    # R42: the e-mail link proves the owner: this network becomes a known source (the
    # recovery path during attack mode). MFA is still required at the next sign-in.
    account_protection.remember_source(user.id, ctx.ip_address)
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        organization_id=row.organization_id,
        details={"sessions_revoked": revoked},
    )
    db.commit()
    if not first:
        notify_account(user, "password_reset_done")


@router.post("/password/reset", status_code=status.HTTP_204_NO_CONTENT)
def reset_password(body: TokenPasswordRequest, db: DB, ctx: Ctx) -> Response:
    """Set a new password with a reset token. MFA is still required at the next login."""
    _set_password_with_token(body, db, ctx, TokenPurpose.PASSWORD_RESET, "auth.password_reset")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/invitations/accept", status_code=status.HTTP_204_NO_CONTENT)
def accept_invitation(body: TokenPasswordRequest, db: DB, ctx: Ctx) -> Response:
    _set_password_with_token(body, db, ctx, TokenPurpose.INVITATION, "auth.invitation_accept")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
