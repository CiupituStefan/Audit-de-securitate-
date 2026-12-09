"""Authentication: password login, TOTP MFA, sessions, password change."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Response, status
from sqlalchemy import select

from app.api.deps import DB, Auth, AuthPartial, Ctx, CurrentAuth
from app.core import crypto, mfa
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.rate_limit import get_rate_limiter
from app.core.security import hash_password, hash_token, needs_rehash, verify_password
from app.db.base import utcnow
from app.models import MfaRecoveryCode, User
from app.schemas.auth import (
    AuthStatus,
    LoginRequest,
    MembershipOut,
    MfaCodeRequest,
    MfaEnrollmentConfirmed,
    MfaEnrollmentStart,
    PasswordChangeRequest,
    SessionOut,
    UserOut,
)
from app.services.audit import record_event
from app.services.notifications import notify_mfa_enabled
from app.services.sessions import IssuedSession, issue_session, revoke_all_sessions, rotate_session
from app.services.users import get_user_by_email, normalize_email, requires_mfa

router = APIRouter(prefix="/auth", tags=["auth"])


def user_out(user: User) -> UserOut:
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
            for m in user.memberships
            if m.organization.is_active
        ],
    )


def _status_for(user: User, mfa_verified: bool) -> AuthStatus:
    if mfa_verified or not requires_mfa(user):
        return "authenticated"
    return "mfa_required" if user.mfa_enabled else "mfa_enrollment_required"


def _set_cookies(response: Response, issued: IssuedSession) -> None:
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


def _session_out(user: User, issued_or_auth: IssuedSession | Auth) -> SessionOut:
    if isinstance(issued_or_auth, IssuedSession):
        session, csrf = issued_or_auth.session, issued_or_auth.csrf_token
    else:
        session, csrf = issued_or_auth.session, None
    return SessionOut(
        status=_status_for(user, session.mfa_verified),
        user=user_out(user),
        csrf_token=csrf,
        expires_at=session.expires_at,
    )


@router.post("/login", response_model=SessionOut)
def login(body: LoginRequest, response: Response, db: DB, ctx: Ctx) -> SessionOut:
    settings = get_settings()
    email = normalize_email(str(body.email))
    limiter = get_rate_limiter()
    ip_ok = limiter.hit(f"login:ip:{ctx.ip_address}", settings.login_rate_limit_per_minute, 60)
    email_ok = limiter.hit(f"login:email:{email}", settings.login_rate_limit_per_minute, 60)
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

    user = get_user_by_email(db, email)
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
        raise AppError("auth.account_locked", status.HTTP_423_LOCKED)

    if user is None or not verify_password(body.password, user.password_hash):
        if user is not None:
            user.failed_login_count += 1
            if user.failed_login_count >= settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                user.failed_login_count = 0
                record_event(
                    db,
                    action="auth.account_locked",
                    outcome="success",
                    ctx=ctx,
                    actor_user_id=user.id,
                    actor_email=email,
                )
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
    out = _session_out(user, issued)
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
    _set_cookies(response, issued)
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
def current_session(auth: AuthPartial) -> SessionOut:
    return _session_out(auth.user, auth)


def _consume_recovery_code(db: DB, user: User, code: str) -> bool:
    normalized = mfa.normalize_recovery_code(code)
    record = db.scalar(
        select(MfaRecoveryCode).where(
            MfaRecoveryCode.user_id == user.id,
            MfaRecoveryCode.code_hash == hash_token(normalized),
            MfaRecoveryCode.used_at.is_(None),
        )
    )
    if record is None:
        return False
    record.used_at = utcnow()
    return True


def _mfa_rate_limit(db: DB, auth: Auth, ctx: Ctx) -> None:
    if not get_rate_limiter().hit(f"mfa:{auth.user.id}", 5, 60):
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


@router.post("/mfa/verify", response_model=SessionOut)
def mfa_verify(
    body: MfaCodeRequest, auth: AuthPartial, response: Response, db: DB, ctx: Ctx
) -> SessionOut:
    user = auth.user
    if not user.mfa_enabled or not user.mfa_secret_encrypted:
        raise AppError("auth.mfa_enrollment_required", status.HTTP_400_BAD_REQUEST)
    _mfa_rate_limit(db, auth, ctx)
    step = mfa.verify_totp(
        crypto.decrypt(user.mfa_secret_encrypted), body.code, user.mfa_last_used_step
    )
    method = "totp"
    if step is not None:
        user.mfa_last_used_step = step
    elif _consume_recovery_code(db, user, body.code):
        method = "recovery_code"
    else:
        record_event(
            db,
            action="auth.mfa_verify",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
            commit=True,
        )
        raise AppError("auth.mfa_invalid_code", status.HTTP_401_UNAUTHORIZED)
    issued = rotate_session(db, auth.session, ctx, mfa_verified=True)
    record_event(
        db,
        action="auth.mfa_verify",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"method": method},
    )
    db.commit()
    _set_cookies(response, issued)
    return _session_out(user, issued)


@router.post("/mfa/enroll/start", response_model=MfaEnrollmentStart)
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


@router.post("/mfa/enroll/confirm", response_model=MfaEnrollmentConfirmed)
def mfa_enroll_confirm(
    body: MfaCodeRequest, auth: AuthPartial, response: Response, db: DB, ctx: Ctx
) -> MfaEnrollmentConfirmed:
    user = auth.user
    if user.mfa_enabled:
        raise AppError("auth.mfa_already_enabled", status.HTTP_409_CONFLICT)
    if not user.mfa_pending_secret_encrypted:
        raise AppError("auth.mfa_not_started", status.HTTP_400_BAD_REQUEST)
    _mfa_rate_limit(db, auth, ctx)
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
    user.mfa_secret_encrypted = user.mfa_pending_secret_encrypted
    user.mfa_pending_secret_encrypted = None
    user.mfa_enabled = True
    user.mfa_last_used_step = step
    codes = mfa.generate_recovery_codes()
    db.query(MfaRecoveryCode).filter(MfaRecoveryCode.user_id == user.id).delete()
    db.add_all(
        MfaRecoveryCode(user_id=user.id, code_hash=hash_token(mfa.normalize_recovery_code(c)))
        for c in codes
    )
    issued = rotate_session(db, auth.session, ctx, mfa_verified=True)
    record_event(
        db,
        action="auth.mfa_enabled",
        outcome="success",
        ctx=ctx,
        actor_user_id=user.id,
        actor_email=user.email,
    )
    db.commit()
    _set_cookies(response, issued)
    notify_mfa_enabled(user)
    return MfaEnrollmentConfirmed(recovery_codes=codes)


@router.post("/password/change", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    body: PasswordChangeRequest, auth: CurrentAuth, response: Response, db: DB, ctx: Ctx
) -> Response:
    user = auth.user
    if not verify_password(body.current_password, user.password_hash):
        record_event(
            db,
            action="auth.password_change",
            outcome="failure",
            ctx=ctx,
            actor_user_id=user.id,
            actor_email=user.email,
            commit=True,
        )
        raise AppError("auth.current_password_invalid", status.HTTP_400_BAD_REQUEST)
    user.password_hash = hash_password(body.new_password)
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
    response.status_code = status.HTTP_204_NO_CONTENT
    return response
