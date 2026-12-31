"""FastAPI dependencies: authentication, MFA gating, CSRF, RBAC and tenant isolation."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.accounts import MfaMethod
from app.core.config import get_settings
from app.core.context import RequestContext, request_context
from app.core.errors import AppError, not_found
from app.core.rbac import Permission, Role, has_permission
from app.core.security import constant_time_equals, hash_token
from app.core.sso import AuthMethod
from app.db.session import get_db
from app.models import Membership, Organization, User, UserSession
from app.services.audit import record_event
from app.services.sessions import load_active_session, visible_memberships
from app.services.users import requires_mfa

DB = Annotated[Session, Depends(get_db)]
Ctx = Annotated[RequestContext, Depends(request_context)]

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass
class Auth:
    session: UserSession
    user: User

    @property
    def memberships(self) -> list[Membership]:
        """What this session may open. **Every** access rule reads this list, never
        ``user.memberships``: an SSO session opens one organisation only (Sprint 13)."""
        return visible_memberships(self.user, self.session)

    @property
    def limited(self) -> bool:
        """The session does not open all the person's organisations."""
        return len(self.memberships) < len(self.user.memberships)

    @property
    def mfa_satisfied(self) -> bool:
        return self.session.mfa_verified or not requires_mfa(self.user)

    @property
    def key_missing(self) -> bool:
        """Administrators need a key here (``platform_admin_key_required``) and this session
        began without one."""
        return (
            get_settings().platform_admin_key_required
            and self.user.is_platform_admin
            and self.session.mfa_method not in (MfaMethod.KEY, MfaMethod.PASSKEY)
        )


# What stays open to an administrator who has yet to add a key: their own account.
_OWN_ACCOUNT = ("/auth/", "/users/me", "/notifications")


def _check_csrf(request: Request, session: UserSession) -> None:
    if request.method not in UNSAFE_METHODS:
        return
    settings = get_settings()
    header = request.headers.get("x-csrf-token", "")
    cookie = request.cookies.get(settings.csrf_cookie_name, "")
    if not header or not cookie or not constant_time_equals(header, cookie):
        raise AppError("auth.csrf_failed", status.HTTP_403_FORBIDDEN)
    if not constant_time_equals(hash_token(header), session.csrf_token_hash):
        raise AppError("auth.csrf_failed", status.HTTP_403_FORBIDDEN)


def get_auth_partial(request: Request, db: DB) -> Auth:
    """Authenticated session, possibly still awaiting MFA. Only for /auth endpoints."""
    token = request.cookies.get(get_settings().session_cookie_name)
    if not token:
        raise AppError("auth.not_authenticated", status.HTTP_401_UNAUTHORIZED)
    session = load_active_session(db, token)
    if session is None:
        raise AppError("auth.session_expired", status.HTTP_401_UNAUTHORIZED)
    user = db.scalar(
        select(User)
        .where(User.id == session.user_id)
        .options(selectinload(User.memberships).selectinload(Membership.organization))
    )
    if user is None or not user.is_active:
        raise AppError("auth.account_disabled", status.HTTP_401_UNAUTHORIZED)
    if session.auth_method == AuthMethod.SSO and user.is_platform_admin:
        # A customer's identity provider never opens the platform administration.
        raise AppError("auth.session_expired", status.HTTP_401_UNAUTHORIZED)
    _check_csrf(request, session)
    return Auth(session=session, user=user)


AuthPartial = Annotated[Auth, Depends(get_auth_partial)]


def get_auth(auth: AuthPartial, request: Request) -> Auth:
    """Fully authenticated session (MFA completed when required)."""
    if not auth.mfa_satisfied:
        code = "auth.mfa_required" if auth.user.mfa_enabled else "auth.mfa_enrollment_required"
        raise AppError(code, status.HTTP_403_FORBIDDEN)
    if auth.key_missing and not request.url.path.removeprefix(get_settings().api_prefix).startswith(
        _OWN_ACCOUNT
    ):
        raise AppError("auth.key_required", status.HTTP_403_FORBIDDEN)
    return auth


CurrentAuth = Annotated[Auth, Depends(get_auth)]


def require_platform_admin(auth: CurrentAuth, db: DB, ctx: Ctx) -> Auth:
    if not auth.user.is_platform_admin:
        record_event(
            db,
            action="authz.denied",
            outcome="denied",
            ctx=ctx,
            actor_user_id=auth.user.id,
            actor_email=auth.user.email,
            details={"required": "platform_admin"},
            commit=True,
        )
        raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)
    return auth


PlatformAdmin = Annotated[Auth, Depends(require_platform_admin)]


@dataclass
class TenantContext:
    """Resolved tenant for an organisation-scoped request.

    Every query for tenant-owned data MUST filter on ``organization.id``.
    """

    auth: Auth
    organization: Organization
    role: Role | None  # None => platform admin without membership

    def can(self, permission: Permission) -> bool:
        if self.auth.user.is_platform_admin:
            return True
        return self.role is not None and has_permission(self.role, permission)


def get_tenant(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> TenantContext:
    membership = next(
        (m for m in auth.memberships if m.organization_id == org_id and m.is_active), None
    )
    if membership is not None and membership.organization.is_active:
        return TenantContext(auth, membership.organization, membership.role)
    if auth.user.is_platform_admin:
        org = db.get(Organization, org_id)
        if org is not None:
            return TenantContext(auth, org, None)
    # 404 rather than 403: do not reveal whether another tenant exists.
    raise not_found()


Tenant = Annotated[TenantContext, Depends(get_tenant)]


def require_permission(permission: Permission) -> Callable[..., TenantContext]:
    def _dep(tenant: Tenant, db: DB, ctx: Ctx) -> TenantContext:
        if not tenant.can(permission):
            record_event(
                db,
                action="authz.denied",
                outcome="denied",
                ctx=ctx,
                actor_user_id=tenant.auth.user.id,
                actor_email=tenant.auth.user.email,
                organization_id=tenant.organization.id,
                details={"permission": permission.value},
                commit=True,
            )
            raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)
        return tenant

    return _dep
