"""Single sign-on with OpenID Connect, per organisation (Sprint 13).

``/auth/sso``: sign-in (public), and the one-time confirmation of an existing account.
``/organizations/{org_id}/sso``: settings, for the organisation's administrators only (a
platform administrator without a membership has no say). Non-members get 404.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app.api.deps import DB, Ctx, CurrentAuth, Tenant, TenantContext
from app.api.listing import cap
from app.api.ratelimit import SensitiveLimit, WriteLimit
from app.api.routes.auth import set_session_cookies
from app.api.routes.ownership import (
    domains_out,
    new_challenge,
    organization_domain,
    organization_domains,
)
from app.core.audit_domain import DomainVerificationStatus
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.core.i18n import normalize_locale
from app.core.rate_limit import get_rate_limiter
from app.core.rbac import Permission, has_permission
from app.core.sso import AttemptKind, AuthMethod, ConnectionStatus, email_domain
from app.models import (
    Membership,
    Organization,
    SsoAttempt,
    SsoConnection,
    SsoEvent,
    SsoIdentity,
    User,
)
from app.schemas.audits import UserRef
from app.schemas.operations import HistoryOut
from app.schemas.ownership import DomainChallengeCreate, DomainVerificationOut
from app.schemas.sso import (
    ConnectionIn,
    ConnectionOut,
    ConnectionUpdate,
    DomainState,
    LinkedMember,
    PendingLinkOut,
    SsoOverview,
    StartIn,
    StartOut,
    VersionIn,
)
from app.services import audits as svc
from app.services import ownership
from app.services.audit import record_event
from app.services.sso import connections, flow, identities, oidc
from app.services.sso.common import proofs, proven_until
from app.services.sso.outbound import SsoFailure

auth_router = APIRouter(prefix="/auth/sso", tags=["sso"])
router = APIRouter(prefix="/organizations/{org_id}/sso", tags=["sso"], dependencies=[WriteLimit])

BROWSER_COOKIE = "ca_sso"
LINK_COOKIE = "ca_sso_link"
HISTORY_LIMIT = 100
PREVIOUS_LIMIT = 20


# ---------------------------------------------------------------------------
# Sign-in
# ---------------------------------------------------------------------------


def _cookie_path() -> str:
    return f"{get_settings().api_prefix}/auth/sso"


def _set_cookie(response: Response, name: str, value: str) -> None:
    s = get_settings()
    response.set_cookie(
        name,
        value,
        max_age=s.sso_attempt_minutes * 60,
        path=_cookie_path(),
        domain=s.cookie_domain,
        secure=s.cookie_secure,
        httponly=True,
        samesite="lax",  # the provider sends the browser back with a top-level GET
    )


def _drop_cookie(response: Response, name: str) -> None:
    response.delete_cookie(name, path=_cookie_path(), domain=get_settings().cookie_domain)


def _within_budget(ctx: Ctx) -> bool:
    limit = get_settings().login_ip_rate_limit_per_minute
    return get_rate_limiter().hit(f"sso:ip:{ctx.ip_address}", limit, 60)


def _record_failure(
    db: DB, ctx: Ctx, failure: SsoFailure, connection: SsoConnection | None, action: str
) -> None:
    """The reason, for the administrators. Never a token, a code or a secret."""
    db.rollback()
    record_event(
        db,
        action=action,
        outcome="failure",
        ctx=ctx,
        organization_id=connection.organization_id if connection else None,
        target_type="sso_connection" if connection else None,
        target_id=connection.id if connection else None,
        details={"reason": failure.reason.value, "detail": failure.detail},
    )
    if connection is not None and action == "auth.sso_login":
        flow.count_failure(db, connection)
    db.commit()


@auth_router.post("/start", response_model=StartOut)
def start(body: StartIn, response: Response, db: DB, ctx: Ctx) -> StartOut:
    """Where to send the browser. The answer depends on the address's **domain** only,
    never on whether an account exists."""
    if not _within_budget(ctx):
        raise AppError(
            "rate_limit.exceeded", status.HTTP_429_TOO_MANY_REQUESTS, headers={"Retry-After": "60"}
        )
    email = str(body.email)
    connection = flow.connection_for(db, email)
    if connection is None:
        raise AppError("sso.not_available", status.HTTP_404_NOT_FOUND, domain=email_domain(email))
    try:
        started = flow.start(db, connection, AttemptKind.LOGIN, login_hint=email)
    except SsoFailure as failure:
        _record_failure(db, ctx, failure, connection, "auth.sso_login")
        raise AppError("sso.failed", status.HTTP_503_SERVICE_UNAVAILABLE) from None
    _set_cookie(response, BROWSER_COOKIE, f"{started.browser}.{body.locale}")
    return StartOut(authorization_url=started.url)


@auth_router.get("/callback", include_in_schema=False)
def callback(
    request: Request,
    db: DB,
    ctx: Ctx,
    state: Annotated[str, Query(max_length=200)] = "",
    code: Annotated[str | None, Query(max_length=4000)] = None,
    error: Annotated[str | None, Query(max_length=200)] = None,
    iss: Annotated[str | None, Query(max_length=500)] = None,
) -> RedirectResponse:
    """Where the provider sends the browser back. Answers with a redirect to a page of
    the platform; a failure says nothing about its reason."""
    browser, _, wanted = request.cookies.get(BROWSER_COOKIE, "").partition(".")
    locale = normalize_locale(wanted) or "ro"
    target = f"/{locale}/login?sso=failed"
    attempt: SsoAttempt | None = None
    done: flow.Finished | None = None
    if _within_budget(ctx):
        try:
            attempt = flow.take_attempt(db, state, browser)
            done = flow.finish(db, ctx, attempt, code=code, error=error, issuer=iss)
        except SsoFailure as failure:
            connection = db.get(SsoConnection, attempt.connection_id) if attempt else None
            test = attempt is not None and attempt.kind == AttemptKind.TEST
            _record_failure(db, ctx, failure, connection, "sso.test" if test else "auth.sso_login")
            if attempt is not None and test:
                flow.fail_test(db, attempt, failure.reason)
        if attempt is not None and attempt.kind == AttemptKind.TEST:
            org_id = db.scalar(
                select(SsoConnection.organization_id).where(
                    SsoConnection.id == attempt.connection_id
                )
            )
            target = f"/{locale}/app/sso?org={org_id}&test={'ok' if done else 'failed'}"
        elif done is not None:
            target = f"/{locale}/mfa" if done.issued else f"/{locale}/login?sso=confirm"
    response = RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)
    _drop_cookie(response, BROWSER_COOKIE)
    if done is not None and done.issued is not None:
        set_session_cookies(response, done.issued)
    if done is not None and done.link_token is not None:
        _set_cookie(response, LINK_COOKIE, done.link_token)
    return response


@auth_router.get("/link", response_model=PendingLinkOut)
def pending_link(request: Request, auth: CurrentAuth, db: DB) -> PendingLinkOut:
    """The company account waiting to be linked to the signed-in person, if any."""
    token = request.cookies.get(LINK_COOKIE, "")
    found = flow.pending_link(db, token, auth.user.id) if token else None
    if found is None or auth.session.auth_method != AuthMethod.PASSWORD:
        raise not_found()
    attempt, connection = found
    org = db.get(Organization, connection.organization_id)
    return PendingLinkOut(
        organization_name=org.name if org else "",
        connection_name=connection.display_name,
        company_email=attempt.link_email or "",
    )


@auth_router.post("/link", status_code=status.HTTP_204_NO_CONTENT, dependencies=[SensitiveLimit])
def confirm_link(request: Request, auth: CurrentAuth, db: DB, ctx: Ctx) -> Response:
    """Links the company account. The session proves the account (password and
    authenticator), the cookie proves the sign-in at the provider."""
    token = request.cookies.get(LINK_COOKIE, "")
    found = flow.pending_link(db, token, auth.user.id, lock=True) if token else None
    if found is None or auth.session.auth_method != AuthMethod.PASSWORD:
        db.rollback()
        raise AppError("sso.link_expired", status.HTTP_409_CONFLICT)
    attempt, connection = found
    try:
        flow.confirm_link(db, attempt, connection, auth.user)
    except SsoFailure as failure:
        _record_failure(db, ctx, failure, connection, "auth.sso_link")
        raise AppError("sso.link_expired", status.HTTP_409_CONFLICT) from None
    record_event(
        db,
        action="auth.sso_link",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        organization_id=connection.organization_id,
        target_type="sso_connection",
        target_id=connection.id,
    )
    db.commit()
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    _drop_cookie(response, LINK_COOKIE)
    return response


@auth_router.delete("/link", status_code=status.HTTP_204_NO_CONTENT, dependencies=[SensitiveLimit])
def refuse_link(request: Request, auth: CurrentAuth, db: DB) -> Response:
    token = request.cookies.get(LINK_COOKIE, "")
    if token:
        flow.dismiss_link(db, token, auth.user.id)
        db.commit()
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    _drop_cookie(response, LINK_COOKIE)
    return response


# ---------------------------------------------------------------------------
# Settings of an organisation
# ---------------------------------------------------------------------------


def _guard(permission: Permission) -> Any:
    def dep(tenant: Tenant, db: DB, ctx: Ctx) -> TenantContext:
        if tenant.role is None or not has_permission(tenant.role, permission):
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

    return dep


Manage = Annotated[TenantContext, Depends(_guard(Permission.SSO_MANAGE))]
Approve = Annotated[TenantContext, Depends(_guard(Permission.SSO_APPROVE))]


def _log(
    db: DB,
    tenant: TenantContext,
    ctx: Ctx,
    action: str,
    target_type: str,
    target_id: uuid.UUID,
    details: dict[str, Any] | None = None,
    outcome: Any = "success",
) -> None:
    record_event(
        db,
        action=action,
        outcome=outcome,
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        actor_email=tenant.auth.user.email,
        organization_id=tenant.organization.id,
        target_type=target_type,
        target_id=target_id,
        details=details,
    )


def _members(db: DB, org_id: uuid.UUID) -> list[LinkedMember]:
    rows = db.execute(
        select(User, Membership.role, SsoIdentity)
        .join(Membership, Membership.user_id == User.id)
        .outerjoin(
            SsoIdentity,
            (SsoIdentity.user_id == User.id)
            & (SsoIdentity.organization_id == org_id)
            & SsoIdentity.removed_at.is_(None),
        )
        .where(
            Membership.organization_id == org_id,
            Membership.is_active.is_(True),
            User.is_active.is_(True),
        )
        .order_by(User.full_name, User.id)
    ).all()
    return [
        LinkedMember(
            user=UserRef(id=u.id, full_name=u.full_name, email=u.email),
            is_admin=has_permission(role, Permission.SSO_MANAGE),
            identity_id=i.id if i else None,
            company_email=i.email if i else None,
            method=i.method if i else None,
            linked_at=i.linked_at if i else None,
            last_login_at=i.last_login_at if i else None,
        )
        for u, role, i in rows
    ]


def _overview(db: DB, tenant: TenantContext) -> SsoOverview:
    org, me = tenant.organization, tenant.auth.user
    rows = list(
        db.scalars(
            select(SsoConnection)
            .where(SsoConnection.organization_id == org.id)
            .order_by(SsoConnection.number.desc())
        )
    )
    events = list(
        db.scalars(
            select(SsoEvent)
            .where(SsoEvent.organization_id == org.id)
            .order_by(SsoEvent.created_at.desc(), SsoEvent.id)
            .limit(cap(HISTORY_LIMIT))
        )
    )
    people = {
        u
        for r in rows
        for u in (r.author_user_id, r.tested_by_user_id, r.approved_by_user_id, r.closed_by_user_id)
    } | {e.actor_user_id for e in events}
    refs = svc.user_refs(db, list(people))
    zones = proofs(db, org.id)

    def ref(user_id: uuid.UUID | None) -> UserRef | None:
        return refs.get(user_id) if user_id else None

    def out(r: SsoConnection) -> ConnectionOut:
        return ConnectionOut(
            id=r.id,
            number=r.number,
            status=r.status,
            display_name=r.display_name,
            issuer=r.issuer,
            client_id=r.client_id,
            secret_expires_on=r.secret_expires_on,
            domains=[DomainState(domain=d, proven_until=proven_until(d, zones)) for d in r.domains],
            sso_required=r.sso_required,
            author=ref(r.author_user_id),
            created_at=r.created_at,
            tested_at=r.tested_at,
            tested_by=ref(r.tested_by_user_id),
            last_test_error=r.last_test_error,
            approved_by=ref(r.approved_by_user_id),
            approved_at=r.approved_at,
            closed_by=ref(r.closed_by_user_id),
            closed_at=r.closed_at,
            version=r.version,
            can_approve=(
                r.status == ConnectionStatus.DRAFT
                and r.tested_at is not None
                and r.author_user_id not in (None, me.id)
            ),
        )

    members = _members(db, org.id)
    active = next((r for r in rows if r.status == ConnectionStatus.ACTIVE), None)
    draft = next((r for r in rows if r.status == ConnectionStatus.DRAFT), None)
    return SsoOverview(
        redirect_uri=oidc.redirect_uri(),
        required=org.sso_required,
        administrators=sum(m.is_admin for m in members),
        active=out(active) if active else None,
        draft=out(draft) if draft else None,
        previous=[out(r) for r in rows if r is not active and r is not draft][
            : cap(PREVIOUS_LIMIT)
        ],
        domains=domains_out(db, organization_domains(db, org.id)),
        members=members,
        history=[
            HistoryOut(
                id=e.id,
                action=e.action,
                actor=ref(e.actor_user_id),
                actor_side=e.actor_side,
                from_status=e.from_status,
                to_status=e.to_status,
                note=e.note,
                details=e.details or {},
                created_at=e.created_at,
            )
            for e in events
        ],
    )


@router.get("", response_model=SsoOverview)
def overview(tenant: Manage, db: DB) -> SsoOverview:
    return _overview(db, tenant)


@router.post("/draft", response_model=SsoOverview, status_code=status.HTTP_201_CREATED)
def create_draft(body: ConnectionIn, tenant: Manage, db: DB, ctx: Ctx) -> SsoOverview:
    row = connections.create(db, tenant.organization.id, tenant.auth.user, body.values())
    _log(db, tenant, ctx, "sso.draft_create", "sso_connection", row.id, {"number": row.number})
    db.commit()
    return _overview(db, tenant)


@router.put("/draft", response_model=SsoOverview)
def update_draft(body: ConnectionUpdate, tenant: Manage, db: DB, ctx: Ctx) -> SsoOverview:
    row = connections.update(
        db, tenant.organization.id, tenant.auth.user, body.values(), body.version
    )
    _log(db, tenant, ctx, "sso.draft_update", "sso_connection", row.id, {"number": row.number})
    db.commit()
    return _overview(db, tenant)


@router.post("/draft/discard", response_model=SsoOverview)
def discard_draft(body: VersionIn, tenant: Manage, db: DB, ctx: Ctx) -> SsoOverview:
    row = connections.discard(db, tenant.organization.id, tenant.auth.user, body.version)
    _log(db, tenant, ctx, "sso.draft_discard", "sso_connection", row.id, {"number": row.number})
    db.commit()
    return _overview(db, tenant)


@router.post("/draft/test", response_model=StartOut, dependencies=[SensitiveLimit])
def test_draft(
    body: VersionIn, tenant: Manage, request: Request, response: Response, db: DB, ctx: Ctx
) -> StartOut:
    """A sign-in that opens no session: only shows that the settings work."""
    row = connections.ready_for_test(db, tenant.organization.id, body.version)
    me = tenant.auth.user
    try:
        started = flow.start(db, row, AttemptKind.TEST, user_id=me.id)
    except SsoFailure as failure:
        _record_failure(db, ctx, failure, row, "sso.test")
        again = connections.ready_for_test(db, tenant.organization.id, body.version)
        connections.record_test(db, again, me, failure.reason)
        db.commit()
        raise AppError(
            f"sso.reason.{failure.reason.value}", status.HTTP_422_UNPROCESSABLE_CONTENT
        ) from None
    _log(db, tenant, ctx, "sso.test_start", "sso_connection", row.id, {"number": row.number})
    db.commit()
    locale = normalize_locale(request.headers.get("accept-language")) or me.locale
    _set_cookie(response, BROWSER_COOKIE, f"{started.browser}.{locale}")
    return StartOut(authorization_url=started.url)


@router.post("/draft/approve", response_model=SsoOverview, dependencies=[SensitiveLimit])
def approve_draft(body: VersionIn, tenant: Approve, db: DB, ctx: Ctx) -> SsoOverview:
    row = connections.approve(db, tenant.organization, tenant.auth.user, body.version)
    _log(
        db,
        tenant,
        ctx,
        "sso.approve",
        "sso_connection",
        row.id,
        {"number": row.number, "sso_required": row.sso_required},
    )
    db.commit()
    return _overview(db, tenant)


@router.post("/disable", response_model=SsoOverview)
def disable(tenant: Manage, db: DB, ctx: Ctx) -> SsoOverview:
    row, closed = connections.disable(db, tenant.organization, tenant.auth.user)
    _log(
        db,
        tenant,
        ctx,
        "sso.disable",
        "sso_connection",
        row.id,
        {"number": row.number, "sessions_closed": closed},
    )
    db.commit()
    return _overview(db, tenant)


@router.post("/requirement/lift", response_model=SsoOverview)
def lift_requirement(tenant: Manage, db: DB, ctx: Ctx) -> SsoOverview:
    row = connections.lift_requirement(db, tenant.organization, tenant.auth.user)
    _log(db, tenant, ctx, "sso.requirement_lift", "sso_connection", row.id)
    db.commit()
    return _overview(db, tenant)


@router.delete("/identities/{identity_id}", response_model=SsoOverview)
def remove_identity(identity_id: uuid.UUID, tenant: Manage, db: DB, ctx: Ctx) -> SsoOverview:
    row, closed = identities.remove(
        db, identity_id, tenant.auth.user, organization_id=tenant.organization.id
    )
    _log(
        db,
        tenant,
        ctx,
        "sso.identity_remove",
        "user",
        row.user_id,
        {"sessions_closed": closed},
    )
    db.commit()
    return _overview(db, tenant)


# --- e-mail domains: the DNS proof of Sprint 03, for provider organisations as well -----


@router.post("/domains", response_model=DomainVerificationOut, status_code=status.HTTP_201_CREATED)
def create_domain(
    body: DomainChallengeCreate, tenant: Manage, db: DB, ctx: Ctx
) -> DomainVerificationOut:
    v = new_challenge(db, tenant.organization.id, body.domain, tenant.auth.user.id)
    _log(
        db,
        tenant,
        ctx,
        "ownership.domain_challenge",
        "domain_verification",
        v.id,
        {"domain": v.domain, "expires_at": v.expires_at.isoformat()},
    )
    db.commit()
    return domains_out(db, [v])[0]


@router.post(
    "/domains/{verification_id}/check",
    response_model=DomainVerificationOut,
    dependencies=[SensitiveLimit],
)
def check_domain(
    verification_id: uuid.UUID, tenant: Manage, db: DB, ctx: Ctx
) -> DomainVerificationOut:
    v = organization_domain(db, tenant.organization.id, verification_id)
    if v.status != DomainVerificationStatus.PENDING:
        raise AppError("ownership.challenge_not_pending", status.HTTP_409_CONFLICT)
    check = ownership.check_challenge(db, v, tenant.auth.user.id)
    _log(
        db,
        tenant,
        ctx,
        "ownership.domain_check",
        "domain_verification",
        v.id,
        {"domain": v.domain, "result": check.outcome.value, "resolver": check.resolver},
        outcome="success" if check.outcome.value == "verified" else "failure",
    )
    db.commit()
    return domains_out(db, [v])[0]


@router.post("/domains/{verification_id}/revoke", response_model=DomainVerificationOut)
def revoke_domain(
    verification_id: uuid.UUID, tenant: Manage, db: DB, ctx: Ctx
) -> DomainVerificationOut:
    v = organization_domain(db, tenant.organization.id, verification_id)
    if v.status == DomainVerificationStatus.REVOKED:
        raise AppError("ownership.already_revoked", status.HTTP_409_CONFLICT)
    v.status = DomainVerificationStatus.REVOKED
    _log(
        db,
        tenant,
        ctx,
        "ownership.domain_revoke",
        "domain_verification",
        v.id,
        {"domain": v.domain},
    )
    db.commit()
    return domains_out(db, [v])[0]
