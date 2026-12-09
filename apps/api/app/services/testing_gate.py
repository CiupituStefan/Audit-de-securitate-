"""Authorization gate for active technical testing.

**No scanner is implemented in this release.** This module is the single place that
decides whether active testing *would* be permitted, so every future technical module
must call :func:`require_active_testing_allowed` before touching a target.

Active testing against an asset is allowed only when ALL of the following hold:

1. the audit is in an execution status (IN_PROGRESS or EVIDENCE_COLLECTION);
2. the audit has an APPROVED scope version;
3. an APPROVED, non-revoked authorization covers that exact scope version and is
   valid today (valid_from <= today <= valid_until);
4. the asset belongs to the audited client organisation;
5. the asset is explicitly listed in that authorization;
6. the asset has a technical identifier (IP address or hostname);
7. the identifier falls inside the declared networks/domains of the approved scope;
8. the identifier is not covered by an explicit exclusion;
9. (Sprint 03) the client has *proven control* of every identifier of the asset: a
   hostname must be covered by a domain verified through a DNS TXT challenge, an IP
   address must lie in a confirmed IP range attestation (see ``services.ownership``).
   Declaring an asset or a scope entry is never proof of ownership.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import date

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import (
    ACTIVE_TESTING_STATUSES,
    AuthorizationEffectiveStatus,
    AuthorizationStatus,
    ScopeStatus,
)
from app.core.errors import AppError
from app.db.base import utcnow
from app.models import Asset, Audit, AuditAuthorization, AuditScopeVersion
from app.services import ownership


def today() -> date:
    return utcnow().date()


def effective_status(
    auth: AuditAuthorization, on: date | None = None
) -> AuthorizationEffectiveStatus:
    on = on or today()
    if auth.status == AuthorizationStatus.REVOKED:
        return AuthorizationEffectiveStatus.REVOKED
    if auth.status == AuthorizationStatus.DRAFT:
        return AuthorizationEffectiveStatus.DRAFT
    if on < auth.valid_from:
        return AuthorizationEffectiveStatus.NOT_YET_VALID
    if on > auth.valid_until:
        return AuthorizationEffectiveStatus.EXPIRED
    return AuthorizationEffectiveStatus.ACTIVE


def approved_scope(db: Session, audit_id: uuid.UUID) -> AuditScopeVersion | None:
    return db.scalar(
        select(AuditScopeVersion).where(
            AuditScopeVersion.audit_id == audit_id,
            AuditScopeVersion.status == ScopeStatus.APPROVED,
        )
    )


def active_authorization(
    db: Session, audit: Audit, scope: AuditScopeVersion | None, on: date | None = None
) -> AuditAuthorization | None:
    """Latest approved authorization valid today that covers ``scope``."""
    if scope is None:
        return None
    on = on or today()
    return db.scalar(
        select(AuditAuthorization)
        .where(
            AuditAuthorization.audit_id == audit.id,
            AuditAuthorization.status == AuthorizationStatus.APPROVED,
            AuditAuthorization.scope_version_id == scope.id,
            AuditAuthorization.valid_from <= on,
            AuditAuthorization.valid_until >= on,
        )
        .order_by(AuditAuthorization.version.desc())
        .limit(1)
    )


# ---------------------------------------------------------------------------
# Scope matching
# ---------------------------------------------------------------------------


def _networks(entries: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    out = []
    for e in entries:
        try:
            out.append(ipaddress.ip_network(e.strip(), strict=False))
        except ValueError:
            continue
    return out


def ip_in(ip: str, entries: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in _networks(entries))


def hostname_matches(hostname: str, pattern: str) -> bool:
    """``example.com`` matches exactly; ``*.example.com`` matches any subdomain."""
    host = hostname.strip().lower().rstrip(".")
    pat = pattern.strip().lower().rstrip(".")
    if not host or not pat:
        return False
    if pat.startswith("*."):
        return host.endswith(pat[1:]) and host != pat[2:]
    return host == pat


def hostname_in(hostname: str, entries: list[str]) -> bool:
    return any(hostname_matches(hostname, e) for e in entries)


# ---------------------------------------------------------------------------
# Gate evaluation
# ---------------------------------------------------------------------------


@dataclass
class GateCheck:
    code: str
    passed: bool


@dataclass
class GateResult:
    allowed: bool
    checks: list[GateCheck] = field(default_factory=list)
    scope_version_id: uuid.UUID | None = None
    authorization_id: uuid.UUID | None = None

    @property
    def failed(self) -> list[str]:
        return [c.code for c in self.checks if not c.passed]


def evaluate(
    db: Session, audit: Audit, asset: Asset | None = None, on: date | None = None
) -> GateResult:
    on = on or today()
    checks: list[GateCheck] = []
    scope = approved_scope(db, audit.id)
    authorization = active_authorization(db, audit, scope, on)

    checks.append(GateCheck("audit_status", audit.status in ACTIVE_TESTING_STATUSES))
    checks.append(GateCheck("scope_approved", scope is not None))
    checks.append(GateCheck("authorization_valid", authorization is not None))

    if asset is not None:
        same_org = asset.organization_id == audit.client_organization_id
        checks.append(GateCheck("asset_same_organization", same_org))
        listed = authorization is not None and any(
            link.asset_id == asset.id for link in authorization.asset_links
        )
        checks.append(GateCheck("asset_authorized", listed))
        has_identifier = bool(asset.ip_address or asset.hostname)
        checks.append(GateCheck("asset_has_identifier", has_identifier))
        in_scope = excluded = False
        if scope is not None and has_identifier:
            in_scope = bool(
                (asset.ip_address and ip_in(asset.ip_address, scope.networks))
                or (asset.hostname and hostname_in(asset.hostname, scope.domains))
            )
            excluded = bool(
                (asset.ip_address and ip_in(asset.ip_address, scope.exclusions))
                or (asset.hostname and hostname_in(asset.hostname, scope.exclusions))
            )
        checks.append(GateCheck("asset_in_scope", in_scope))
        checks.append(
            GateCheck("asset_not_excluded", has_identifier and scope is not None and not excluded)
        )
        checks.append(
            GateCheck(
                "asset_control_verified",
                same_org
                and ownership.asset_control_verified(
                    db, audit.client_organization_id, asset.ip_address, asset.hostname
                ),
            )
        )

    return GateResult(
        allowed=all(c.passed for c in checks),
        checks=checks,
        scope_version_id=scope.id if scope else None,
        authorization_id=authorization.id if authorization else None,
    )


def require_active_testing_allowed(db: Session, audit: Audit, asset: Asset) -> GateResult:
    """Mandatory entry point for any future active technical test. Raises 403 if denied."""
    result = evaluate(db, audit, asset)
    if not result.allowed:
        raise AppError("testing.not_authorized", status.HTTP_403_FORBIDDEN)
    return result
