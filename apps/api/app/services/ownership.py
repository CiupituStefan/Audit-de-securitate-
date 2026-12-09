"""Proof of control over client assets (Sprint 03).

**Domains — DNS TXT challenge.** A client administrator requests a challenge; the
platform generates a unique random token valid for ``dns_verification_token_hours``.
The client publishes it as a TXT record at ``_cyberaudit-challenge.<domain>``. A check
queries DNS for *that exact name* and compares each TXT string with the token. The
domain is verified only on an exact match before the token expires; merely existing in
DNS proves nothing. Every check is recorded with the resolver answers as evidence.
Verification is valid for ``dns_verification_validity_days`` and covers the domain and
its subdomains (whoever controls the zone controls its names).

**IP ranges — documented attestation.** Typing an IP address proves nothing. A client
administrator submits the CIDR with a reference to a scanned (``clean``) signed document
of the same client organisation and the authorized person's name, title and statement.
Another client approver (never the submitter) confirms it. Valid for
``ip_attestation_validity_days``.

No probe of any kind is sent to the assets themselves: the only network traffic is a
DNS TXT lookup of the challenge name through the configured resolvers.
"""

from __future__ import annotations

import ipaddress
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import dns.exception
import dns.resolver
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import AttestationStatus, DomainCheckOutcome, DomainVerificationStatus
from app.core.config import get_settings
from app.db.base import utcnow
from app.models import DomainVerification, DomainVerificationCheck, IpRangeAttestation

CHALLENGE_LABEL = "_cyberaudit-challenge"
TOKEN_PREFIX = "cyberaudit-verification="  # noqa: S105 (public record prefix)


def challenge_name(domain: str) -> str:
    return f"{CHALLENGE_LABEL}.{domain}"


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


# ---------------------------------------------------------------------------
# DNS lookup (replaceable in tests)
# ---------------------------------------------------------------------------


class LookupNotFoundError(Exception):
    """NXDOMAIN or no TXT record at the name."""


class LookupFailedError(Exception):
    """Resolver error or timeout."""


@dataclass
class TxtAnswer:
    records: list[str]
    resolver: str


def lookup_txt(name: str) -> TxtAnswer:
    s = get_settings()
    resolver = dns.resolver.Resolver(configure=not s.dns_resolvers)
    if s.dns_resolvers:
        resolver.nameservers = list(s.dns_resolvers)
    resolver.lifetime = float(s.dns_timeout_seconds)
    used = ",".join(str(ns) for ns in resolver.nameservers)[:200]
    try:
        answer = resolver.resolve(name, "TXT", search=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
        raise LookupNotFoundError(used) from exc
    except (dns.exception.DNSException, OSError) as exc:
        raise LookupFailedError(f"{used}: {type(exc).__name__}") from exc
    records = [b"".join(rdata.strings).decode("utf-8", errors="replace") for rdata in answer]
    return TxtAnswer(records=records, resolver=used)


# ---------------------------------------------------------------------------
# Domains
# ---------------------------------------------------------------------------


def effective_domain_status(v: DomainVerification, now: datetime | None = None) -> str:
    now = now or utcnow()
    if v.status == DomainVerificationStatus.VERIFIED and v.valid_until and v.valid_until < now:
        return DomainVerificationStatus.EXPIRED.value
    if v.status == DomainVerificationStatus.PENDING and v.expires_at < now:
        return DomainVerificationStatus.EXPIRED.value
    return v.status.value


def create_challenge(
    db: Session, organization_id: uuid.UUID, domain: str, user_id: uuid.UUID
) -> DomainVerification:
    s = get_settings()
    v = DomainVerification(
        organization_id=organization_id,
        domain=domain,
        token=new_token(),
        status=DomainVerificationStatus.PENDING,
        created_by_user_id=user_id,
        expires_at=utcnow() + timedelta(hours=s.dns_verification_token_hours),
    )
    db.add(v)
    db.flush()
    return v


def check_challenge(
    db: Session, v: DomainVerification, user_id: uuid.UUID | None
) -> DomainVerificationCheck:
    """Run one DNS check and record it. Only an exact token match verifies."""
    now = utcnow()
    name = challenge_name(v.domain)
    evidence: dict[str, object] = {"expected_token": v.token}
    resolver: str | None = None
    if v.expires_at < now:
        outcome = DomainCheckOutcome.EXPIRED
        v.status = DomainVerificationStatus.EXPIRED
    else:
        try:
            answer = lookup_txt(name)
        except LookupNotFoundError as exc:
            outcome, resolver = DomainCheckOutcome.NOT_FOUND, str(exc) or None
            evidence["records"] = []
        except LookupFailedError as exc:
            outcome = DomainCheckOutcome.ERROR
            evidence["error"] = str(exc)[:300]
        else:
            resolver = answer.resolver
            evidence["records"] = [r[:500] for r in answer.records[:20]]
            if any(secrets.compare_digest(r.strip(), v.token) for r in answer.records):
                outcome = DomainCheckOutcome.VERIFIED
                v.status = DomainVerificationStatus.VERIFIED
                v.verified_at = now
                v.valid_until = now + timedelta(days=get_settings().dns_verification_validity_days)
            else:
                outcome = DomainCheckOutcome.MISMATCH
    v.last_checked_at = now
    check = DomainVerificationCheck(
        verification_id=v.id,
        checked_by_user_id=user_id,
        checked_at=now,
        outcome=outcome,
        query_name=name,
        resolver=resolver,
        evidence=evidence,
    )
    db.add(check)
    db.flush()
    return check


def verified_domains(db: Session, organization_id: uuid.UUID) -> list[str]:
    now = utcnow()
    return list(
        db.scalars(
            select(DomainVerification.domain).where(
                DomainVerification.organization_id == organization_id,
                DomainVerification.status == DomainVerificationStatus.VERIFIED,
                DomainVerification.valid_until > now,
            )
        )
    )


def domain_covers(hostname: str, domain: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    d = domain.strip().lower().rstrip(".")
    return bool(host and d) and (host == d or host.endswith("." + d))


# ---------------------------------------------------------------------------
# IP ranges
# ---------------------------------------------------------------------------


def confirmed_networks(
    db: Session, organization_id: uuid.UUID
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    now = utcnow()
    rows = db.scalars(
        select(IpRangeAttestation.cidr).where(
            IpRangeAttestation.organization_id == organization_id,
            IpRangeAttestation.status == AttestationStatus.CONFIRMED,
            IpRangeAttestation.valid_until > now,
        )
    )
    return [ipaddress.ip_network(c, strict=False) for c in rows]


def effective_attestation_status(a: IpRangeAttestation, now: datetime | None = None) -> str:
    now = now or utcnow()
    if a.status == AttestationStatus.CONFIRMED and a.valid_until and a.valid_until < now:
        return "expired"
    return a.status.value


# ---------------------------------------------------------------------------
# Gate support
# ---------------------------------------------------------------------------


def asset_control_verified(
    db: Session, organization_id: uuid.UUID, ip_address: str | None, hostname: str | None
) -> bool:
    """Every technical identifier of the asset must be under proven client control."""
    if not (ip_address or hostname):
        return False
    if hostname and not any(
        domain_covers(hostname, d) for d in verified_domains(db, organization_id)
    ):
        return False
    if ip_address:
        try:
            addr = ipaddress.ip_address(ip_address)
        except ValueError:
            return False
        if not any(
            addr.version == n.version and addr in n for n in confirmed_networks(db, organization_id)
        ):
            return False
    return True
