"""People without an account: names and addresses in the fields made for them.

Only those fields (``Held.PERSON`` in the map), never the texts people wrote. The answer
says where to change it, on the page where it always could be, with its history; what was
signed or concluded stays as it was.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Select, or_, select
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind
from app.core.vuln import CLIENT_VISIBLE
from app.models import (
    Asset,
    Audit,
    AuditAuthorization,
    ClientFixOccurrence,
    ComplianceAssessmentSource,
    IpRangeAttestation,
    Organization,
    Remediation,
    VulnerabilityException,
    VulnerabilityMatch,
)
from app.services.people.places import person_fields

LIMIT = 50  # per kind of record
MIN_LENGTH = 3


@dataclass(frozen=True)
class Source:
    model: Any
    link: str  # {org}, {id}, {audit}, {match}, {entry}
    changeable: bool
    through_match: bool = False
    # What only the audit team works with stays with it.
    client_sees: bool = True
    firm_link: str | None = None  # when the audit firm has another page for it


SOURCES: dict[str, Source] = {
    "assets": Source(Asset, "/app/assets?org={org}&edit={id}", True),
    "remediations": Source(
        Remediation, "/app/audits/{audit}/vulnerabilities/{match}", True, through_match=True
    ),
    "vulnerability_exceptions": Source(
        VulnerabilityException,
        "/app/audits/{audit}/vulnerabilities/{match}",
        False,
        through_match=True,
    ),
    "audit_authorizations": Source(AuditAuthorization, "/app/audits/{audit}/authorizations", False),
    "ip_range_attestations": Source(IpRangeAttestation, "/app/ownership?org={org}", False),
    "compliance_assessment_sources": Source(
        ComplianceAssessmentSource,
        "/app/audits/{audit}/reports/compliance",
        False,
        client_sees=False,
    ),
    "client_fix_occurrences": Source(
        ClientFixOccurrence,
        "/app/client-fixes/{entry}",
        False,
        firm_link="/app/audits/{audit}/technical/earlier",
    ),
}


@dataclass(frozen=True)
class Found:
    source: str
    id: uuid.UUID
    organization: str
    audit: str | None
    names: list[str]  # what is written there, each once
    changeable: bool
    link: str


def _query(name: str, source: Source, words: str) -> Select[Any]:
    m = source.model
    owner = m.client_organization_id if hasattr(m, "client_organization_id") else m.organization_id
    pattern = "%" + words.replace("\\", r"\\").replace("%", r"\%").replace("_", r"\_") + "%"
    match_id = m.match_id if source.through_match else None
    stmt = select(m, Organization, Audit).join(Organization, Organization.id == owner)
    if source.through_match:
        stmt = stmt.join(VulnerabilityMatch, VulnerabilityMatch.id == match_id).outerjoin(
            Audit, Audit.id == VulnerabilityMatch.audit_id
        )
    elif hasattr(m, "audit_id"):
        stmt = stmt.outerjoin(Audit, Audit.id == m.audit_id)
    else:
        stmt = stmt.outerjoin(Audit, Audit.id.is_(None))
    return stmt.where(
        or_(*[getattr(m, c).ilike(pattern, escape="\\") for c in person_fields()[name]])
    ).order_by(Organization.name, m.id)


def find(
    db: Session, words: str, *, org: Organization | None = None
) -> tuple[list[Found], list[str]]:
    """The places found, and the kinds of record that had more than are shown."""
    out: list[Found] = []
    more: list[str] = []
    client = org is not None and org.kind == OrganizationKind.CLIENT
    for name, source in SOURCES.items():
        if client and not source.client_sees:
            continue
        stmt = _query(name, source, words)
        if org is not None and client:
            stmt = stmt.where(Organization.id == org.id)
            if source.through_match:
                stmt = stmt.where(VulnerabilityMatch.status.in_(list(CLIENT_VISIBLE)))
        elif org is not None:
            stmt = stmt.where(Audit.provider_organization_id == org.id)
        link = (source.firm_link if org is not None and not client else None) or source.link
        rows = db.execute(stmt.limit(LIMIT + 1)).all()
        if len(rows) > LIMIT:
            more.append(name)
        for row, organization, audit in rows[:LIMIT]:
            written = [getattr(row, c) for c in person_fields()[name]]
            out.append(
                Found(
                    source=name,
                    id=row.id,
                    organization=organization.name,
                    audit=audit.reference if audit else None,
                    names=list(dict.fromkeys(w for w in written if w)),
                    changeable=source.changeable,
                    link=link.format(
                        org=organization.id,
                        id=row.id,
                        audit=audit.id if audit else "",
                        match=getattr(row, "match_id", ""),
                        entry=getattr(row, "client_fix_id", ""),
                    ),
                )
            )
    return out, more
