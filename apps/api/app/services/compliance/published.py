"""What a client has been told about its compliance (Sprint 17).

Only published reports of the kind "compliance" count. Their stored snapshot is read, not
the audit: whatever the team records later stays with the team until a new version is
published.
"""

from __future__ import annotations

import json
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.core.audit_domain import Framework
from app.core.client_fixes import requirement_key
from app.core.compliance import ListOwner
from app.core.reports import NON_COMPLIANCE, ReportKind, VersionStatus
from app.models import (
    Audit,
    ClientFixOccurrence,
    ComplianceAssessment,
    Organization,
    Report,
    ReportVersion,
)

# The parts of the report that show the client each conclusion. A version without either
# of them told the client nothing about single controls.
SHOWS_CONTROLS = frozenset({"controls", "compliance_deficiencies"})


def versions(db: Session, audit_ids: Any) -> list[ReportVersion]:
    """Published compliance reports, the latest publication last."""
    return [
        v
        for v in db.scalars(
            select(ReportVersion)
            .join(Report, Report.id == ReportVersion.report_id)
            .where(
                ReportVersion.audit_id.in_(audit_ids),
                Report.kind == ReportKind.COMPLIANCE,
                ReportVersion.status == VersionStatus.PUBLISHED,
            )
            .order_by(ReportVersion.published_at, ReportVersion.number)
            .execution_options(populate_existing=True)
        )
        if SHOWS_CONTROLS & set(v.sections)
    ]


def frameworks(v: ReportVersion) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = json.loads(v.snapshot)["compliance"]["frameworks"]
    return found


def owner_of(fw: dict[str, Any], audit: Audit) -> uuid.UUID | None:
    """The organisation a list belongs to, when it is not the platform's. Reports made
    before Sprint 17 used only the platform's."""
    owner = fw.get("list_owner", ListOwner.PLATFORM.value)
    if owner == ListOwner.FIRM.value:
        return audit.provider_organization_id
    return audit.client_organization_id if owner == ListOwner.CLIENT.value else None


# --- non-compliances that become problems to fix ---------------------------------------------


@dataclass(frozen=True)
class Gap:
    """A non-compliance the team holds now and the client has read in a report."""

    assessment: ComplianceAssessment
    identity: str
    title: str
    target: str


def gaps(db: Session, audit_ids: Any) -> list[Gap]:
    """By audit: the current conclusion on a control is a non-compliance, a published
    report contains exactly that conclusion, and it is not in the client's list yet."""
    a = ComplianceAssessment
    current = (
        select(a.id, a.status)
        .where(a.audit_id.in_(audit_ids))
        .ext(distinct_on(a.audit_id, a.framework, a.control_id))
        .order_by(a.audit_id, a.framework, a.control_id, a.assessed_at.desc(), a.id.desc())
        .subquery()
    )
    waiting = db.scalars(
        select(a)
        .join(current, current.c.id == a.id)
        .where(
            current.c.status.in_(list(NON_COMPLIANCE)),
            ~select(ClientFixOccurrence.id)
            .where(ClientFixOccurrence.assessment_id == a.id)
            .exists(),
        )
        .order_by(a.framework, a.assessed_at, a.id)
    ).all()
    if not waiting:
        return []
    wanted = {(x.audit_id, x.framework, x.control_id): x for x in waiting}
    audits = {
        x.id: x for x in db.scalars(select(Audit).where(Audit.id.in_({k[0] for k in wanted})))
    }
    order: dict[uuid.UUID, tuple[int, int]] = {}
    found: dict[uuid.UUID, Gap] = {}
    for v in versions(db, list(audits)):
        for n, fw in enumerate(frameworks(v)):
            for m, c in enumerate(fw["controls"]):
                x = wanted.get((v.audit_id, fw["key"], c["id"]))
                if x is None or not _same(c, x):
                    continue
                title = (c["title"] or {}).get(v.language.value)
                order[x.id] = (n, m)
                found[x.id] = Gap(
                    x,
                    requirement_key(x.framework, x.control_id, owner_of(fw, audits[v.audit_id])),
                    (f"{x.control_id} — {title}" if title else x.control_id)[:300],
                    f"{fw['name']} {fw['version']}"[:300],
                )
    return sorted(found.values(), key=lambda g: order[g.assessment.id])


def _same(c: dict[str, Any], x: ComplianceAssessment) -> bool:
    if "assessment_id" in c:
        return bool(c["assessment_id"] == str(x.id))
    at = c["assessed_at"]  # reports made before Sprint 17 name no assessment
    return at is not None and datetime.fromisoformat(at) == x.assessed_at


# --- the client's page -----------------------------------------------------------------------


@dataclass
class Column:
    audit: Audit
    provider: str
    published_at: datetime
    report_id: uuid.UUID
    version_id: uuid.UUID


@dataclass
class PublishedFramework:
    """One version of one framework, with the audits that assessed it."""

    key: str
    name: str
    version: str
    owner: str | None  # who wrote the list, for a framework only one organisation knows
    columns: list[Column] = field(default_factory=list)
    controls: dict[str, dict[str, Any]] = field(default_factory=dict)  # id -> title
    cells: dict[str, dict[uuid.UUID, dict[str, Any]]] = field(
        default_factory=lambda: defaultdict(dict)
    )


def overview(db: Session, org_id: uuid.UUID) -> list[PublishedFramework]:
    """The published conclusion on each control in each audit of the client. For each
    audit only the latest publication counts. Two versions of a framework are two
    entries: their controls are not the same requirements."""
    mine = {
        a.id: (a, name)
        for a, name in db.execute(
            select(Audit, Organization.name)
            .join(Organization, Organization.id == Audit.provider_organization_id)
            .where(Audit.client_organization_id == org_id)
        )
    }
    latest: dict[uuid.UUID, ReportVersion] = {v.audit_id: v for v in versions(db, list(mine))}
    out: dict[tuple[str, uuid.UUID | None, str], PublishedFramework] = {}
    client = db.get(Organization, org_id)
    known = {f.value for f in Framework}
    for v in sorted(latest.values(), key=lambda x: (x.published_at or x.generated_at, x.id)):
        audit, provider = mine[v.audit_id]
        for fw in frameworks(v):
            if not any(c["status"] != "NOT_ASSESSED" for c in fw["controls"]):
                continue
            owner = None if fw["key"] in known else owner_of(fw, audit)
            entry = out.setdefault(
                (fw["key"], owner, fw["version"]),
                PublishedFramework(
                    fw["key"],
                    fw["name"],
                    fw["version"],
                    None
                    if owner is None
                    else provider
                    if owner == audit.provider_organization_id
                    else client.name
                    if client
                    else None,
                ),
            )
            assert v.published_at is not None
            entry.columns.append(Column(audit, provider, v.published_at, v.report_id, v.id))
            for c in fw["controls"]:
                entry.controls[c["id"]] = c["title"] or entry.controls.get(c["id"]) or {}
                entry.cells[c["id"]][audit.id] = {
                    "status": c["status"],
                    "assessed_at": c["assessed_at"],
                    "recommendation": c["recommendation"],
                }
    return sorted(out.values(), key=lambda f: (f.name, f.version))
