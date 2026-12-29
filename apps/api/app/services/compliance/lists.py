"""The lists of controls an audit can work with (Sprint 17).

Three owners: the platform (the list committed with it), the audit firm, and the client,
whose list counts only for an audit its administrator offered it to. The list is fixed
for an audit and a framework by the first assessment (``audit_control_lists``); a newer
version of it, a review that rejects it or a new offer changes nothing in that audit.

An audit never sees the client's other lists, and says so only as "no list available".
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.core.audit_domain import (
    TERMINAL_STATUSES,
    Framework,
    NotificationKind,
    ScopeStatus,
    TeamRole,
)
from app.core.compliance import (
    BUILTIN,
    CONTROL_ID_MAX,
    ControlKind,
    ListOwner,
    OfferStatus,
    VerificationStatus,
)
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditControlList,
    AuditScopeVersion,
    ComplianceAssessment,
    ComplianceCatalog,
    ComplianceCatalogControl,
    ComplianceCatalogEvent,
    ControlListOffer,
)
from app.services import notifications
from app.services.operations.common import err
from app.services.reports.builtin_catalog import load_catalog

UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT


@dataclass(frozen=True)
class Control:
    id: str
    title: dict[str, str] | None  # by language; None: the source text is not reproduced
    body: str | None = None
    parent: str | None = None
    kind: str = ControlKind.NORMATIVE.value

    @property
    def heading(self) -> bool:
        return self.kind == ControlKind.INFORMATIVE.value


@dataclass(frozen=True)
class ControlList:
    id: str  # "builtin" or the id of the catalogue
    owner: ListOwner
    framework: str
    name: str
    version: str
    source: str
    language: str | None
    licence: str | None
    reviewed: str  # VerificationStatus of the latest review
    completeness: str
    completeness_note: dict[str, str] | None
    needs_interpretation: bool
    version_key: str  # what is recorded with each assessment
    owner_id: uuid.UUID | None = None
    catalog: ComplianceCatalog | None = field(default=None, compare=False)


@lru_cache(maxsize=1)
def _builtin() -> dict[str, dict[str, Any]]:
    data = load_catalog()
    return {f["key"]: {**f, "catalog_version": data["version"]} for f in data["frameworks"]}


def builtin(framework: str) -> ControlList | None:
    f = _builtin().get(framework)
    if f is None:
        return None
    return ControlList(
        id=BUILTIN,
        owner=ListOwner.PLATFORM,
        framework=framework,
        name=f["name"],
        version=f["version"],
        source=f["source"],
        language=None,
        licence=None,
        reviewed=VerificationStatus.VERIFIED.value,
        completeness=f["completeness"],
        completeness_note=f["completeness_note"],
        needs_interpretation=f["requires_human_interpretation"],
        version_key=f["catalog_version"],
    )


def framework_name(framework: str) -> str:
    """For a framework without a list in the audit: the platform's or a known name."""
    known = {
        Framework.DORA: "DORA — Regulation (EU) 2022/2554",
        Framework.PCI_DSS: "PCI DSS",
        Framework.SOC2: "SOC 2",
    }
    ref = builtin(framework)
    return ref.name if ref else known.get(framework, framework)  # type: ignore[call-overload]


def _named(framework: str, name: str) -> str:
    """An own list of a known framework says which framework it is about, wherever its
    name is shown: "Checklist 2026" alone would leave a reader of the report guessing."""
    known = framework_name(framework).split(" — ")[0]
    own_key = known == framework
    return name if own_key or known.casefold() in name.casefold() else f"{known} — {name}"


def statuses(db: Session, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, str]:
    """The latest review of each list (none: as imported)."""
    e = ComplianceCatalogEvent
    return {
        cid: str(details["status"])
        for cid, details in db.execute(
            select(e.catalog_id, e.details)
            .where(e.catalog_id.in_(list(ids)), e.kind == "reviewed")
            .ext(distinct_on(e.catalog_id))
            .order_by(e.catalog_id, e.at.desc(), e.id.desc())
        )
    }


def _ref(c: ComplianceCatalog, audit: Audit, reviewed: str | None) -> ControlList:
    firm = c.organization_id == audit.provider_organization_id
    note = c.completeness_note
    return ControlList(
        id=str(c.id),
        owner=ListOwner.FIRM if firm else ListOwner.CLIENT,
        framework=c.framework,
        name=_named(c.framework, c.name),
        version=c.version,
        source=c.source_url,
        language=c.language,
        licence=c.licence,
        reviewed=reviewed or c.verification_status,
        completeness="COMPLETE" if c.completeness == "COMPLETE" else "INCOMPLETE",
        completeness_note={"ro": note, "en": note} if note else None,
        needs_interpretation=c.requires_human_interpretation,
        version_key=f"{c.version[:30]} r{c.revision}",
        owner_id=c.organization_id,
        catalog=c,
    )


def _offered(audit: Audit) -> Any:
    return select(ControlListOffer.catalog_id).where(
        ControlListOffer.audit_id == audit.id,
        ControlListOffer.organization_id == audit.client_organization_id,
        ControlListOffer.status == OfferStatus.OFFERED,
    )


def usable(db: Session, audit: Audit) -> dict[str, list[ControlList]]:
    """The lists the team may choose from, by framework: the platform's, then the latest
    revision of each version of the firm's own and of the offered ones, not rejected."""
    out: dict[str, list[ControlList]] = defaultdict(list)
    for key in _builtin():
        ref = builtin(key)
        assert ref is not None
        out[key].append(ref)
    c = ComplianceCatalog
    rows = db.scalars(
        select(c)
        .where((c.organization_id == audit.provider_organization_id) | c.id.in_(_offered(audit)))
        .order_by(c.framework, c.imported_at.desc(), c.revision.desc())
    ).all()
    reviews = statuses(db, [r.id for r in rows])
    newest: set[tuple[Any, ...]] = set()
    for r in rows:
        ref = _ref(r, audit, reviews.get(r.id))
        if ref.reviewed == VerificationStatus.REJECTED.value:
            continue
        if ref.owner == ListOwner.FIRM:  # of the firm's own, the latest revision counts
            same = (r.framework, r.version, r.language, r.content_class)
            if same in newest:
                continue
            newest.add(same)
        out[r.framework].append(ref)
    return dict(out)


def fixed(db: Session, audit: Audit) -> dict[str, ControlList]:
    """The list of each framework the audit has started to assess."""
    out: dict[str, ControlList] = {}
    rows = db.execute(
        select(AuditControlList, ComplianceCatalog)
        .outerjoin(ComplianceCatalog, ComplianceCatalog.id == AuditControlList.catalog_id)
        .where(AuditControlList.audit_id == audit.id)
    ).all()
    reviews = statuses(db, [c.id for _, c in rows if c is not None])
    for row, catalog in rows:
        ref = _ref(catalog, audit, reviews.get(catalog.id)) if catalog else builtin(row.framework)
        if ref is not None:
            out[row.framework] = ref
    # Assessed before Sprint 17: only the built-in list existed.
    for key in db.scalars(
        select(ComplianceAssessment.framework)
        .where(ComplianceAssessment.audit_id == audit.id)
        .distinct()
    ):
        ref = builtin(key)
        if key not in out and ref is not None:
            out[key] = ref
    return out


def scope_frameworks(db: Session, audit_id: uuid.UUID) -> list[str]:
    row = db.scalar(
        select(AuditScopeVersion.frameworks).where(
            AuditScopeVersion.audit_id == audit_id,
            AuditScopeVersion.status == ScopeStatus.APPROVED,
        )
    )
    return sorted(set(row or []))


def titles(title: str | None, translations: dict[str, str]) -> dict[str, str] | None:
    """A title in both languages of the platform: a missing one is shown in the other."""
    fallback = title or next(iter(translations.values()), None)
    if not fallback:
        return None
    return {k: translations.get(k) or fallback for k in ("ro", "en")}


def controls_of(db: Session, ref: ControlList) -> list[Control]:
    """Every row of the list, headings included, in its order."""
    if ref.catalog is None:
        return [Control(c["id"], c.get("title")) for c in _builtin()[ref.framework]["controls"]]
    out = []
    for c in db.scalars(
        select(ComplianceCatalogControl)
        .where(ComplianceCatalogControl.catalog_id == ref.catalog.id)
        .order_by(ComplianceCatalogControl.position)
    ):
        title = titles(c.title, c.title_translations)
        out.append(Control(c.control_id, title, c.body, c.parent_control_id, c.kind))
    return out


def assessable(controls: Iterable[Control]) -> list[Control]:
    return [c for c in controls if not c.heading and len(c.id) <= CONTROL_ID_MAX]


def choose(
    db: Session, audit: Audit, framework: str, list_id: str | None
) -> tuple[ControlList, bool]:
    """The list for the next assessment, and whether it is already fixed."""
    current = fixed(db, audit).get(framework)
    if current is not None:
        if list_id is not None and list_id != current.id:
            raise err("compliance.list_fixed")
        return current, True
    options = usable(db, audit).get(framework, [])
    if not options:
        raise err("compliance.unknown_framework", UNPROCESSABLE)
    if list_id is None:
        if options[0].id == BUILTIN or len(options) == 1:
            return options[0], False
        raise err("compliance.choose_list", UNPROCESSABLE)
    ref = next((o for o in options if o.id == list_id), None)
    if ref is None:
        raise err("compliance.unknown_list", UNPROCESSABLE)
    return ref, False


def fix(db: Session, audit: Audit, ref: ControlList, actor: uuid.UUID) -> None:
    db.add(
        AuditControlList(
            audit_id=audit.id,
            organization_id=audit.client_organization_id,
            framework=ref.framework,
            catalog_id=ref.catalog.id if ref.catalog else None,
            list_version=ref.version_key,
            fixed_by_user_id=actor,
            fixed_at=utcnow(),
        )
    )
    db.flush()


def known_control(db: Session, audit: Audit, framework: str, control_id: str) -> bool:
    """Whether the control is in the audit's list, or in one it could still choose."""
    current = fixed(db, audit).get(framework)
    options = [current] if current else usable(db, audit).get(framework, [])
    return any(c.id == control_id for ref in options for c in assessable(controls_of(db, ref)))


def lock(db: Session, audit_id: uuid.UUID) -> None:
    """Serialises assessments, the choice of a list and the withdrawal of an offer."""
    db.execute(
        select(func.pg_advisory_xact_lock(func.hashtextextended(f"compliance:{audit_id}", 0)))
    )


# --- frameworks of a scope -------------------------------------------------------------------


@dataclass(frozen=True)
class ScopeFramework:
    key: str
    name: str
    lists: list[ControlList]


def for_scope(db: Session, audit: Audit) -> list[ScopeFramework]:
    """What a scope can contain, and what the audit has a list for. The client sees the
    same answer as the team: it is about to approve what can be assessed."""
    current = fixed(db, audit)
    options = usable(db, audit)
    keys = [f.value for f in Framework]
    keys += sorted((set(options) | set(current)) - set(keys))
    out = []
    for k in keys:
        lists = [current[k]] if k in current else options.get(k, [])
        out.append(ScopeFramework(k, lists[0].name if lists else framework_name(k), lists))
    return out


def without_list(db: Session, audit: Audit, frameworks: Iterable[str]) -> list[str]:
    known = {f.key for f in for_scope(db, audit) if f.lists}
    return [k for k in frameworks if k not in known]


# --- a client's list offered to one audit ----------------------------------------------------


def offers(db: Session, catalog_id: uuid.UUID) -> list[tuple[ControlListOffer, Audit, bool]]:
    """Offers in force, with whether the audit already works with the list."""
    used = select(AuditControlList.id).where(
        AuditControlList.audit_id == ControlListOffer.audit_id,
        AuditControlList.catalog_id == ControlListOffer.catalog_id,
    )
    return [
        (o, a, bool(u))
        for o, a, u in db.execute(
            select(ControlListOffer, Audit, used.exists())
            .join(Audit, Audit.id == ControlListOffer.audit_id)
            .where(
                ControlListOffer.catalog_id == catalog_id,
                ControlListOffer.status == OfferStatus.OFFERED,
            )
            .order_by(ControlListOffer.offered_at)
        )
    ]


def offer(
    db: Session, catalog: ComplianceCatalog, audit: Audit, actor: uuid.UUID
) -> ControlListOffer | None:
    """``None`` when it was already offered. The caller checked that both the list and
    the audit belong to the client; the foreign keys check it again."""
    lock(db, audit.id)
    db.refresh(audit)
    if audit.status in TERMINAL_STATUSES:
        raise err("audit.closed")
    if statuses(db, [catalog.id]).get(catalog.id) == VerificationStatus.REJECTED.value:
        raise err("compliance.list_rejected")
    if any(a.id == audit.id for _, a, _ in offers(db, catalog.id)):
        return None
    row = ControlListOffer(
        organization_id=audit.client_organization_id,
        audit_id=audit.id,
        catalog_id=catalog.id,
        status=OfferStatus.OFFERED,
        offered_by_user_id=actor,
        offered_at=utcnow(),
    )
    db.add(row)
    db.flush()
    notifications.notify(
        db,
        notifications.team_users(
            db, audit.id, [TeamRole.LEAD_AUDITOR, TeamRole.COMPLIANCE_SPECIALIST]
        ),
        NotificationKind.CONTROL_LIST_OFFERED,
        dedupe_key=f"control_list_offered:{row.id}",
        audit_id=audit.id,
        params={"reference": audit.reference, "name": catalog.name, "version": catalog.version},
        link=f"/app/audits/{audit.id}/reports/compliance",
        actor_id=actor,
    )
    return row


def withdraw(db: Session, row: ControlListOffer, actor: uuid.UUID) -> None:
    """Only until the audit has used the list: its conclusions keep what they rest on."""
    lock(db, row.audit_id)
    db.refresh(row)
    if row.status != OfferStatus.OFFERED:
        raise err("compliance.offer_ended")
    if db.scalar(
        select(AuditControlList.id).where(
            AuditControlList.audit_id == row.audit_id,
            AuditControlList.catalog_id == row.catalog_id,
        )
    ):
        raise err("compliance.list_in_use")
    row.status = OfferStatus.WITHDRAWN
    row.withdrawn_by_user_id = actor
    row.withdrawn_at = utcnow()
    db.flush()
