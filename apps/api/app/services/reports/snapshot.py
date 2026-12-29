"""Report data snapshot (Sprint 06).

``build_snapshot`` reads everything a report may show about one audit and returns a
plain JSON-compatible dict. ``canonical`` serialises it deterministically (sorted
keys, no whitespace, UTF-8); its SHA-256 identifies the data set. The snapshot is
stored with the report version and never rebuilt: later CVE, EPSS, risk-model or
workflow changes do not alter an existing version.

Rules applied here (never in templates):

* nothing is inferred: absent data stays ``None`` and is shown as such;
* every item carries its own source status and a ``category`` derived only from that
  status (``confirmed``, ``unconfirmed``, ``false_positive``); a DETECTED finding or a
  POTENTIAL_MATCH / VERSION_AMBIGUOUS match is never ``confirmed``;
* CVSS (NVD), EPSS (FIRST) and the internal risk score are kept in separate fields;
* uploaded files are referenced by metadata and SHA-256 only, never embedded;
* no e-mail addresses or secrets are copied (names of the people who decided only).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.audit_domain import ScopeStatus
from app.core.reports import SNAPSHOT_SCHEMA
from app.core.technical import EvidenceValidation, FindingStatus
from app.core.vuln import CLIENT_VISIBLE, ExceptionStatus, SoftwareSource, VulnStatus
from app.models import (
    Asset,
    Audit,
    AuditAuthorization,
    AuditScopeVersion,
    AuthorizationAsset,
    AuthorizationDocument,
    Organization,
    TechnicalEvidence,
    TechnicalFinding,
    User,
)
from app.models.technical import finding_evidence
from app.models.vulnerability import (
    AssetSoftware,
    Remediation,
    RiskAssessment,
    RiskModel,
    Vulnerability,
    VulnerabilityDocument,
    VulnerabilityException,
    VulnerabilityMatch,
    VulnerabilityMatchEvent,
    VulnerabilityRetest,
)
from app.services.reports.builtin_catalog import load_catalog as load_catalog
from app.services.vuln import distro_map
from app.services.vuln.feeds import feed_status

GENERATOR = "cyberaudit-reports/1"

CONFIRMED_FINDING = frozenset(
    {FindingStatus.CONFIRMED, FindingStatus.REMEDIATION_IN_PROGRESS, FindingStatus.RESOLVED}
)
UNCONFIRMED_FINDING = frozenset(
    {FindingStatus.DETECTED, FindingStatus.NEEDS_REVIEW, FindingStatus.REOPENED}
)


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _v(value: Any) -> Any:
    """JSON-safe, deterministic scalar."""
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Decimal):
        return format(value.normalize(), "f") if value == value.to_integral() else str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, dict):
        return {str(k): _v(x) for k, x in value.items()}
    if isinstance(value, list | tuple):
        return [_v(x) for x in value]
    return str(value)


class _Names:
    """Display names of users (no e-mail addresses)."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.cache: dict[uuid.UUID, str] = {}

    def __call__(self, user_id: uuid.UUID | None) -> str | None:
        if user_id is None:
            return None
        if user_id not in self.cache:
            user = self.db.get(User, user_id)
            self.cache[user_id] = user.full_name if user else "?"
        return self.cache[user_id]


def finding_category(status: FindingStatus) -> str:
    if status in CONFIRMED_FINDING:
        return "confirmed"
    if status == FindingStatus.REJECTED:
        return "false_positive"
    return "unconfirmed"


def match_category(status: VulnStatus) -> str:
    if status in CLIENT_VISIBLE:
        return "confirmed"
    if status == VulnStatus.FALSE_POSITIVE:
        return "false_positive"
    return "unconfirmed"


def evidence_category(validation: EvidenceValidation) -> str:
    return {
        EvidenceValidation.REVIEWED: "confirmed",
        EvidenceValidation.REJECTED: "false_positive",
    }.get(validation, "unconfirmed")


def build_snapshot(db: Session, audit: Audit, *, as_of: datetime) -> dict[str, Any]:
    name = _Names(db)
    provider = db.get(Organization, audit.provider_organization_id)
    client = db.get(Organization, audit.client_organization_id)
    model = db.scalar(select(RiskModel).where(RiskModel.is_active.is_(True)))
    stale_days: dict[str, int] = dict((model.config if model else {}).get("stale_feed_days", {}))

    scope = db.scalars(
        select(AuditScopeVersion)
        .where(
            AuditScopeVersion.audit_id == audit.id,
            AuditScopeVersion.status == ScopeStatus.APPROVED,
        )
        .order_by(AuditScopeVersion.version.desc())
        .limit(1)
    ).first()

    auths = list(
        db.scalars(
            select(AuditAuthorization)
            .where(AuditAuthorization.audit_id == audit.id)
            .order_by(AuditAuthorization.version, AuditAuthorization.id)
        )
    )
    auth_ids = [a.id for a in auths]
    authorized_assets = (
        set(
            db.scalars(
                select(AuthorizationAsset.asset_id).where(
                    AuthorizationAsset.authorization_id.in_(auth_ids)
                )
            )
        )
        if auth_ids
        else set()
    )
    assets = list(
        db.scalars(
            select(Asset)
            .where(
                Asset.organization_id == audit.client_organization_id,
                or_(
                    Asset.audit_id == audit.id,
                    Asset.id.in_(authorized_assets or {uuid.UUID(int=0)}),
                ),
            )
            .order_by(Asset.name, Asset.id)
        )
    )
    asset_names = {a.id: a.name for a in assets}

    documents: list[dict[str, Any]] = []
    if auth_ids:
        for d in db.scalars(
            select(AuthorizationDocument).where(
                AuthorizationDocument.authorization_id.in_(auth_ids)
            )
        ):
            documents.append(
                {
                    "id": str(d.id),
                    "kind": "authorization_document",
                    "parent_id": str(d.authorization_id),
                    "version": d.version,
                    "filename": d.filename,
                    "content_type": d.content_type,
                    "size_bytes": d.size_bytes,
                    "sha256": d.sha256,
                    "scan_status": _v(d.scan_status),
                    "uploaded_by": name(d.uploaded_by_user_id),
                    "uploaded_at": _v(d.uploaded_at),
                    "purged": d.purged_at is not None,
                }
            )

    # --- technical evidence and findings ---------------------------------------------
    evidence_rows = list(
        db.scalars(
            select(TechnicalEvidence)
            .where(TechnicalEvidence.audit_id == audit.id)
            .order_by(TechnicalEvidence.collected_at, TechnicalEvidence.id)
        )
    )
    findings = list(
        db.scalars(
            select(TechnicalFinding)
            .where(TechnicalFinding.audit_id == audit.id)
            .order_by(TechnicalFinding.first_seen_at, TechnicalFinding.id)
        )
    )
    links = db.execute(
        select(finding_evidence.c.finding_id, finding_evidence.c.evidence_id).where(
            finding_evidence.c.finding_id.in_([f.id for f in findings] or [uuid.UUID(int=0)])
        )
    ).all()
    ev_by_finding: dict[uuid.UUID, list[str]] = {}
    findings_by_ev: dict[uuid.UUID, list[str]] = {}
    for fid, eid in links:
        ev_by_finding.setdefault(fid, []).append(str(eid))
        findings_by_ev.setdefault(eid, []).append(str(fid))

    evidence = [
        {
            "id": str(e.id),
            "type": "technical_evidence",
            "check_type": e.check_type,
            "target": e.target,
            "part": e.part,
            "asset_id": _v(e.asset_id),
            "asset": asset_names.get(e.asset_id) if e.asset_id else None,
            "source": _v(e.source),
            "collected_at": _v(e.collected_at),
            "received_at": _v(e.received_at),
            "scanner": e.scanner_name,
            "scanner_version": e.scanner_version,
            "executor_id": _v(e.executor_id),
            "task_id": str(e.task_id),
            "profile": f"{e.profile_key}@{e.profile_version}",
            "outcome": _v(e.outcome),
            "sha256": e.sha256,
            "size_bytes": e.size_bytes,
            "validation": _v(e.validation),
            "category": evidence_category(e.validation),
            "reviewed_by": name(e.reviewed_by_user_id),
            "reviewed_at": _v(e.reviewed_at),
            "error_code": e.error_code,
            "findings": sorted(findings_by_ev.get(e.id, [])),
        }
        for e in evidence_rows
    ]
    finding_items = [
        {
            "id": str(f.id),
            "rule_id": f.rule_id,
            "category_code": f.category,
            "title": f.external_title,
            "params": _v(f.params),
            "target": f.target,
            "asset_id": _v(f.asset_id),
            "asset": asset_names.get(f.asset_id) if f.asset_id else None,
            "severity": _v(f.severity),
            "confidence": _v(f.confidence),
            "status": _v(f.status),
            "category": finding_category(f.status),
            "scanner": f.scanner,
            "source": _v(f.source),
            "cve": f.cve,
            "references": _v(f.references),
            "first_seen_at": _v(f.first_seen_at),
            "last_seen_at": _v(f.last_seen_at),
            "occurrences": f.occurrences,
            "reviewed_by": name(f.reviewed_by_user_id),
            "reviewed_at": _v(f.reviewed_at),
            "review_note": f.review_note,
            "evidence": sorted(ev_by_finding.get(f.id, [])),
        }
        for f in findings
    ]

    # --- vulnerability matches --------------------------------------------------------
    matches = list(
        db.scalars(
            select(VulnerabilityMatch)
            .where(VulnerabilityMatch.audit_id == audit.id)
            .order_by(VulnerabilityMatch.matched_at, VulnerabilityMatch.id)
        )
    )
    match_ids = [m.id for m in matches] or [uuid.UUID(int=0)]

    def _by_match(model_cls: Any, order: Any) -> dict[uuid.UUID, list[Any]]:
        out: dict[uuid.UUID, list[Any]] = {}
        for row in db.scalars(
            select(model_cls).where(model_cls.match_id.in_(match_ids)).order_by(*order)
        ):
            out.setdefault(row.match_id, []).append(row)
        return out

    assessments = _by_match(RiskAssessment, (RiskAssessment.created_at, RiskAssessment.id))
    exceptions = _by_match(
        VulnerabilityException, (VulnerabilityException.created_at, VulnerabilityException.id)
    )
    remediations = _by_match(Remediation, (Remediation.created_at, Remediation.id))
    retests = _by_match(
        VulnerabilityRetest, (VulnerabilityRetest.performed_at, VulnerabilityRetest.id)
    )
    events = _by_match(
        VulnerabilityMatchEvent, (VulnerabilityMatchEvent.at, VulnerabilityMatchEvent.id)
    )
    vdocs = _by_match(
        VulnerabilityDocument, (VulnerabilityDocument.uploaded_at, VulnerabilityDocument.id)
    )
    epss_limit = stale_days.get("epss", 7)

    match_items = []
    for m in matches:
        v: Vulnerability = m.vulnerability
        latest = assessments.get(m.id, [])[-1:] or [None]
        ra = latest[0]
        epss_age = (as_of.date() - v.epss_date).days if v.epss_date else None
        match_items.append(
            {
                "id": str(m.id),
                "cve": v.cve_id,
                "asset_id": str(m.asset_id),
                "asset": asset_names.get(m.asset_id),
                "product": m.product,
                "version": m.version,
                "version_source": _v(m.version_source),
                "match_class": _v(m.match_class),
                "status": _v(m.status),
                "category": match_category(m.status),
                "method": m.method,
                "confidence": m.confidence,
                "rule_version": m.rule_version,
                "needs_review": m.needs_review,
                "needs_review_reason": m.needs_review_reason,
                "matched_at": _v(m.matched_at),
                "decided_by": name(m.decided_by_user_id),
                "decided_at": _v(m.decided_at),
                "decision_note": m.decision_note,
                "cvss": {
                    "source": v.cvss_source,
                    "version": v.cvss_version,
                    "vector": v.cvss_vector,
                    "base_score": _v(v.cvss_base_score),
                    "severity": v.cvss_severity,
                    "validation": _v(v.cvss_validation),
                },
                "epss": {
                    "source": "FIRST EPSS",
                    "score": _v(v.epss_score),
                    "percentile": _v(v.epss_percentile),
                    "date": _v(v.epss_date),
                    "model_version": v.epss_model_version,
                    "age_days": epss_age,
                    "stale": epss_age is None or epss_age > epss_limit,
                },
                "kev": {"listed": v.kev_listed, "date_added": _v(v.kev_date_added)},
                "risk": None
                if ra is None
                else {
                    "model_version": ra.risk_model_version,
                    "engine_version": ra.engine_version,
                    "score": _v(ra.score),
                    "level": _v(ra.level),
                    "confidence": ra.confidence,
                    "missing": _v(ra.missing),
                    "assessed_at": _v(ra.created_at),
                    "inputs_sha256": ra.inputs_sha256,
                },
                "exceptions": [
                    {
                        "id": str(x.id),
                        "kind": _v(x.kind),
                        "status": _v(x.status),
                        "active": x.status == ExceptionStatus.ACTIVE,
                        "starts_on": _v(x.starts_on),
                        "expires_on": _v(x.expires_on),
                        "control_verified": x.control_verified_at is not None,
                        "reason": x.reason,
                    }
                    for x in exceptions.get(m.id, [])
                ],
                "remediation": [
                    {
                        "id": str(r.id),
                        "priority": _v(r.priority),
                        "status": _v(r.status),
                        "recommendation": r.recommendation,
                        "due_date": _v(r.due_date),
                        "verified_at": _v(r.verified_at),
                    }
                    for r in remediations.get(m.id, [])
                ],
                "retests": [
                    {
                        "id": str(t.id),
                        "method": _v(t.method),
                        "result": _v(t.result),
                        "performed_by": name(t.performed_by_user_id),
                        "performed_at": _v(t.performed_at),
                        "technical_evidence_id": _v(t.technical_evidence_id),
                    }
                    for t in retests.get(m.id, [])
                ],
                "history": [
                    {
                        "kind": e.kind,
                        "from": e.from_status,
                        "to": e.to_status,
                        "by": name(e.actor_user_id),
                        "side": e.actor_side,
                        "note": e.note,
                        "at": _v(e.at),
                    }
                    for e in events.get(m.id, [])
                ],
            }
        )
        for d in vdocs.get(m.id, []):
            documents.append(
                {
                    "id": str(d.id),
                    "kind": "vulnerability_document",
                    "parent_id": str(d.match_id),
                    "version": 1,
                    "filename": d.filename,
                    "content_type": d.content_type,
                    "size_bytes": d.size_bytes,
                    "sha256": d.sha256,
                    "scan_status": _v(d.scan_status),
                    "uploaded_by": name(d.uploaded_by_user_id),
                    "uploaded_at": _v(d.uploaded_at),
                    "purged": d.purged_at is not None,
                }
            )

    # --- software inventory coverage (CPE mapping limits) ------------------------------
    asset_ids = [a.id for a in assets] or [uuid.UUID(int=0)]
    software = list(
        db.scalars(
            select(AssetSoftware).where(
                AssetSoftware.asset_id.in_(asset_ids), AssetSoftware.retired_at.is_(None)
            )
        )
    )
    collected = [s for s in software if s.source == SoftwareSource.AGENT_COLLECTED]
    unmapped = [
        s for s in collected if (s.evidence or {}).get("mapping", {}).get("status") == "unmapped"
    ]
    no_cpe_manual = [
        s for s in software if s.source != SoftwareSource.AGENT_COLLECTED and not s.cpe
    ]

    # --- compliance --------------------------------------------------------------------
    catalog = load_catalog()
    in_scope = sorted(set(scope.frameworks) if scope else set())
    frameworks, unassessed = _compliance(db, audit, name)

    feeds = [
        {
            "source": s["source"],
            "freshness": s["freshness"],
            "last_success_at": _v(s["last_success_at"]),
            "dataset_version": s["dataset_version"],
        }
        for s in feed_status(db, stale_days)
    ]

    snapshot: dict[str, Any] = {
        "schema": SNAPSHOT_SCHEMA,
        "generator": GENERATOR,
        "as_of": _v(as_of),
        "audit": {
            "id": str(audit.id),
            "reference": audit.reference,
            "title": audit.title,
            "description": audit.description,
            "status": _v(audit.status),
            "start_date": _v(audit.start_date),
            "end_date": _v(audit.end_date),
            "provider": provider.name if provider else None,
            "client": client.name if client else None,
            "lead_auditor": name(audit.lead_auditor_id),
        },
        "scope": None
        if scope is None
        else {
            "version": scope.version,
            "objectives": scope.objectives,
            "systems": _v(scope.systems),
            "infrastructure": _v(scope.infrastructure),
            "locations": _v(scope.locations),
            "networks": _v(scope.networks),
            "domains": _v(scope.domains),
            "cloud_services": _v(scope.cloud_services),
            "exclusions": _v(scope.exclusions),
            "limitations": scope.limitations,
            "methodology": scope.methodology,
            "frameworks": in_scope,
            "approved_by": name(scope.decided_by_user_id),
            "approved_at": _v(scope.decided_at),
        },
        "authorizations": [
            {
                "id": str(a.id),
                "version": a.version,
                "status": _v(a.status),
                "client_signatory": a.client_signatory_name,
                "provider_responsible": name(a.provider_responsible_user_id),
                "valid_from": _v(a.valid_from),
                "valid_until": _v(a.valid_until),
                "operational_restrictions": a.operational_restrictions,
                "approved_by": name(a.approved_by_user_id),
                "approved_at": _v(a.approved_at),
                "revoked_at": _v(a.revoked_at),
            }
            for a in auths
        ],
        "assets": [
            {
                "id": str(a.id),
                "name": a.name,
                "type": _v(a.asset_type),
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "environment": _v(a.environment),
                "criticality": _v(a.criticality),
                "exposure": _v(a.exposure),
                "source": _v(a.source),
                "verification_status": _v(a.verification_status),
                "verified_by": name(a.verified_by_user_id),
                "last_verified_at": _v(a.last_verified_at),
            }
            for a in assets
        ],
        "documents": sorted(documents, key=lambda d: (d["kind"], d["uploaded_at"] or "", d["id"])),
        "evidence": evidence,
        "findings": finding_items,
        "vulnerabilities": match_items,
        "methods": sorted(
            {
                (e["check_type"], e["profile"], e["scanner"], e["scanner_version"], e["source"])
                for e in evidence
            }
        ),
        "risk_model": None if model is None else {"version": model.version, "name": model.name},
        "feeds": sorted(feeds, key=lambda f: f["source"]),
        "inventory": {
            "map_version": distro_map.map_version(),
            "software_rows": len(software),
            "collected_rows": len(collected),
            "collected_unmapped": len(unmapped),
            "manual_without_cpe": len(no_cpe_manual),
        },
        "compliance": {
            "catalog_version": catalog["version"],
            "notice": catalog["notice"],
            "frameworks": frameworks,
            # Sprint 17 (R91): frameworks of the approved scope without any conclusion.
            "unassessed": unassessed,
        },
        # Sprint 08: answers provided by the client, kept apart from verified evidence.
        "client_information": _client_information(db, audit),
        # Sprint 09: the organisational risk register (assessed risks only), or None.
        "risk_register": _risk_register(db, audit),
        # Sprint 10: client library versions shared with the audit (metadata, hash).
        "library_documents": _library_documents(db, audit),
        # Sprint 11: contestations of findings (positions and outcomes, no internal notes).
        "contestations": _contestations(db, audit),
        # Sprint 16: earlier problems the client showed to this audit, and what it verified.
        "earlier_problems": _earlier_problems(db, audit, compliance=False),
        # Sprint 17: the same for non-compliances, shown in the compliance report.
        "earlier_noncompliances": _earlier_problems(db, audit, compliance=True),
    }
    # Tuples (methods) become lists, everything else is already JSON-compatible.
    result: dict[str, Any] = json.loads(canonical(_v(snapshot)))
    return result


def _client_information(db: Session, audit: Audit) -> list[dict[str, Any]]:
    # Imported here: the questionnaire services use this module's catalogue helpers.
    from app.services.questionnaires.engagement import snapshot_section

    return snapshot_section(db, audit)


def _risk_register(db: Session, audit: Audit) -> dict[str, Any] | None:
    from app.services.risks.register import snapshot_section

    return snapshot_section(db, audit)


def _contestations(db: Session, audit: Audit) -> list[dict[str, Any]]:
    from app.services.contestations import snapshot_section

    return snapshot_section(db, audit)


def _earlier_problems(db: Session, audit: Audit, *, compliance: bool) -> list[dict[str, Any]]:
    from app.services.fixes.following import snapshot_section

    return snapshot_section(db, audit, compliance=compliance)


def _compliance(db: Session, audit: Audit, name: _Names) -> tuple[list[dict[str, Any]], Any]:
    """The frameworks with a list, control by control, and those of the scope that have no
    conclusion at all, with the reason (Sprint 17)."""
    from app.services.compliance.assessments import frameworks as states
    from app.services.compliance.assessments import unassessed

    found = states(db, audit)
    out = []
    for f in found:
        ref = f.current
        if ref is None:
            continue
        controls = []
        for s in f.assessable:
            a = s.assessment
            controls.append(
                {
                    "id": s.control.id,
                    "title": s.control.title,
                    "status": _v(s.status),
                    "applicable": a.applicable if a else None,
                    "justification": a.justification if a else None,
                    "recommendation": a.recommendation if a else None,
                    "evidence_refs": _v(a.evidence_refs) if a else [],
                    "finding_refs": _v(a.finding_refs) if a else [],
                    "assessed_by": name(a.assessed_by_user_id) if a else None,
                    "assessed_at": _v(a.assessed_at) if a else None,
                    "assessment_id": str(a.id) if a else None,
                    "sources": [
                        {
                            "kind": _v(u.kind),
                            "label": u.label,
                            "sha256": u.sha256,
                            "problem": _v(u.problem),
                            "method": u.method,
                            "on": _v(u.on),
                            "text": u.text,
                        }
                        for u in s.used
                    ],
                }
            )
        out.append(
            {
                "key": f.key,
                "name": ref.name,
                "version": ref.version,
                "source": ref.source,
                "in_scope": f.in_scope,
                "completeness": ref.completeness,
                "completeness_note": ref.completeness_note,
                "requires_human_interpretation": ref.needs_interpretation,
                "list_owner": _v(ref.owner),
                "list_version": ref.version_key,
                "licence": ref.licence,
                "reviewed": ref.reviewed,
                "controls": controls,
            }
        )
    missing = [
        {"key": f.key, "name": f.name, "reason": _v(reason)}
        for f in found
        if f.in_scope and (reason := unassessed(f)) is not None
    ]
    return out, missing


def _library_documents(db: Session, audit: Audit) -> list[dict[str, Any]]:
    from app.services.library.engagement import snapshot_section

    return snapshot_section(db, audit)


def dataset_summary(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Short description of the data set (shown in version lists and the report)."""

    def count(items: list[dict[str, Any]], cat: str) -> int:
        return sum(1 for i in items if i.get("category") == cat)

    vulns = snapshot["vulnerabilities"]
    finds = snapshot["findings"]
    return {
        "as_of": snapshot["as_of"],
        "assets": len(snapshot["assets"]),
        "evidence": len(snapshot["evidence"]),
        "documents": len(snapshot["documents"]),
        "findings": {c: count(finds, c) for c in ("confirmed", "unconfirmed", "false_positive")},
        "vulnerabilities": {
            c: count(vulns, c) for c in ("confirmed", "unconfirmed", "false_positive")
        },
        "risk_model_version": (snapshot.get("risk_model") or {}).get("version"),
        "compliance_frameworks": [f["key"] for f in snapshot["compliance"]["frameworks"]],
    }
