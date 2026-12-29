"""Vulnerability workflow: correlation, auditor decisions, risk assessments, remediation,
retest, exceptions (Sprint 05 §6-§12).

Principles enforced here (and by the API permission checks):

* the engine proposes, a human decides — nothing is confirmed, closed or accepted
  automatically; every transition carries a justification and an event;
* a change of an asset's software version never closes anything: it only flags the
  match for review;
* closing requires a FIXED retest backed by evidence (technical evidence or a clean
  document), recorded separately from the client's "declared fixed";
* exceptions need a justification, a responsible person, an expiry (≤ 365 days), a
  periodic review, and approval by a client administrator who is not the requester;
* assessments are append-only rows (database trigger) and are never edited.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import replace
from datetime import date, datetime, timedelta
from typing import Any

from fastapi import status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.audit_domain import (
    TERMINAL_STATUSES,
    AuditStatus,
    DocumentScanStatus,
    NotificationKind,
    TeamRole,
)
from app.core.client_fixes import FixUpdateKind
from app.core.contestations import CONTESTED_REJECT_VULN, lower_priority
from app.core.errors import AppError, not_found
from app.core.rbac import Permission
from app.core.vuln import (
    ASSESSABLE,
    INITIAL_STATUS,
    MAX_EXCEPTION_DAYS,
    REVIEW_QUEUE,
    REVIEW_TRANSITIONS,
    ExceptionKind,
    ExceptionStatus,
    MatchClass,
    RemediationPriority,
    RemediationStatus,
    RetestMethod,
    RetestResult,
    SoftwareSource,
    VulnStatus,
)
from app.db.base import utcnow
from app.models import Asset, Audit, TechnicalEvidence, TechnicalFinding, User
from app.models.vulnerability import (
    AssetSoftware,
    FeedSyncRun,
    Remediation,
    RiskAssessment,
    RiskModel,
    Vulnerability,
    VulnerabilityCpeRange,
    VulnerabilityDocument,
    VulnerabilityException,
    VulnerabilityMatch,
    VulnerabilityMatchEvent,
    VulnerabilityRetest,
    match_findings,
)
from app.services import notifications
from app.services.fixes import following as fixes
from app.services.vuln.matching import RangeView, SoftwareView, classify, normalise_name
from app.services.vuln.nvd import split_cpe
from app.services.vuln.review import needs_review
from app.services.vuln.risk import RiskInputs, RiskResult, compute

FROZEN_AUDIT = frozenset({AuditStatus.CANCELLED})
# After completion the report is final: correlation, decisions and assessments are
# frozen; remediation follow-up (client updates, retests, exceptions) continues.
REPORT_FINAL = frozenset({AuditStatus.COMPLETED, AuditStatus.CANCELLED})


def _err(code: str, http: int = status.HTTP_409_CONFLICT, **params: object) -> AppError:
    return AppError(code, http, None, **{k: str(v) for k, v in params.items()})


def _event(
    db: Session,
    match: VulnerabilityMatch,
    kind: str,
    *,
    actor: uuid.UUID | None,
    side: str,
    note: str | None = None,
    from_status: VulnStatus | None = None,
    to_status: VulnStatus | None = None,
    details: dict[str, Any] | None = None,
) -> VulnerabilityMatchEvent:
    ev = VulnerabilityMatchEvent(
        match_id=match.id,
        organization_id=match.organization_id,
        kind=kind,
        from_status=from_status.value if from_status else None,
        to_status=to_status.value if to_status else None,
        actor_user_id=actor,
        actor_side=side,
        note=note,
        details=details or {},
    )
    db.add(ev)
    return ev


def _move(
    db: Session,
    match: VulnerabilityMatch,
    to: VulnStatus,
    kind: str,
    *,
    actor: uuid.UUID | None,
    side: str,
    note: str | None,
    details: dict[str, Any] | None = None,
) -> None:
    prev = match.status
    match.status = to
    _event(
        db,
        match,
        kind,
        actor=actor,
        side=side,
        note=note,
        from_status=prev,
        to_status=to,
        details=details,
    )


def _lifecycle(
    db: Session,
    match: VulnerabilityMatch,
    target: str,
    actor: uuid.UUID | None,
    side: str,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Sprint 07: keep the operational remediation lifecycle in step (history only)."""
    from app.core.operations import RemediationLifecycle
    from app.services.operations import remediation as rem_ops

    rem_ops.sync(db, match, RemediationLifecycle(target), actor, side, note, details)


def require_open(audit: Audit, *, report_stage: bool = False) -> None:
    frozen = REPORT_FINAL if report_stage else FROZEN_AUDIT
    if audit.status in frozen:
        raise _err("vuln.audit_closed")


def _followed(db: Session, audit: Audit, match: VulnerabilityMatch) -> bool:
    """Sprint 16: after completion the client's list of problems to fix records the same
    facts. Its lock comes before any change, as for the actions on the list itself."""
    if audit.status != AuditStatus.COMPLETED:
        return False
    fixes.lock_list(db, audit.client_organization_id)
    db.refresh(match)
    return True


def _labels(db: Session, match: VulnerabilityMatch, audit: Audit) -> dict[str, str]:
    asset = db.get(Asset, match.asset_id)
    return {
        "reference": audit.reference,
        "cve": match.vulnerability.cve_id,
        "asset": asset.name if asset else "",
    }


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------


def audit_assets_query(audit: Audit) -> Any:
    """Assets examined for an audit: those attached to it and the client's assets not
    attached to any audit (the organisation-wide inventory)."""
    return select(Asset).where(
        Asset.organization_id == audit.client_organization_id,
        or_(Asset.audit_id == audit.id, Asset.audit_id.is_(None)),
    )


def _range_view(r: VulnerabilityCpeRange) -> RangeView:
    parts = split_cpe(r.criteria) or []
    return RangeView(
        criteria=r.criteria,
        vendor=r.vendor,
        product=r.product,
        version=r.version,
        update=parts[6] if len(parts) > 6 else "*",
        vulnerable=r.vulnerable,
        has_conditions=r.has_conditions,
        start_incl=r.version_start_including,
        start_excl=r.version_start_excluding,
        end_incl=r.version_end_including,
        end_excl=r.version_end_excluding,
    )


def _software_view(sw: AssetSoftware) -> SoftwareView:
    return SoftwareView(
        vendor=sw.vendor,
        product=sw.product,
        version=sw.version,
        cpe_vendor=sw.cpe_vendor,
        cpe_product=sw.cpe_product,
        cpe_verified=sw.cpe_verified,
        source=sw.source,
        package_manager=sw.package_manager,
    )


def _identities(sw: AssetSoftware) -> list[tuple[str, str]]:
    """CPE identities to correlate. A collected package whose identity no auditor has
    verified may carry several candidate identities from ``distro-cpe-map`` (e.g. nginx
    is listed under two NVD vendors); every other item has at most one."""
    if sw.cpe_vendor and sw.cpe_product:
        mapped = (sw.evidence or {}).get("mapping", {}).get("cpe") if not sw.cpe_verified else None
        if sw.source == SoftwareSource.AGENT_COLLECTED and isinstance(mapped, list) and mapped:
            return [(str(v), str(p)) for v, p in mapped]
        return [(sw.cpe_vendor, sw.cpe_product)]
    vendor, product = normalise_name(sw.vendor) or "", normalise_name(sw.product) or ""
    if sw.source == SoftwareSource.AGENT_COLLECTED or not vendor or not product:
        # A collected package without a mapped identity is never matched by name.
        return []
    return [(vendor, product)]


def correlate_audit(db: Session, audit: Audit, actor: uuid.UUID | None) -> dict[str, int]:
    """Run the correlation rule for every active software item of the audit's assets.

    New proposals are created in their initial status; existing matches are never moved
    by a re-run — differences only set ``needs_review`` with an event.
    """
    require_open(audit, report_stage=True)
    counts = {"evaluated": 0, "created": 0, "unchanged": 0, "flagged": 0, "not_affected": 0}
    assets = {a.id: a for a in db.scalars(audit_assets_query(audit))}
    if not assets:
        return counts
    software = db.scalars(
        select(AssetSoftware).where(
            AssetSoftware.organization_id == audit.client_organization_id,
            AssetSoftware.asset_id.in_(list(assets)),
            AssetSoftware.retired_at.is_(None),
        )
    ).all()
    now = utcnow()
    for sw in software:
        identities = _identities(sw)
        if not identities:
            continue
        by_vuln: dict[uuid.UUID, tuple[str, str, list[VulnerabilityCpeRange]]] = {}
        for vendor, product in identities:
            ranges = db.scalars(
                select(VulnerabilityCpeRange).where(
                    VulnerabilityCpeRange.vendor == vendor,
                    VulnerabilityCpeRange.product == product,
                )
            ).all()
            for r in ranges:
                entry = by_vuln.setdefault(r.vulnerability_id, (vendor, product, []))
                if (entry[0], entry[1]) == (vendor, product):
                    entry[2].append(r)
        for vuln_id, (vendor, product, vranges) in by_vuln.items():
            vuln = db.get(Vulnerability, vuln_id)
            if vuln is None or (vuln.nvd_status or "").lower() == "rejected":
                continue
            view = _software_view(sw)
            if sw.cpe_vendor and (vendor, product) != (sw.cpe_vendor, sw.cpe_product):
                view = replace(view, cpe_vendor=vendor, cpe_product=product)
            decision = classify(view, [_range_view(r) for r in vranges])
            if decision is None:
                continue
            counts["evaluated"] += 1
            evidence = {
                "software": {
                    "id": str(sw.id),
                    "vendor": sw.vendor,
                    "product": sw.product,
                    "version": sw.version,
                    "cpe": sw.cpe,
                    "cpe_verified": sw.cpe_verified,
                    "source": sw.source.value,
                    "evidence": sw.evidence,
                    "technical_evidence_id": str(sw.technical_evidence_id)
                    if sw.technical_evidence_id
                    else None,
                },
                "nvd": {
                    "last_modified": vuln.nvd_last_modified.isoformat()
                    if vuln.nvd_last_modified
                    else None,
                    "raw_sha256": vuln.nvd_raw_sha256,
                    "status": vuln.nvd_status,
                },
                "evaluations": decision.evaluations,
                "reason": decision.reason,
            }
            existing = db.scalar(
                select(VulnerabilityMatch).where(
                    VulnerabilityMatch.audit_id == audit.id,
                    VulnerabilityMatch.asset_id == sw.asset_id,
                    VulnerabilityMatch.vulnerability_id == vuln.id,
                    VulnerabilityMatch.software_id == sw.id,
                )
            )
            if existing is None:
                if decision.match_class == MatchClass.NOT_AFFECTED:
                    counts["not_affected"] += 1
                    continue
                match = VulnerabilityMatch(
                    organization_id=audit.client_organization_id,
                    audit_id=audit.id,
                    asset_id=sw.asset_id,
                    software_id=sw.id,
                    vulnerability_id=vuln.id,
                    match_class=decision.match_class,
                    status=INITIAL_STATUS[decision.match_class],
                    product=f"{vendor}:{product}"[:300],
                    version=sw.version,
                    version_source=sw.source,
                    method=decision.method,
                    confidence=decision.confidence,
                    rule_version=decision.rule_version,
                    evidence=evidence,
                    matched_at=now,
                    last_correlated_at=now,
                )
                db.add(match)
                db.flush()
                _event(
                    db,
                    match,
                    "correlated",
                    actor=actor,
                    side="system",
                    to_status=match.status,
                    details={
                        "match_class": decision.match_class.value,
                        "rule_version": decision.rule_version,
                    },
                )
                counts["created"] += 1
                continue
            existing.last_correlated_at = now
            same = existing.match_class == decision.match_class and existing.version == sw.version
            if same:
                counts["unchanged"] += 1
                continue
            details = {
                "previous": {
                    "match_class": existing.match_class.value,
                    "version": existing.version,
                },
                "current": {"match_class": decision.match_class.value, "version": sw.version},
                "evidence": evidence,
            }
            if existing.status in REVIEW_QUEUE and decision.match_class != MatchClass.NOT_AFFECTED:
                # Not decided yet: refresh the proposal (status unchanged).
                existing.match_class = decision.match_class
                existing.version = sw.version
                existing.version_source = sw.source
                existing.confidence = decision.confidence
                existing.method = decision.method
                existing.evidence = evidence
            existing.needs_review = True
            existing.needs_review_reason = (
                "version_changed" if existing.version != sw.version else "correlation_changed"
            )
            _event(db, existing, "recorrelated", actor=actor, side="system", details=details)
            counts["flagged"] += 1
    db.flush()
    return counts


def flag_software_change(
    db: Session,
    sw: AssetSoftware,
    actor: uuid.UUID | None,
    details: dict[str, Any],
    *,
    reason: str = "version_changed",
) -> int:
    """A software item changed (e.g. new version): flag its matches, close nothing."""
    matches = db.scalars(
        select(VulnerabilityMatch).where(VulnerabilityMatch.software_id == sw.id)
    ).all()
    needs_review(db, matches, reason)
    for m in matches:
        _event(db, m, "software_changed", actor=actor, side="system", details=details)
    return len(matches)


# ---------------------------------------------------------------------------
# Auditor decisions
# ---------------------------------------------------------------------------


def decide(
    db: Session,
    audit: Audit,
    match: VulnerabilityMatch,
    to: VulnStatus,
    note: str,
    actor: uuid.UUID,
    *,
    contested: bool = False,
    details: dict[str, Any] | None = None,
) -> None:
    """``contested``: the decision of an upheld contestation (Sprint 11), which may also
    reject a match whose remediation already started."""
    require_open(audit, report_stage=True)
    allowed = REVIEW_TRANSITIONS.get(match.status, frozenset())
    if contested and match.status in CONTESTED_REJECT_VULN:
        allowed = allowed | {VulnStatus.FALSE_POSITIVE}
    if to not in allowed:
        raise _err(
            "vuln.invalid_transition",
            status.HTTP_409_CONFLICT,
            current=match.status.value,
            target=to.value,
        )
    if not note or not note.strip():
        raise _err("vuln.justification_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    _move(
        db, match, to, "decision", actor=actor, side="provider", note=note.strip(), details=details
    )
    match.decided_by_user_id = actor
    match.decided_at = utcnow()
    match.decision_note = note.strip()
    match.needs_review = False
    match.needs_review_reason = None
    if to == VulnStatus.CONFIRMED:
        from app.services.operations import hooks

        hooks.finding_confirmed(db, audit, match, actor)


def acknowledge_review(db: Session, match: VulnerabilityMatch, note: str, actor: uuid.UUID) -> None:
    """Clear the needs-review flag after looking at a change (status unchanged)."""
    if not match.needs_review:
        raise _err("vuln.nothing_to_acknowledge")
    reason = match.needs_review_reason
    match.needs_review = False
    match.needs_review_reason = None
    _event(
        db,
        match,
        "review_acknowledged",
        actor=actor,
        side="provider",
        note=note,
        details={"reason": reason},
    )


# ---------------------------------------------------------------------------
# Finding links (explicit, never textual)
# ---------------------------------------------------------------------------


def link_finding(
    db: Session,
    audit: Audit,
    match: VulnerabilityMatch,
    finding: TechnicalFinding,
    actor: uuid.UUID,
    note: str | None,
) -> None:
    require_open(audit, report_stage=True)
    if finding.audit_id != audit.id:
        raise not_found()
    if finding.asset_id is not None and finding.asset_id != match.asset_id:
        raise _err("vuln.finding_other_asset", status.HTTP_422_UNPROCESSABLE_CONTENT)
    method = (
        "auditor_cve_exact"
        if (finding.cve or "").upper() == match.vulnerability.cve_id
        else "auditor_manual"
    )
    exists = db.execute(
        select(match_findings.c.match_id).where(
            match_findings.c.match_id == match.id, match_findings.c.finding_id == finding.id
        )
    ).first()
    if exists:
        raise _err("vuln.already_linked")
    db.execute(
        match_findings.insert().values(
            match_id=match.id,
            finding_id=finding.id,
            method=method,
            linked_by_user_id=actor,
            note=note,
        )
    )
    _event(
        db,
        match,
        "finding_linked",
        actor=actor,
        side="provider",
        note=note,
        details={"finding_id": str(finding.id), "method": method},
    )


def suggested_findings(
    db: Session, audit: Audit, match: VulnerabilityMatch
) -> list[TechnicalFinding]:
    """Findings of the same asset whose CVE field (set by an auditor) is exactly this CVE.
    Suggestions only — linking is an explicit auditor action."""
    return list(
        db.scalars(
            select(TechnicalFinding).where(
                TechnicalFinding.audit_id == audit.id,
                TechnicalFinding.asset_id == match.asset_id,
                TechnicalFinding.cve == match.vulnerability.cve_id,
            )
        )
    )


# ---------------------------------------------------------------------------
# Risk assessment
# ---------------------------------------------------------------------------


def active_model(db: Session) -> RiskModel:
    model = db.scalar(select(RiskModel).where(RiskModel.is_active.is_(True)))
    if model is None:
        raise _err("vuln.no_risk_model", status.HTTP_503_SERVICE_UNAVAILABLE)
    return model


def _age_days(when: datetime | None, now: datetime) -> int | None:
    return None if when is None else max(0, (now - when).days)


def _active_exception(
    db: Session, match: VulnerabilityMatch, kind: ExceptionKind, today: date
) -> VulnerabilityException | None:
    return db.scalar(
        select(VulnerabilityException).where(
            VulnerabilityException.match_id == match.id,
            VulnerabilityException.kind == kind,
            VulnerabilityException.status == ExceptionStatus.ACTIVE,
            VulnerabilityException.starts_on <= today,
            VulnerabilityException.expires_on >= today,
        )
    )


def build_inputs(
    db: Session,
    match: VulnerabilityMatch,
    now: datetime,
    config: dict[str, Any] | None = None,
) -> RiskInputs:
    vuln = match.vulnerability
    asset = db.get(Asset, match.asset_id)
    sw = db.get(AssetSoftware, match.software_id)
    assert asset is not None and sw is not None
    today = now.date()
    kev_known = (
        db.scalar(
            select(FeedSyncRun.id)
            .where(
                FeedSyncRun.source == "cisa_kev", FeedSyncRun.status.in_(["succeeded", "skipped"])
            )
            .limit(1)
        )
        is not None
    )
    comp = _active_exception(db, match, ExceptionKind.COMPENSATING_CONTROL, today)
    accepted = _active_exception(
        db, match, ExceptionKind.RISK_ACCEPTANCE, today
    ) or _active_exception(db, match, ExceptionKind.TEMPORARY_EXCEPTION, today)
    evidence_time = sw.verified_at or sw.observed_at or sw.created_at
    patch_ref = any(
        isinstance(r, dict) and "Patch" in (r.get("tags") or []) for r in (vuln.references or [])
    )
    return RiskInputs(
        cve_id=vuln.cve_id,
        cvss_version=vuln.cvss_version,
        cvss_base_score=str(vuln.cvss_base_score) if vuln.cvss_base_score is not None else None,
        cvss_vector=vuln.cvss_vector,
        cvss_validation=vuln.cvss_validation.value,
        epss_score=str(vuln.epss_score) if vuln.epss_score is not None else None,
        epss_date=vuln.epss_date.isoformat() if vuln.epss_date else None,
        kev_listed=vuln.kev_listed,
        kev_known=kev_known,
        kev_due_date=vuln.kev_due_date.isoformat() if vuln.kev_due_date else None,
        exposure=asset.exposure.value,
        criticality=asset.criticality.value,
        impacts={
            "operational": asset.operational_impact.value,
            "financial": asset.financial_impact.value,
            "availability": asset.availability_impact.value,
            "data_sensitivity": asset.data_sensitivity.value,
            "confidentiality": asset.confidentiality_impact.value,
            "integrity": asset.integrity_impact.value,
            "continuity": asset.continuity_importance.value,
        },
        compensating_control_exception=str(comp.id) if comp else None,
        risk_accepted_exception=str(accepted.id) if accepted else None,
        match_class=match.match_class.value,
        match_confidence=match.confidence,
        evidence_age_days=_age_days(evidence_time, now),
        epss_age_days=_age_days(vuln.epss_checked_at, now),
        kev_age_days=_age_days(vuln.kev_checked_at, now),
        fix_reference="patch_reference_published" if patch_ref else "unknown",
        assessed_on=today.isoformat(),
        # Sprint 05.1 — inputs read only by risk model v2 (absent for v1, so v1 inputs and
        # their hashes are exactly what they were).
        compensating_control_verified=(
            (comp.control_verified_at is not None if comp else None)
            if (config or {}).get("compensating_control_requires_verification")
            else None
        ),
        match_status=(
            match.status.value if (config or {}).get("provisional_unless_confirmed") else None
        ),
    )


def preview(db: Session, match: VulnerabilityMatch) -> tuple[RiskInputs, RiskResult, RiskModel]:
    model = active_model(db)
    inputs = build_inputs(db, match, utcnow(), model.config)
    return inputs, compute(inputs, model.config, model.version), model


def assess(
    db: Session, audit: Audit, match: VulnerabilityMatch, actor: uuid.UUID, note: str | None
) -> RiskAssessment:
    require_open(audit, report_stage=True)
    if match.status not in ASSESSABLE:
        raise _err("vuln.not_confirmed")
    inputs, result, model = preview(db, match)
    row = RiskAssessment(
        organization_id=match.organization_id,
        match_id=match.id,
        engine_version=result.engine_version,
        risk_model_id=model.id,
        risk_model_version=model.version,
        inputs=inputs.as_dict(),
        missing=result.missing,
        factors=result.factors,
        score=result.score,
        level=result.level,
        confidence=result.confidence,
        justification=[
            *result.justification,
            {
                "code": "risk.priority_suggestion",
                "params": {"priority": result.priority.value, "due": result.suggested_due_date},
            },
        ],
        inputs_sha256=result.inputs_sha256,
        created_by_user_id=actor,
        auditor_note=note,
    )
    db.add(row)
    db.flush()
    if match.status == VulnStatus.CONFIRMED:
        _move(
            db,
            match,
            VulnStatus.RISK_ASSESSED,
            "assessed",
            actor=actor,
            side="provider",
            note=note,
            details={"assessment_id": str(row.id), "level": result.level.value},
        )
    else:
        _event(
            db,
            match,
            "assessed",
            actor=actor,
            side="provider",
            note=note,
            details={"assessment_id": str(row.id), "level": result.level.value},
        )
    return row


def lower_remediation_priority(
    db: Session,
    audit: Audit,
    match: VulnerabilityMatch,
    priority: RemediationPriority,
    note: str,
    actor: uuid.UUID,
    details: dict[str, Any],
) -> RemediationPriority:
    """Sprint 11: an upheld contestation lowers the remediation priority (a human choice
    with a justification, as when the remediation was required). The calculated risk
    score and its assessment do not change. Returns the previous priority."""
    require_open(audit, report_stage=True)
    rem = db.scalar(select(Remediation).where(Remediation.match_id == match.id).with_for_update())
    if rem is None:
        raise _err("contestation.no_remediation")
    previous = rem.priority
    if not lower_priority(previous, priority):
        raise _err("contestation.not_lower", status.HTTP_422_UNPROCESSABLE_CONTENT)
    rem.priority = priority
    rem.priority_basis = {
        **rem.priority_basis,
        "overridden": True,
        "justification": note,
        **details,
    }
    _event(
        db,
        match,
        "priority_changed",
        actor=actor,
        side="provider",
        note=note,
        details={"from": previous.value, "to": priority.value, **details},
    )
    return previous


def latest_assessment(db: Session, match_id: uuid.UUID) -> RiskAssessment | None:
    return db.scalars(
        select(RiskAssessment)
        .where(RiskAssessment.match_id == match_id)
        .order_by(RiskAssessment.created_at.desc())
        .limit(1)
    ).first()


# ---------------------------------------------------------------------------
# Remediation & retest
# ---------------------------------------------------------------------------


def require_remediation(
    db: Session,
    audit: Audit,
    match: VulnerabilityMatch,
    actor: uuid.UUID,
    *,
    recommendation: str,
    priority: RemediationPriority | None,
    due_date: date | None,
    owner_name: str | None,
    owner_email: str | None,
    justification: str | None,
) -> Remediation:
    require_open(audit)
    followed = _followed(db, audit, match)
    if match.status != VulnStatus.RISK_ASSESSED:
        raise _err("vuln.not_assessed")
    latest = latest_assessment(db, match.id)
    assert latest is not None
    suggestion: dict[str, Any] = next(
        (j["params"] for j in latest.justification if j.get("code") == "risk.priority_suggestion"),
        {"priority": RemediationPriority.UNSET.value, "due": None},
    )
    chosen = priority or RemediationPriority(str(suggestion["priority"]))
    overridden = priority is not None and priority.value != suggestion["priority"]
    if overridden and not (justification and justification.strip()):
        raise _err("vuln.justification_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if due_date is None and suggestion.get("due"):
        due_date = date.fromisoformat(str(suggestion["due"]))
    rem = db.scalar(select(Remediation).where(Remediation.match_id == match.id))
    reopened = rem is not None
    basis = {
        "assessment_id": str(latest.id),
        "suggested": suggestion,
        "overridden": overridden,
        "justification": justification,
    }
    if rem is None:
        rem = Remediation(
            organization_id=match.organization_id,
            match_id=match.id,
            created_by_user_id=actor,
            recommendation=recommendation,
            priority=chosen,
            priority_basis=basis,
            status=RemediationStatus.OPEN,
        )
        db.add(rem)
    else:  # re-opened after a failed retest
        rem.recommendation = recommendation
        rem.priority = chosen
        rem.priority_basis = basis
        rem.status = RemediationStatus.OPEN
    rem.due_date = due_date
    rem.owner_name = owner_name
    rem.owner_email = owner_email
    db.flush()
    _move(
        db,
        match,
        VulnStatus.REMEDIATION_REQUIRED,
        "remediation_required",
        actor=actor,
        side="provider",
        note=justification,
        details={"priority": chosen.value, "due_date": due_date.isoformat() if due_date else None},
    )
    _lifecycle(
        db,
        match,
        "REOPENED" if reopened else "OPEN",
        actor,
        "provider",
        justification,
        {"priority": chosen.value},
    )
    notifications.notify(
        db,
        notifications.org_users_with(db, match.organization_id, Permission.VULN_REMEDIATE),
        NotificationKind.VULN_REMEDIATION_REQUIRED,
        dedupe_key=f"vuln_rem:{match.id}:{utcnow().isoformat()}",
        audit_id=audit.id,
        params=_labels(db, match, audit),
        link=f"/app/audits/{audit.id}/vulnerabilities/{match.id}",
        actor_id=actor,
    )
    if followed:
        fixes.from_required(db, rem, match)
    return rem


def client_update(
    db: Session,
    audit: Audit,
    match: VulnerabilityMatch,
    actor: uuid.UUID,
    *,
    new_status: RemediationStatus,
    note: str,
    declared_fixed_at: datetime | None,
    follow: bool = True,
) -> Remediation:
    """Client progress: IN_PROGRESS or DECLARED_FIXED (a declaration, not a verification).
    ``follow=False`` when the client's list itself is the caller."""
    require_open(audit)
    followed = follow and _followed(db, audit, match)
    rem = db.scalar(select(Remediation).where(Remediation.match_id == match.id))
    if rem is None:
        raise _err("vuln.no_remediation")
    if not note.strip():
        raise _err("vuln.justification_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if new_status == RemediationStatus.IN_PROGRESS:
        if match.status != VulnStatus.REMEDIATION_REQUIRED:
            raise _err("vuln.invalid_transition", current=match.status.value, target="IN_PROGRESS")
        rem.status = RemediationStatus.IN_PROGRESS
        _move(
            db,
            match,
            VulnStatus.REMEDIATION_IN_PROGRESS,
            "remediation_progress",
            actor=actor,
            side="client",
            note=note,
        )
        _lifecycle(db, match, "IN_PROGRESS", actor, "client", note)
    elif new_status == RemediationStatus.DECLARED_FIXED:
        if match.status not in (
            VulnStatus.REMEDIATION_REQUIRED,
            VulnStatus.REMEDIATION_IN_PROGRESS,
        ):
            raise _err(
                "vuln.invalid_transition", current=match.status.value, target="DECLARED_FIXED"
            )
        when = declared_fixed_at or utcnow()
        if when > utcnow() + timedelta(minutes=5):
            raise _err("vuln.declared_in_future", status.HTTP_422_UNPROCESSABLE_CONTENT)
        rem.status = RemediationStatus.DECLARED_FIXED
        rem.declared_fixed_at = when
        rem.declared_by_user_id = actor
        _move(
            db,
            match,
            VulnStatus.READY_FOR_RETEST,
            "declared_fixed",
            actor=actor,
            side="client",
            note=note,
            details={"declared_fixed_at": when.isoformat()},
        )
        # A declaration, not a verification: IMPLEMENTED, never VERIFIED.
        _lifecycle(
            db, match, "IMPLEMENTED", actor, "client", note, {"declared_fixed_at": when.isoformat()}
        )
        notifications.notify(
            db,
            notifications.team_users(
                db,
                audit.id,
                [TeamRole.LEAD_AUDITOR, TeamRole.AUDITOR, TeamRole.TECHNICAL_SPECIALIST],
            ),
            NotificationKind.VULN_READY_FOR_RETEST,
            dedupe_key=f"vuln_retest:{match.id}:{when.isoformat()}",
            audit_id=audit.id,
            params=_labels(db, match, audit),
            link=f"/app/audits/{audit.id}/vulnerabilities/{match.id}",
            actor_id=actor,
        )
    else:
        raise _err("vuln.invalid_transition", current=match.status.value, target=new_status.value)
    if followed:
        done = new_status == RemediationStatus.DECLARED_FIXED
        kind = FixUpdateKind.DONE if done else FixUpdateKind.PROGRESS
        fixes.from_progress(db, match, kind, actor, note, rem.declared_fixed_at if done else None)
    return rem


def take_back(
    db: Session, match: VulnerabilityMatch, rem: Remediation, actor: uuid.UUID, note: str
) -> None:
    """Sprint 16: the client says in its list that the fix it declared is not in place."""
    rem.status = RemediationStatus.IN_PROGRESS
    rem.declared_fixed_at = None
    rem.declared_by_user_id = None
    _move(
        db,
        match,
        VulnStatus.REMEDIATION_IN_PROGRESS,
        "declaration_withdrawn",
        actor=actor,
        side="client",
        note=note,
    )
    _lifecycle(db, match, "IN_PROGRESS", actor, "client", note)


def retest(
    db: Session,
    audit: Audit,
    match: VulnerabilityMatch,
    actor: uuid.UUID,
    *,
    result: RetestResult,
    method: RetestMethod,
    note: str,
    technical_evidence_id: uuid.UUID | None,
    document_ids: Sequence[uuid.UUID],
) -> VulnerabilityRetest:
    require_open(audit)
    followed = _followed(db, audit, match)
    if match.status != VulnStatus.READY_FOR_RETEST:
        raise _err("vuln.not_ready_for_retest")
    if not note.strip():
        raise _err("vuln.justification_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if technical_evidence_id is not None:
        ev = db.get(TechnicalEvidence, technical_evidence_id)
        if ev is None or ev.audit_id != audit.id:
            raise not_found()
    docs = []
    for doc_id in document_ids:
        doc = db.get(VulnerabilityDocument, doc_id)
        if doc is None or doc.match_id != match.id:
            raise not_found()
        if doc.scan_status != DocumentScanStatus.CLEAN:
            raise _err("vuln.document_not_clean")
        docs.append(str(doc.id))
    if result == RetestResult.FIXED and technical_evidence_id is None and not docs:
        # Closing needs proof: a patch "installed" is not a verified fix.
        raise _err("vuln.retest_evidence_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if result == RetestResult.FIXED and followed and not docs:
        # Sprint 16: what the audit collected before it ended showed the problem.
        raise _err("client_fix.evidence_older", status.HTTP_422_UNPROCESSABLE_CONTENT)
    row = VulnerabilityRetest(
        organization_id=match.organization_id,
        match_id=match.id,
        method=method,
        result=result,
        note=note.strip(),
        technical_evidence_id=technical_evidence_id,
        document_ids=docs,
        performed_by_user_id=actor,
    )
    db.add(row)
    db.flush()
    rem = db.scalar(select(Remediation).where(Remediation.match_id == match.id))
    details = {"retest_id": str(row.id), "result": result.value, "method": method.value}
    if result == RetestResult.FIXED:
        if rem:
            rem.status = RemediationStatus.VERIFIED_FIXED
            rem.verified_at = utcnow()
            rem.verified_by_user_id = actor
        _move(
            db,
            match,
            VulnStatus.RETESTED,
            "retest",
            actor=actor,
            side="provider",
            note=note,
            details=details,
        )
        _lifecycle(db, match, "VERIFIED", actor, "provider", note, details)
    elif result == RetestResult.NOT_FIXED:
        if rem:
            rem.status = RemediationStatus.NOT_FIXED
        _move(
            db,
            match,
            VulnStatus.REMEDIATION_REQUIRED,
            "retest",
            actor=actor,
            side="provider",
            note=note,
            details=details,
        )
        _lifecycle(db, match, "REOPENED", actor, "provider", note, details)
    else:
        _event(db, match, "retest", actor=actor, side="provider", note=note, details=details)
    if followed:
        fixes.from_retest(db, audit, match, row)
    return row


def close(
    db: Session, audit: Audit, match: VulnerabilityMatch, actor: uuid.UUID, note: str
) -> None:
    require_open(audit)
    if match.status != VulnStatus.RETESTED:
        raise _err("vuln.invalid_transition", current=match.status.value, target="CLOSED")
    fixed = db.scalar(
        select(VulnerabilityRetest.id)
        .where(
            VulnerabilityRetest.match_id == match.id,
            VulnerabilityRetest.result == RetestResult.FIXED,
        )
        .limit(1)
    )
    if fixed is None:
        raise _err("vuln.retest_evidence_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if not note.strip():
        raise _err("vuln.justification_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    _move(db, match, VulnStatus.CLOSED, "closed", actor=actor, side="provider", note=note)


def comment(
    db: Session, match: VulnerabilityMatch, actor: uuid.UUID, side: str, note: str
) -> VulnerabilityMatchEvent:
    if not note.strip():
        raise _err("vuln.justification_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return _event(db, match, "comment", actor=actor, side=side, note=note.strip())


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


EXCEPTION_ELIGIBLE = frozenset(
    {
        VulnStatus.CONFIRMED,
        VulnStatus.RISK_ASSESSED,
        VulnStatus.REMEDIATION_REQUIRED,
        VulnStatus.REMEDIATION_IN_PROGRESS,
    }
)


def request_exception(
    db: Session,
    audit: Audit,
    match: VulnerabilityMatch,
    actor: uuid.UUID,
    side: str,
    *,
    kind: ExceptionKind,
    reason: str,
    compensating_controls: str | None,
    responsible_name: str,
    responsible_email: str | None,
    starts_on: date,
    expires_on: date,
    review_every_days: int,
) -> VulnerabilityException:
    require_open(audit)
    if match.status not in EXCEPTION_ELIGIBLE:
        raise _err("vuln.exception_not_eligible")
    today = utcnow().date()
    if expires_on <= starts_on or expires_on <= today:
        raise _err("vuln.exception_invalid_dates", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if (expires_on - starts_on).days > MAX_EXCEPTION_DAYS:
        raise _err(
            "vuln.exception_too_long",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            days=MAX_EXCEPTION_DAYS,
        )
    if kind == ExceptionKind.COMPENSATING_CONTROL and not (compensating_controls or "").strip():
        raise _err("vuln.compensating_controls_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    pending = db.scalar(
        select(VulnerabilityException.id)
        .where(
            VulnerabilityException.match_id == match.id,
            VulnerabilityException.status.in_([ExceptionStatus.PENDING, ExceptionStatus.ACTIVE]),
        )
        .limit(1)
    )
    if pending is not None:
        raise _err("vuln.exception_exists")
    exc = VulnerabilityException(
        organization_id=match.organization_id,
        match_id=match.id,
        kind=kind,
        status=ExceptionStatus.PENDING,
        reason=reason.strip(),
        compensating_controls=compensating_controls,
        responsible_name=responsible_name,
        responsible_email=responsible_email,
        starts_on=starts_on,
        expires_on=expires_on,
        review_every_days=review_every_days,
        next_review_on=min(expires_on, starts_on + timedelta(days=review_every_days)),
        requested_by_user_id=actor,
        requested_side=side,
    )
    db.add(exc)
    db.flush()
    _event(
        db,
        match,
        "exception_requested",
        actor=actor,
        side=side,
        note=reason,
        details={
            "exception_id": str(exc.id),
            "kind": kind.value,
            "expires_on": expires_on.isoformat(),
        },
    )
    notifications.notify(
        db,
        notifications.org_users_with(db, match.organization_id, Permission.VULN_EXCEPTION_APPROVE),
        NotificationKind.VULN_EXCEPTION_REQUESTED,
        dedupe_key=f"vuln_exc_req:{exc.id}",
        audit_id=audit.id,
        params={**_labels(db, match, audit), "kind": kind.value},
        link=f"/app/audits/{audit.id}/vulnerabilities/exceptions",
        actor_id=actor,
    )
    return exc


def decide_exception(
    db: Session,
    audit: Audit,
    exc: VulnerabilityException,
    match: VulnerabilityMatch,
    actor: uuid.UUID,
    approve: bool,
    note: str,
) -> None:
    require_open(audit)
    followed = _followed(db, audit, match)
    if followed:
        db.refresh(exc)
    if exc.status != ExceptionStatus.PENDING:
        raise _err("vuln.exception_not_pending")
    if exc.requested_by_user_id == actor:
        # Four-eyes: nobody approves (or rejects) their own request.
        raise _err("vuln.exception_self_approval", status.HTTP_403_FORBIDDEN)
    if not note.strip():
        raise _err("vuln.justification_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if approve and exc.expires_on <= utcnow().date():
        raise _err("vuln.exception_invalid_dates", status.HTTP_422_UNPROCESSABLE_CONTENT)
    exc.status = ExceptionStatus.ACTIVE if approve else ExceptionStatus.REJECTED
    exc.approved_by_user_id = actor if approve else None
    exc.approved_at = utcnow() if approve else None
    exc.decision_note = note.strip()
    if not approve:
        exc.closed_at = utcnow()
    _event(
        db,
        match,
        "exception_approved" if approve else "exception_rejected",
        actor=actor,
        side="client",
        note=note,
        details={"exception_id": str(exc.id)},
    )
    if approve and exc.kind == ExceptionKind.RISK_ACCEPTANCE:
        # Four-eyes approved risk acceptance: ACCEPTED_RISK; the finding is kept.
        _lifecycle(
            db,
            match,
            "ACCEPTED_RISK",
            actor,
            "client",
            note,
            {"exception_id": str(exc.id), "exception_kind": exc.kind.value},
        )
        if followed:
            fixes.from_acceptance(db, match, exc, actor)


def revoke_exception(
    db: Session,
    exc: VulnerabilityException,
    match: VulnerabilityMatch,
    actor: uuid.UUID,
    side: str,
    note: str,
) -> None:
    audit = db.get(Audit, match.audit_id)
    assert audit is not None
    followed = _followed(db, audit, match)
    if followed:
        db.refresh(exc)
    if exc.status not in (ExceptionStatus.PENDING, ExceptionStatus.ACTIVE):
        raise _err("vuln.exception_not_active")
    accepted = exc.kind == ExceptionKind.RISK_ACCEPTANCE and exc.status == ExceptionStatus.ACTIVE
    if not note.strip():
        raise _err("vuln.justification_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    exc.status = ExceptionStatus.REVOKED
    exc.closed_at = utcnow()
    exc.decision_note = note.strip()
    needs_review(db, [match], "exception_revoked")
    _event(
        db,
        match,
        "exception_revoked",
        actor=actor,
        side=side,
        note=note,
        details={"exception_id": str(exc.id)},
    )
    _reopen_accepted(db, match, actor, side, note, exc)
    if followed and accepted:
        # No name when the audit's team revoked it: the client's history names its own people.
        fixes.from_acceptance_end(db, match, actor if side == "client" else None, side, note)


def _reopen_accepted(
    db: Session,
    match: VulnerabilityMatch,
    actor: uuid.UUID | None,
    side: str,
    note: str | None,
    exc: VulnerabilityException,
) -> None:
    """Sprint 07: an accepted risk whose exception ends is open again."""
    from app.core.operations import RemediationLifecycle

    rem = db.scalar(select(Remediation).where(Remediation.match_id == match.id))
    if rem is not None and rem.lifecycle_status == RemediationLifecycle.ACCEPTED_RISK:
        _lifecycle(db, match, "REOPENED", actor, side, note, {"exception_id": str(exc.id)})


def exception_maintenance(db: Session, today: date | None = None) -> dict[str, int]:
    """Daily: expire exceptions (back to the review queue + notify) and send reminders
    for periodic reviews. Never extends anything."""
    today = today or utcnow().date()
    expired = reminded = 0
    due = db.scalars(
        select(VulnerabilityException)
        .where(
            VulnerabilityException.status.in_([ExceptionStatus.ACTIVE, ExceptionStatus.PENDING]),
            VulnerabilityException.expires_on < today,
        )
        .order_by(VulnerabilityException.organization_id, VulnerabilityException.id)
    ).all()
    for exc in due:
        match = db.get(VulnerabilityMatch, exc.match_id)
        assert match is not None
        audit = db.get(Audit, match.audit_id)
        assert audit is not None
        entry = None
        if _followed(db, audit, match):
            db.refresh(exc)
            if exc.status not in (ExceptionStatus.ACTIVE, ExceptionStatus.PENDING):
                continue  # revoked or decided meanwhile
            entry = fixes.followed(db, match.id)
        accepted = (
            exc.kind == ExceptionKind.RISK_ACCEPTANCE and exc.status == ExceptionStatus.ACTIVE
        )
        exc.status = ExceptionStatus.EXPIRED
        exc.closed_at = utcnow()
        needs_review(db, [match], "exception_expired")
        _event(
            db,
            match,
            "exception_expired",
            actor=None,
            side="system",
            details={"exception_id": str(exc.id), "expires_on": exc.expires_on.isoformat()},
        )
        _reopen_accepted(db, match, None, "system", "exception expired", exc)
        if entry is not None and accepted:
            fixes.from_acceptance_end(db, match, None, "system", None)
        recipients: list[User] = notifications.org_users_with(
            db, match.organization_id, Permission.VULN_EXCEPTION_APPROVE
        )
        if audit.status not in TERMINAL_STATUSES:  # afterwards only the client can act
            recipients += notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
        notifications.notify(
            db,
            recipients,
            NotificationKind.VULN_EXCEPTION_EXPIRED,
            dedupe_key=f"vuln_exc_exp:{exc.id}",
            audit_id=audit.id,
            params=_labels(db, match, audit),
            link=fixes.link(entry)
            if entry
            else f"/app/audits/{audit.id}/vulnerabilities/{match.id}",
        )
        expired += 1
    reviews = db.scalars(
        select(VulnerabilityException).where(
            VulnerabilityException.status == ExceptionStatus.ACTIVE,
            VulnerabilityException.next_review_on <= today,
        )
    ).all()
    for exc in reviews:
        match = db.get(VulnerabilityMatch, exc.match_id)
        assert match is not None
        audit = db.get(Audit, match.audit_id)
        assert audit is not None
        notifications.notify(
            db,
            notifications.org_users_with(
                db, match.organization_id, Permission.VULN_EXCEPTION_APPROVE
            ),
            NotificationKind.VULN_EXCEPTION_REVIEW_DUE,
            dedupe_key=f"vuln_exc_rev:{exc.id}:{exc.next_review_on.isoformat()}",
            audit_id=audit.id,
            params=_labels(db, match, audit),
            link=fixes.link(entry)
            if audit.status == AuditStatus.COMPLETED and (entry := fixes.followed(db, match.id))
            else f"/app/audits/{audit.id}/vulnerabilities/exceptions",
        )
        _event(
            db,
            match,
            "exception_review_due",
            actor=None,
            side="system",
            details={"exception_id": str(exc.id), "review_on": exc.next_review_on.isoformat()},
        )
        exc.next_review_on = min(
            exc.expires_on, exc.next_review_on + timedelta(days=exc.review_every_days)
        )
        if exc.next_review_on <= today:
            exc.next_review_on = today + timedelta(days=exc.review_every_days)
        reminded += 1
    db.flush()
    return {"expired": expired, "review_reminders": reminded}


# ---------------------------------------------------------------------------
# Software inventory helpers
# ---------------------------------------------------------------------------


def parse_cpe_identity(cpe: str | None) -> tuple[str | None, str | None]:
    if not cpe:
        return None, None
    parts = split_cpe(cpe)
    if parts is None:
        raise _err("vuln.invalid_cpe", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return parts[3], parts[4]


def software_source_for(side: str, verified: bool) -> SoftwareSource:
    if verified:
        return SoftwareSource.AUDITOR_VERIFIED
    return SoftwareSource.CLIENT_DECLARED if side == "client" else SoftwareSource.CLIENT_DOCUMENT
