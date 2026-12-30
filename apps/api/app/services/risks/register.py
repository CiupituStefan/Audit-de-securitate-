"""The risk register of an audit (Sprint 09).

Workflow (:data:`RISK_TRANSITIONS`)::

    IDENTIFIED ─inherent rating─▶ ASSESSED ─treatment, owner, due date─▶ TREATMENT_PLANNED
        ─▶ IN_TREATMENT ─residual rating─▶ MONITORED ⇄ IN_TREATMENT
    (assessed or later) ─client owner accepts (four-eyes above the threshold)─▶ ACCEPTED
    (any open status) ─reason─▶ CLOSED

* The provider side (``risk:manage``, team-gated) records risks, chooses likelihood and
  impact, plans the treatment, links sources and reviews the client's proposals.
* The client side (``risk:respond``) comments; the risk owner proposes a treatment,
  records progress and requests an acceptance. A proposal changes nothing until the
  auditor applies it.
* Accepting a level above the methodology's threshold needs an independent reviewer of
  the team (``risk:approve``), who cannot be the person who chose the rating used.
* Levels are always read from the matrix of the methodology version frozen in the
  register. Sources only show evidence: nothing here creates, rates, accepts or closes a
  risk automatically.
* Every change is appended to ``risk_events``; every rating to ``risk_ratings``.
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import TERMINAL_STATUSES, NotificationKind, TeamRole
from app.core.rbac import Permission
from app.core.reports import ComplianceStatus
from app.core.risks import (
    ACCEPTABLE_FROM,
    CLIENT_VISIBLE_RISK,
    LEVEL_ORDER,
    OPEN_RISK,
    RISK_TRANSITIONS,
    AcceptanceStatus,
    MethodologyStatus,
    OrgRiskLevel,
    RegisterStatus,
    RiskStatus,
    SourceKind,
    Treatment,
    UpdateKind,
    UpdateStatus,
    category_keys,
    heat_map,
    level_of,
    needs_approval,
)
from app.core.technical import FindingStatus, Severity
from app.core.vuln import CLIENT_VISIBLE as VULN_CLIENT_VISIBLE
from app.core.vuln import VulnStatus
from app.db.base import utcnow
from app.models import (
    Asset,
    Audit,
    AuditQuestionnaire,
    AuditRisk,
    ComplianceAssessment,
    QuestionnaireAnswer,
    RiskAcceptance,
    RiskClientUpdate,
    RiskEvent,
    RiskMethodologyVersion,
    RiskRating,
    RiskRegister,
    RiskSource,
    TechnicalFinding,
    User,
    Vulnerability,
    VulnerabilityMatch,
)
from app.services import notifications
from app.services.operations.common import check_version, client_member, err, lock_idempotency
from app.services.questionnaires import templates as qtpl
from app.services.vuln.workflow import latest_assessment

MIN_NOTE = 5
UNPROCESSABLE = status.HTTP_422_UNPROCESSABLE_CONTENT
# Vulnerability matches the auditor confirmed (the client sees the same set).
CONFIRMED_VULN = VULN_CLIENT_VISIBLE - {VulnStatus.CLOSED}
CONFIRMED_FINDING = frozenset(
    {FindingStatus.CONFIRMED, FindingStatus.REMEDIATION_IN_PROGRESS, FindingStatus.REOPENED}
)
GAP_STATUSES = frozenset(
    {
        ComplianceStatus.NON_COMPLIANT,
        ComplianceStatus.PARTIALLY_COMPLIANT,
        ComplianceStatus.INSUFFICIENT_EVIDENCE,
    }
)
EDITABLE_FIELDS = (
    "title",
    "description",
    "threat",
    "vulnerability",
    "consequence",
    "categories",
    "asset_ids",
    "existing_controls",
    "control_refs",
    "treatment",
    "treatment_plan",
    "owner_user_id",
    "due_date",
)


def label(r: AuditRisk) -> str:
    return f"RSK-{r.number:03d}"


def link(audit: Audit) -> str:
    return f"/app/audits/{audit.id}/risks"


def log_event(
    db: Session,
    reg: RiskRegister,
    action: str,
    actor: uuid.UUID | None,
    side: str,
    *,
    risk: AuditRisk | None = None,
    from_status: str | None = None,
    to_status: str | None = None,
    note: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        RiskEvent(
            register_id=reg.id,
            risk_id=risk.id if risk else None,
            action=action,
            actor_user_id=actor,
            actor_side=side,
            from_status=from_status,
            to_status=to_status,
            note=note,
            details=details or {},
        )
    )


# --- register ---------------------------------------------------------------------------


def register_of(db: Session, audit: Audit, *, lock: bool = False) -> RiskRegister | None:
    stmt = select(RiskRegister).where(
        RiskRegister.audit_id == audit.id,
        RiskRegister.client_organization_id == audit.client_organization_id,
    )
    if lock:
        stmt = stmt.with_for_update()
    return db.scalar(stmt)


def version_of(db: Session, reg: RiskRegister) -> RiskMethodologyVersion:
    v = db.get(RiskMethodologyVersion, reg.methodology_version_id)
    assert v is not None
    return v


def create_register(
    db: Session, audit: Audit, actor: uuid.UUID, version: RiskMethodologyVersion
) -> RiskRegister:
    if (
        version.organization_id != audit.provider_organization_id
        or version.status != MethodologyStatus.PUBLISHED
    ):
        raise err("risk.invalid_methodology_version", UNPROCESSABLE)
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"rreg:{audit.id}", 0))))
    if register_of(db, audit) is not None:
        raise err("risk.register_exists")
    reg = RiskRegister(
        audit_id=audit.id,
        client_organization_id=audit.client_organization_id,
        methodology_version_id=version.id,
        status=RegisterStatus.DRAFT,
        version=1,
        created_by_user_id=actor,
    )
    db.add(reg)
    db.flush()
    log_event(
        db,
        reg,
        "create",
        actor,
        "provider",
        to_status=RegisterStatus.DRAFT.value,
        details={
            "methodology_version_id": str(version.id),
            "version_number": version.number,
            "definition_sha256": version.definition_sha256,
        },
    )
    return reg


def share(
    db: Session, audit: Audit, reg: RiskRegister, actor: uuid.UUID, expected: int | None
) -> None:
    check_version(reg.version, expected)
    if reg.status == RegisterStatus.SHARED:
        raise err("risk.register_shared")
    reg.status = RegisterStatus.SHARED
    reg.shared_at = utcnow()
    reg.shared_by_user_id = actor
    reg.version += 1
    log_event(
        db,
        reg,
        "share",
        actor,
        "provider",
        from_status=RegisterStatus.DRAFT.value,
        to_status=RegisterStatus.SHARED.value,
    )
    notifications.notify(
        db,
        notifications.org_users_with(db, audit.client_organization_id, Permission.RISK_RESPOND),
        NotificationKind.RISK_REGISTER_SHARED,
        dedupe_key=f"risk_register_shared:{reg.id}",
        audit_id=audit.id,
        params={"reference": audit.reference},
        link=link(audit),
        actor_id=actor,
    )


# --- validation of risk fields ------------------------------------------------------------


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


def _validate_fields(
    db: Session, audit: Audit, definition: dict[str, Any], fields: dict[str, Any]
) -> dict[str, Any]:
    out = dict(fields)
    for key in ("description", "threat", "vulnerability", "consequence", "existing_controls"):
        if key in out:
            out[key] = _clean(out[key])
    if "treatment_plan" in out:
        out["treatment_plan"] = _clean(out["treatment_plan"])
    if "title" in out:
        title = _clean(out["title"])
        if title is None or len(title) < 3:
            raise err("risk.invalid_title", UNPROCESSABLE)
        out["title"] = title
    if "categories" in out:
        cats = list(dict.fromkeys(out["categories"] or []))
        unknown = set(cats) - category_keys(definition)
        if unknown:
            raise err("risk.invalid_category", UNPROCESSABLE, where=",".join(sorted(unknown)))
        out["categories"] = cats
    if "asset_ids" in out:
        ids = list(dict.fromkeys(out["asset_ids"] or []))
        if ids:
            found = set(
                db.scalars(
                    select(Asset.id).where(
                        Asset.id.in_(ids),
                        Asset.audit_id == audit.id,
                        Asset.organization_id == audit.client_organization_id,
                    )
                )
            )
            if found != set(ids):
                raise err("risk.invalid_asset", UNPROCESSABLE)
        out["asset_ids"] = [str(i) for i in ids]
    if "control_refs" in out:
        known = qtpl.known_controls()
        refs: list[dict[str, str]] = []
        for ref in out["control_refs"] or []:
            fw, cid = ref.get("framework"), ref.get("control_id")
            if fw not in known or cid not in known[fw]:
                raise err("risk.invalid_control", UNPROCESSABLE, where=f"{fw}:{cid}")
            item = {"framework": fw, "control_id": cid}
            if item not in refs:
                refs.append(item)
        out["control_refs"] = refs
    if out.get("owner_user_id") is not None and (
        client_member(db, audit.client_organization_id, out["owner_user_id"]) is None
    ):
        raise err("risk.invalid_owner", UNPROCESSABLE)
    if out.get("due_date") is not None and out["due_date"] < date.today():
        raise err("risk.due_in_past", UNPROCESSABLE)
    return out


def _snapshot(r: AuditRisk, keys: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k in keys:
        v = getattr(r, k)
        if isinstance(v, date):
            v = v.isoformat()
        elif isinstance(v, uuid.UUID):
            v = str(v)
        elif hasattr(v, "value"):
            v = v.value
        out[k] = v
    return out


# --- risks: provider side ---------------------------------------------------------------


def create_risk(
    db: Session,
    audit: Audit,
    reg: RiskRegister,
    actor: uuid.UUID,
    fields: dict[str, Any],
    *,
    idempotency_key: str | None,
) -> tuple[AuditRisk, bool]:
    if idempotency_key:
        lock_idempotency(db, audit.id, actor, idempotency_key)
        existing = db.scalar(
            select(AuditRisk).where(
                AuditRisk.audit_id == audit.id,
                AuditRisk.created_by_user_id == actor,
                AuditRisk.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing, False
    definition = version_of(db, reg).definition
    values = _validate_fields(db, audit, definition, fields)
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"rsk:{audit.id}", 0))))
    number = (
        db.scalar(select(func.max(AuditRisk.number)).where(AuditRisk.audit_id == audit.id)) or 0
    ) + 1
    r = AuditRisk(
        audit_id=audit.id,
        client_organization_id=audit.client_organization_id,
        register_id=reg.id,
        number=number,
        status=RiskStatus.IDENTIFIED,
        version=1,
        idempotency_key=idempotency_key,
        created_by_user_id=actor,
        **{"categories": [], "asset_ids": [], "control_refs": [], **values},
    )
    db.add(r)
    db.flush()
    log_event(
        db,
        reg,
        "create",
        actor,
        "provider",
        risk=r,
        to_status=RiskStatus.IDENTIFIED.value,
        details=_snapshot(r, [k for k in EDITABLE_FIELDS if k in values]),
    )
    return r, True


def _require_open(r: AuditRisk) -> None:
    if r.status == RiskStatus.CLOSED:
        raise err("risk.closed")


def update_risk(
    db: Session,
    audit: Audit,
    reg: RiskRegister,
    r: AuditRisk,
    actor: uuid.UUID,
    fields: dict[str, Any],
    expected: int | None,
) -> None:
    check_version(r.version, expected)
    _require_open(r)
    definition = version_of(db, reg).definition
    values = _validate_fields(db, audit, definition, fields)
    changed = [k for k, v in values.items() if getattr(r, k) != v]
    if not changed:
        return
    before = _snapshot(r, changed)
    for k in changed:
        setattr(r, k, values[k])
    r.version += 1
    log_event(
        db,
        reg,
        "update",
        actor,
        "provider",
        risk=r,
        details={"before": before, "after": _snapshot(r, changed)},
    )
    _withdraw_pending(db, reg, r, actor, "update")


def hand_over(
    db: Session, reg: RiskRegister, r: AuditRisk, to: uuid.UUID | None, actor: uuid.UUID
) -> None:
    """The assignee left (Sprint 19): the item goes to a colleague, or to nobody."""
    details = {"from": str(r.owner_user_id), "to": str(to) if to else None}
    r.owner_user_id = to
    r.version += 1
    log_event(db, reg, "handover", actor, "client", risk=r, details=details)
    db.flush()


def _latest_rating(db: Session, r: AuditRisk, kind: str) -> RiskRating | None:
    return db.scalar(
        select(RiskRating)
        .where(RiskRating.risk_id == r.id, RiskRating.kind == kind)
        .order_by(RiskRating.created_at.desc(), RiskRating.id.desc())
        .limit(1)
    )


def rate(
    db: Session,
    reg: RiskRegister,
    r: AuditRisk,
    actor: uuid.UUID,
    *,
    kind: str,
    likelihood: int,
    impact: int,
    rationale: str,
    expected: int | None,
) -> None:
    """Record a rating chosen by a person; the level is read from the frozen matrix."""
    check_version(r.version, expected)
    _require_open(r)
    rationale = rationale.strip()
    if len(rationale) < MIN_NOTE:
        raise err("risk.rationale_required", UNPROCESSABLE)
    if kind == "residual" and r.status in (RiskStatus.IDENTIFIED, RiskStatus.ASSESSED):
        raise err("risk.residual_too_early")
    v = version_of(db, reg)
    try:
        level = level_of(v.definition, likelihood, impact)
    except ValueError:
        raise err("risk.invalid_rating", UNPROCESSABLE) from None
    db.add(
        RiskRating(
            risk_id=r.id,
            audit_id=r.audit_id,
            client_organization_id=r.client_organization_id,
            kind=kind,
            likelihood=likelihood,
            impact=impact,
            level=OrgRiskLevel(level),
            rationale=rationale,
            methodology_version_id=v.id,
            rated_by_user_id=actor,
        )
    )
    before = {
        "likelihood": getattr(r, f"{kind}_likelihood"),
        "impact": getattr(r, f"{kind}_impact"),
        "level": (lvl.value if (lvl := getattr(r, f"{kind}_level")) else None),
    }
    setattr(r, f"{kind}_likelihood", likelihood)
    setattr(r, f"{kind}_impact", impact)
    setattr(r, f"{kind}_level", OrgRiskLevel(level))
    if kind == "residual":
        r.residual_rated_by_user_id = actor
    r.version += 1
    from_status = r.status
    if kind == "inherent" and r.status == RiskStatus.IDENTIFIED:
        r.status = RiskStatus.ASSESSED
    log_event(
        db,
        reg,
        f"rate_{kind}",
        actor,
        "provider",
        risk=r,
        from_status=from_status.value if r.status != from_status else None,
        to_status=r.status.value if r.status != from_status else None,
        note=rationale,
        details={
            "before": before,
            "after": {"likelihood": likelihood, "impact": impact, "level": level},
        },
    )
    _withdraw_pending(db, reg, r, actor, f"rate_{kind}")


def transition(
    db: Session,
    reg: RiskRegister,
    r: AuditRisk,
    actor: uuid.UUID,
    target: RiskStatus,
    note: str | None,
    expected: int | None,
) -> None:
    check_version(r.version, expected)
    current = r.status
    if target not in RISK_TRANSITIONS[current]:
        raise err("risk.invalid_transition", current=current.value, target=target.value)
    note = _clean(note)
    # Closing too (Sprint 14): a risk nobody rated stays internal to the team, and the
    # database refuses any other status for it.
    if r.inherent_level is None:
        raise err("risk.rating_required", UNPROCESSABLE)
    if target == RiskStatus.TREATMENT_PLANNED:
        missing = [k for k in ("treatment", "owner_user_id", "due_date") if getattr(r, k) is None]
        if r.treatment not in (None, Treatment.ACCEPT) and not r.treatment_plan:
            missing.append("treatment_plan")
        if missing:
            raise err("risk.plan_incomplete", UNPROCESSABLE, missing=", ".join(missing))
    if target == RiskStatus.MONITORED and r.residual_level is None:
        raise err("risk.residual_required", UNPROCESSABLE)
    if target == RiskStatus.CLOSED:
        if note is None or len(note) < MIN_NOTE:
            raise err("risk.reason_required", UNPROCESSABLE)
        r.closed_reason = note
    r.status = target
    r.version += 1
    log_event(
        db,
        reg,
        "status",
        actor,
        "provider",
        risk=r,
        from_status=current.value,
        to_status=target.value,
        note=note,
    )
    _withdraw_pending(db, reg, r, actor, "status")


# --- sources ------------------------------------------------------------------------------


def _source_label(db: Session, audit: Audit, kind: SourceKind, source_id: uuid.UUID) -> str:
    """Validates that the source belongs to this audit and is eligible; returns its label."""
    if kind == SourceKind.VULNERABILITY:
        m = db.scalar(
            select(VulnerabilityMatch).where(
                VulnerabilityMatch.id == source_id,
                VulnerabilityMatch.audit_id == audit.id,
                VulnerabilityMatch.organization_id == audit.client_organization_id,
            )
        )
        if m is None or m.status not in CONFIRMED_VULN:
            raise err("risk.invalid_source", UNPROCESSABLE)
        vuln = db.get(Vulnerability, m.vulnerability_id)
        asset = db.get(Asset, m.asset_id)
        return f"{vuln.cve_id if vuln else 'CVE'} — {asset.name if asset else ''}".strip(" —")
    if kind == SourceKind.FINDING:
        f = db.scalar(
            select(TechnicalFinding).where(
                TechnicalFinding.id == source_id,
                TechnicalFinding.audit_id == audit.id,
                TechnicalFinding.organization_id == audit.client_organization_id,
            )
        )
        if f is None or f.status not in CONFIRMED_FINDING:
            raise err("risk.invalid_source", UNPROCESSABLE)
        return f"{f.external_title or f.rule_id} — {f.target}"[:300]
    if kind == SourceKind.COMPLIANCE:
        a = db.scalar(
            select(ComplianceAssessment).where(
                ComplianceAssessment.id == source_id,
                ComplianceAssessment.audit_id == audit.id,
                ComplianceAssessment.organization_id == audit.client_organization_id,
            )
        )
        if a is None or a.status not in GAP_STATUSES:
            raise err("risk.invalid_source", UNPROCESSABLE)
        return f"{a.framework} {a.control_id} — {a.status.value}"
    if kind == SourceKind.DOCUMENT:
        # Sprint 10: a library version actively shared with this audit.
        from app.services.library.engagement import share_label

        text = share_label(db, audit, source_id)
        if text is None:
            raise err("risk.invalid_source", UNPROCESSABLE)
        return text
    ans = db.scalar(
        select(QuestionnaireAnswer).where(
            QuestionnaireAnswer.id == source_id,
            QuestionnaireAnswer.audit_id == audit.id,
            QuestionnaireAnswer.client_organization_id == audit.client_organization_id,
        )
    )
    if ans is None or ans.review_status is None:
        raise err("risk.invalid_source", UNPROCESSABLE)
    q = db.get(AuditQuestionnaire, ans.questionnaire_id)
    return f"QST-{q.number:03d} · {ans.question_key}" if q else ans.question_key


def add_source(
    db: Session,
    audit: Audit,
    reg: RiskRegister,
    r: AuditRisk,
    actor: uuid.UUID,
    kind: SourceKind,
    source_id: uuid.UUID,
    note: str | None,
) -> RiskSource:
    _require_open(r)
    text = _source_label(db, audit, kind, source_id)
    exists = db.scalar(
        select(RiskSource).where(
            RiskSource.risk_id == r.id,
            RiskSource.kind == kind,
            RiskSource.source_id == source_id,
            RiskSource.removed_at.is_(None),
        )
    )
    if exists is not None:
        raise err("risk.source_exists")
    s = RiskSource(
        risk_id=r.id,
        audit_id=r.audit_id,
        client_organization_id=r.client_organization_id,
        kind=kind,
        source_id=source_id,
        label=text,
        note=_clean(note),
        added_by_user_id=actor,
    )
    db.add(s)
    db.flush()
    # The link is evidence only: the risk's ratings, level and status are untouched.
    log_event(
        db,
        reg,
        "source_add",
        actor,
        "provider",
        risk=r,
        details={"kind": kind.value, "source_id": str(source_id), "label": text},
    )
    return s


def remove_source(
    db: Session, reg: RiskRegister, r: AuditRisk, s: RiskSource, actor: uuid.UUID
) -> None:
    if s.removed_at is not None:
        return
    s.removed_at = utcnow()
    s.removed_by_user_id = actor
    log_event(
        db,
        reg,
        "source_remove",
        actor,
        "provider",
        risk=r,
        details={"kind": s.kind.value, "source_id": str(s.source_id), "label": s.label},
    )


def sources_of(db: Session, risk_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[RiskSource]]:
    out: dict[uuid.UUID, list[RiskSource]] = {rid: [] for rid in risk_ids}
    if not risk_ids:
        return out
    for s in db.scalars(
        select(RiskSource)
        .where(RiskSource.risk_id.in_(risk_ids), RiskSource.removed_at.is_(None))
        .order_by(RiskSource.added_at)
    ):
        out[s.risk_id].append(s)
    return out


def client_visible_source(db: Session, s: RiskSource) -> bool:
    """The client sees confirmed vulnerabilities, its own reviewed answers and its own
    shared documents only."""
    if s.kind in (SourceKind.QUESTIONNAIRE_ANSWER, SourceKind.DOCUMENT):
        return True
    if s.kind == SourceKind.VULNERABILITY:
        m = db.get(VulnerabilityMatch, s.source_id)
        return m is not None and m.status in VULN_CLIENT_VISIBLE
    return False


def suggestions(db: Session, audit: Audit) -> list[dict[str, Any]]:
    """Possible risks for the auditor: confirmed high / critical vulnerabilities and
    findings, and compliance gaps, not yet linked to a risk. Nothing is created here."""
    linked = {
        (k.value, sid)
        for k, sid in db.execute(
            select(RiskSource.kind, RiskSource.source_id).where(
                RiskSource.audit_id == audit.id, RiskSource.removed_at.is_(None)
            )
        )
    }
    out: list[dict[str, Any]] = []
    matches = db.scalars(
        select(VulnerabilityMatch).where(
            VulnerabilityMatch.audit_id == audit.id,
            VulnerabilityMatch.organization_id == audit.client_organization_id,
            VulnerabilityMatch.status.in_(CONFIRMED_VULN),
        )
    )
    for m in matches:
        if (SourceKind.VULNERABILITY.value, m.id) in linked:
            continue
        ra = latest_assessment(db, m.id)
        level = ra.level.value if ra else None
        if level not in ("CRITICAL", "HIGH"):
            continue
        out.append(
            {
                "kind": SourceKind.VULNERABILITY.value,
                "source_id": m.id,
                "label": _source_label(db, audit, SourceKind.VULNERABILITY, m.id),
                "level": level,
            }
        )
    findings = db.scalars(
        select(TechnicalFinding).where(
            TechnicalFinding.audit_id == audit.id,
            TechnicalFinding.organization_id == audit.client_organization_id,
            TechnicalFinding.status.in_(CONFIRMED_FINDING),
            TechnicalFinding.severity.in_([Severity.CRITICAL, Severity.HIGH]),
        )
    )
    for f in findings:
        if (SourceKind.FINDING.value, f.id) in linked:
            continue
        out.append(
            {
                "kind": SourceKind.FINDING.value,
                "source_id": f.id,
                "label": f"{f.external_title or f.rule_id} — {f.target}"[:300],
                "level": f.severity.value.upper(),
            }
        )
    # Only the latest assessment of each control counts.
    latest: dict[tuple[str, str], ComplianceAssessment] = {}
    for a in db.scalars(
        select(ComplianceAssessment)
        .where(
            ComplianceAssessment.audit_id == audit.id,
            ComplianceAssessment.organization_id == audit.client_organization_id,
        )
        .order_by(ComplianceAssessment.assessed_at, ComplianceAssessment.id)
    ):
        latest[(a.framework, a.control_id)] = a
    for a in latest.values():
        if a.status not in GAP_STATUSES or (SourceKind.COMPLIANCE.value, a.id) in linked:
            continue
        out.append(
            {
                "kind": SourceKind.COMPLIANCE.value,
                "source_id": a.id,
                "label": f"{a.framework} {a.control_id} — {a.status.value}",
                "level": a.status.value,
            }
        )
    return out


# --- acceptance (four-eyes) ---------------------------------------------------------------


def effective_level(r: AuditRisk) -> OrgRiskLevel | None:
    return r.residual_level or r.inherent_level


def pending_acceptance(db: Session, r: AuditRisk) -> RiskAcceptance | None:
    return db.scalar(
        select(RiskAcceptance).where(
            RiskAcceptance.risk_id == r.id, RiskAcceptance.status == AcceptanceStatus.PENDING
        )
    )


def _withdraw_pending(
    db: Session, reg: RiskRegister, r: AuditRisk, actor: uuid.UUID, reason: str
) -> None:
    """A pending acceptance no longer describes the risk once it changed."""
    p = pending_acceptance(db, r)
    if p is None:
        return
    p.status = AcceptanceStatus.WITHDRAWN
    log_event(
        db,
        reg,
        "acceptance_withdrawn",
        actor,
        "provider",
        risk=r,
        details={"acceptance_id": str(p.id), "reason": reason},
    )


def _reviewers(db: Session, audit: Audit) -> list[User]:
    return [
        u
        for u in notifications.team_users(db, audit.id, [TeamRole.REVIEWER])
        if u.id != audit.lead_auditor_id
    ]


def _params(audit: Audit, r: AuditRisk) -> dict[str, str]:
    return {"reference": audit.reference, "risk": label(r), "title": r.title}


def request_acceptance(
    db: Session,
    audit: Audit,
    reg: RiskRegister,
    r: AuditRisk,
    actor: uuid.UUID,
    *,
    justification: str,
    review_until: date | None,
    expected: int | None,
) -> RiskAcceptance:
    check_version(r.version, expected)
    if r.owner_user_id != actor:
        raise err("risk.not_owner", status.HTTP_403_FORBIDDEN)
    if r.status not in ACCEPTABLE_FROM:
        raise err("risk.not_acceptable", current=r.status.value)
    justification = justification.strip()
    if len(justification) < MIN_NOTE:
        raise err("risk.justification_required", UNPROCESSABLE)
    if review_until is not None and review_until <= date.today():
        raise err("risk.review_in_past", UNPROCESSABLE)
    if pending_acceptance(db, r) is not None:
        raise err("risk.acceptance_pending")
    level = effective_level(r)
    assert level is not None  # ACCEPTABLE_FROM implies an inherent rating
    definition = version_of(db, reg).definition
    approval = needs_approval(definition, level.value)
    acc = RiskAcceptance(
        risk_id=r.id,
        audit_id=r.audit_id,
        client_organization_id=r.client_organization_id,
        level=level,
        requires_approval=approval,
        justification=justification,
        review_until=review_until,
        status=AcceptanceStatus.PENDING if approval else AcceptanceStatus.APPROVED,
        requested_by_user_id=actor,
        decided_at=None if approval else utcnow(),
    )
    db.add(acc)
    db.flush()
    log_event(
        db,
        reg,
        "acceptance_request",
        actor,
        "client",
        risk=r,
        note=justification,
        details={
            "acceptance_id": str(acc.id),
            "level": level.value,
            "threshold": definition["acceptance_threshold"],
            "requires_approval": approval,
        },
    )
    if approval:
        r.version += 1
        notifications.notify(
            db,
            _reviewers(db, audit),
            NotificationKind.RISK_ACCEPTANCE_REQUESTED,
            dedupe_key=f"risk_acceptance_requested:{acc.id}",
            audit_id=audit.id,
            params=_params(audit, r),
            link=link(audit),
            actor_id=actor,
        )
    else:
        _accept(db, reg, r, actor, "client", acc)
    return acc


def _accept(
    db: Session,
    reg: RiskRegister,
    r: AuditRisk,
    actor: uuid.UUID,
    side: str,
    acc: RiskAcceptance,
) -> None:
    current = r.status
    r.status = RiskStatus.ACCEPTED
    r.version += 1
    log_event(
        db,
        reg,
        "status",
        actor,
        side,
        risk=r,
        from_status=current.value,
        to_status=RiskStatus.ACCEPTED.value,
        details={"acceptance_id": str(acc.id), "level": acc.level.value},
    )


def decide_acceptance(
    db: Session,
    audit: Audit,
    reg: RiskRegister,
    r: AuditRisk,
    actor: uuid.UUID,
    *,
    approve: bool,
    note: str | None,
) -> RiskAcceptance:
    acc = pending_acceptance(db, r)
    if acc is None:
        raise err("risk.no_pending_acceptance")
    note = _clean(note)
    if not approve and (note is None or len(note) < MIN_NOTE):
        raise err("risk.note_required", UNPROCESSABLE)
    # Four-eyes: neither the requester nor the person who chose the rating being
    # accepted may decide.
    kind = "residual" if r.residual_level is not None else "inherent"
    rating = _latest_rating(db, r, kind)
    if actor == acc.requested_by_user_id or (rating and rating.rated_by_user_id == actor):
        raise err("risk.four_eyes", status.HTTP_403_FORBIDDEN)
    acc.status = AcceptanceStatus.APPROVED if approve else AcceptanceStatus.REJECTED
    acc.decided_by_user_id = actor
    acc.decided_at = utcnow()
    acc.decision_note = note
    log_event(
        db,
        reg,
        "acceptance_decision",
        actor,
        "provider",
        risk=r,
        note=note,
        details={"acceptance_id": str(acc.id), "decision": acc.status.value},
    )
    if approve:
        _accept(db, reg, r, actor, "provider", acc)
    else:
        r.version += 1
    owner = db.get(User, acc.requested_by_user_id)
    notifications.notify(
        db,
        [owner] if owner else [],
        NotificationKind.RISK_ACCEPTANCE_DECIDED,
        dedupe_key=f"risk_acceptance_decided:{acc.id}",
        audit_id=audit.id,
        params={**_params(audit, r), "decision": acc.status.value},
        link=link(audit),
        actor_id=actor,
    )
    return acc


def acceptances_of(db: Session, r: AuditRisk) -> list[RiskAcceptance]:
    return list(
        db.scalars(
            select(RiskAcceptance)
            .where(RiskAcceptance.risk_id == r.id)
            .order_by(RiskAcceptance.requested_at)
        )
    )


# --- client updates -----------------------------------------------------------------------


def client_update(
    db: Session,
    audit: Audit,
    reg: RiskRegister,
    r: AuditRisk,
    actor: uuid.UUID,
    *,
    kind: UpdateKind,
    body: str,
    proposed_treatment: Treatment | None,
    proposed_due_date: date | None,
) -> RiskClientUpdate:
    _require_open(r)
    body = body.strip()
    if len(body) < 2:
        raise err("risk.update_empty", UNPROCESSABLE)
    if kind != UpdateKind.COMMENT and r.owner_user_id != actor:
        raise err("risk.not_owner", status.HTTP_403_FORBIDDEN)
    if kind == UpdateKind.TREATMENT_PROPOSAL:
        if proposed_treatment is None:
            raise err("risk.treatment_required", UNPROCESSABLE)
        if proposed_due_date is not None and proposed_due_date < date.today():
            raise err("risk.due_in_past", UNPROCESSABLE)
    else:
        proposed_treatment, proposed_due_date = None, None
    u = RiskClientUpdate(
        risk_id=r.id,
        audit_id=r.audit_id,
        client_organization_id=r.client_organization_id,
        kind=kind,
        body=body,
        proposed_treatment=proposed_treatment,
        proposed_due_date=proposed_due_date,
        status=UpdateStatus.OPEN if kind == UpdateKind.TREATMENT_PROPOSAL else UpdateStatus.NOTED,
        author_user_id=actor,
    )
    db.add(u)
    db.flush()
    log_event(
        db,
        reg,
        f"client_{kind.value}",
        actor,
        "client",
        risk=r,
        details={"update_id": str(u.id)},
    )
    notifications.notify(
        db,
        notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR]),
        NotificationKind.RISK_UPDATE_SUBMITTED,
        dedupe_key=f"risk_update_submitted:{u.id}",
        audit_id=audit.id,
        params=_params(audit, r),
        link=link(audit),
        actor_id=actor,
    )
    return u


def review_update(
    db: Session,
    reg: RiskRegister,
    r: AuditRisk,
    u: RiskClientUpdate,
    actor: uuid.UUID,
    *,
    apply: bool,
    note: str | None,
    expected: int | None,
) -> None:
    check_version(r.version, expected)
    if u.status != UpdateStatus.OPEN:
        raise err("risk.update_not_open")
    note = _clean(note)
    if not apply and (note is None or len(note) < MIN_NOTE):
        raise err("risk.note_required", UNPROCESSABLE)
    if apply:
        _require_open(r)
        if u.proposed_due_date is not None and u.proposed_due_date < date.today():
            raise err("risk.due_in_past", UNPROCESSABLE)
        before = _snapshot(r, ["treatment", "treatment_plan", "due_date"])
        r.treatment = u.proposed_treatment
        r.treatment_plan = u.body
        if u.proposed_due_date is not None:
            r.due_date = u.proposed_due_date
        r.version += 1
        log_event(
            db,
            reg,
            "update",
            actor,
            "provider",
            risk=r,
            details={
                "before": before,
                "after": _snapshot(r, ["treatment", "treatment_plan", "due_date"]),
                "from_update": str(u.id),
            },
        )
        _withdraw_pending(db, reg, r, actor, "update")
    u.status = UpdateStatus.APPLIED if apply else UpdateStatus.DECLINED
    u.reviewed_by_user_id = actor
    u.reviewed_at = utcnow()
    u.review_note = note
    log_event(
        db,
        reg,
        "client_update_review",
        actor,
        "provider",
        risk=r,
        note=note,
        details={"update_id": str(u.id), "decision": u.status.value},
    )


def updates_of(db: Session, r: AuditRisk) -> list[RiskClientUpdate]:
    return list(
        db.scalars(
            select(RiskClientUpdate)
            .where(RiskClientUpdate.risk_id == r.id)
            .order_by(RiskClientUpdate.created_at)
        )
    )


# --- reading ------------------------------------------------------------------------------


def risks_of(db: Session, reg: RiskRegister, *, client: bool = False) -> list[AuditRisk]:
    stmt = select(AuditRisk).where(
        AuditRisk.register_id == reg.id, AuditRisk.audit_id == reg.audit_id
    )
    if client:
        stmt = stmt.where(AuditRisk.status.in_(CLIENT_VISIBLE_RISK))
    return list(db.scalars(stmt.order_by(AuditRisk.number)))


def ratings_of(db: Session, r: AuditRisk) -> list[RiskRating]:
    return list(
        db.scalars(
            select(RiskRating)
            .where(RiskRating.risk_id == r.id)
            .order_by(RiskRating.created_at, RiskRating.id)
        )
    )


def history(db: Session, reg: RiskRegister, r: AuditRisk | None = None) -> list[RiskEvent]:
    stmt = select(RiskEvent).where(RiskEvent.register_id == reg.id)
    if r is not None:
        stmt = stmt.where(RiskEvent.risk_id == r.id)
    return list(db.scalars(stmt.order_by(RiskEvent.created_at, RiskEvent.id)))


def maps(definition: dict[str, Any], risks: list[AuditRisk]) -> dict[str, Any]:
    inherent = [
        (r.inherent_likelihood, r.inherent_impact)
        for r in risks
        if r.inherent_likelihood is not None
        and r.inherent_impact is not None
        and r.status != RiskStatus.CLOSED
    ]
    residual = [
        (r.residual_likelihood, r.residual_impact)
        for r in risks
        if r.residual_likelihood is not None
        and r.residual_impact is not None
        and r.status != RiskStatus.CLOSED
    ]
    return {"inherent": heat_map(definition, inherent), "residual": heat_map(definition, residual)}


def level_counts(risks: list[AuditRisk]) -> dict[str, int]:
    out = {lvl.value: 0 for lvl in OrgRiskLevel}
    for r in risks:
        lvl = effective_level(r)
        if lvl is not None and r.status in OPEN_RISK:
            out[lvl.value] += 1
    return out


# --- reports, dashboards, maintenance -----------------------------------------------------


def snapshot_section(db: Session, audit: Audit) -> dict[str, Any] | None:
    """The risk register for the report snapshot: assessed risks only, with the frozen
    methodology; ``None`` when the audit has no register."""
    from app.services.risks.following import origins

    reg = register_of(db, audit)
    if reg is None:
        return None
    v = version_of(db, reg)
    risks = risks_of(db, reg, client=True)
    srcs = sources_of(db, [r.id for r in risks])
    carried = origins(db, audit)
    owners = {
        u.id: u.full_name
        for u in db.scalars(
            select(User).where(User.id.in_([r.owner_user_id for r in risks if r.owner_user_id]))
        )
    }
    return {
        "methodology": {
            "title": v.definition["title"],
            "version": v.number,
            "sha256": v.definition_sha256,
            "likelihood": v.definition["likelihood"],
            "impact": v.definition["impact"],
            "matrix": v.definition["matrix"],
            "categories": v.definition["categories"],
            "acceptance_threshold": v.definition["acceptance_threshold"],
        },
        "status": reg.status.value,
        "maps": maps(v.definition, risks),
        "counts": level_counts(risks),
        "risks": [
            {
                "label": label(r),
                "title": r.title,
                "description": r.description,
                "threat": r.threat,
                "vulnerability": r.vulnerability,
                "consequence": r.consequence,
                "categories": r.categories,
                "existing_controls": r.existing_controls,
                "control_refs": r.control_refs,
                "inherent": (
                    {
                        "likelihood": r.inherent_likelihood,
                        "impact": r.inherent_impact,
                        "level": r.inherent_level.value,
                    }
                    if r.inherent_level
                    else None
                ),
                "residual": (
                    {
                        "likelihood": r.residual_likelihood,
                        "impact": r.residual_impact,
                        "level": r.residual_level.value,
                    }
                    if r.residual_level
                    else None
                ),
                "treatment": r.treatment.value if r.treatment else None,
                "treatment_plan": r.treatment_plan,
                "owner": owners.get(r.owner_user_id) if r.owner_user_id else None,
                "due_date": r.due_date.isoformat() if r.due_date else None,
                "status": r.status.value,
                "sources": [{"kind": s.kind.value, "label": s.label} for s in srcs.get(r.id, [])],
                # Sprint 14: the entry of the client's list this risk assesses again.
                "earlier": carried.get(r.id),
            }
            for r in risks
        ],
    }


def open_counts_for_audits(db: Session, audit_ids: list[uuid.UUID]) -> dict[str, int]:
    """Dashboard counters across audits."""
    if not audit_ids:
        return {"risks_open": 0, "risks_high": 0, "risk_treatments_overdue": 0}
    r = AuditRisk
    high = [lvl for lvl in OrgRiskLevel if LEVEL_ORDER[lvl.value] >= 2]
    total, high_n, overdue = db.execute(
        select(
            func.count(),
            # as in ``effective_level``
            func.count().filter(func.coalesce(r.residual_level, r.inherent_level).in_(high)),
            func.count().filter(
                r.due_date < date.today(),
                r.status.in_([RiskStatus.TREATMENT_PLANNED, RiskStatus.IN_TREATMENT]),
            ),
        ).where(r.audit_id.in_(audit_ids), r.status.in_(OPEN_RISK))
    ).one()
    return {"risks_open": total, "risks_high": high_n, "risk_treatments_overdue": overdue}


def pending_acceptances_for(db: Session, audit_ids: list[uuid.UUID]) -> int:
    if not audit_ids:
        return 0
    return int(
        db.scalar(
            select(func.count())
            .select_from(RiskAcceptance)
            .where(
                RiskAcceptance.audit_id.in_(audit_ids),
                RiskAcceptance.status == AcceptanceStatus.PENDING,
            )
        )
        or 0
    )


def due_reminders(db: Session, today: date) -> int:
    """Treatment due dates within a day: notify the owner and the lead, once per date."""
    sent = 0
    rows = db.scalars(
        select(AuditRisk)
        .join(Audit, Audit.id == AuditRisk.audit_id)
        .where(
            AuditRisk.status.in_([RiskStatus.TREATMENT_PLANNED, RiskStatus.IN_TREATMENT]),
            AuditRisk.due_date.is_not(None),
            AuditRisk.due_date <= today + timedelta(days=1),
            # Sprint 14: once the audit has ended nobody can act in its register; the
            # client's own list sends the reminders.
            Audit.status.not_in(list(TERMINAL_STATUSES)),
        )
        .with_for_update(skip_locked=True, of=AuditRisk)
    )
    for r in rows:
        if r.due_notified_on == r.due_date:
            continue
        audit = db.get(Audit, r.audit_id)
        reg = db.get(RiskRegister, r.register_id)
        if audit is None or reg is None:
            continue
        recipients = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
        if reg.status == RegisterStatus.SHARED and r.owner_user_id:
            owner = client_member(db, audit.client_organization_id, r.owner_user_id)
            if owner:
                recipients.append(owner)
        assert r.due_date is not None
        notifications.notify(
            db,
            recipients,
            NotificationKind.RISK_TREATMENT_DUE,
            dedupe_key=f"risk_treatment_due:{r.id}:{r.due_date.isoformat()}",
            audit_id=audit.id,
            params={**_params(audit, r), "due": r.due_date.isoformat()},
            link=link(audit),
        )
        r.due_notified_on = r.due_date
        sent += 1
    return sent
