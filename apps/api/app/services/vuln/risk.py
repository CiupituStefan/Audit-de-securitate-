"""CYBERAUDIT PRO internal risk engine (``cyberaudit-risk/1`` and ``/2``).

NOT an international standard and not CVSS: the CVSS base score describes the
vulnerability; this score estimates the risk *for this asset of this organisation*.
The full method, weights and thresholds are in docs/RISK_SCORING_METHODOLOGY.md and in
the active ``risk_models`` row; the computation is a pure function of
``(inputs, config)`` so any stored evaluation can be recomputed and compared.

    score = min(max_score, cvss_base * threat * exposure * asset_impact * compensating)

* CVSS missing / invalid  -> level UNKNOWN, no score (never 0);
* too much context missing -> level INSUFFICIENT_DATA, no score (the provisional value
  stays visible in the factors);
* CVSS, EPSS, KEV, the internal score and the confidence are always reported apart.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from app.core.vuln import RemediationPriority, RiskLevel
from app.services.vuln.nvd import canonical_sha256

_CONF = ["low", "medium", "high"]
_IMPACT_ORDER = ["low", "medium", "high", "critical"]
CONTEXT_FACTORS = ("exposure", "business_impact", "epss", "kev_status")


@dataclass(frozen=True)
class RiskInputs:
    """Everything the engine looks at, as plain JSON-able values (stored verbatim)."""

    cve_id: str
    cvss_version: str | None
    cvss_base_score: str | None  # decimal as text, exactly as published
    cvss_vector: str | None
    cvss_validation: str
    epss_score: str | None
    epss_date: str | None
    kev_listed: bool
    kev_known: bool  # a KEV catalogue has been synchronised at least once
    kev_due_date: str | None
    exposure: str
    criticality: str
    impacts: dict[str, str]  # operational, financial, ... -> unknown/low/.../critical
    compensating_control_exception: str | None  # id of an ACTIVE approved exception
    risk_accepted_exception: str | None  # informative only: accepted ≠ reduced
    match_class: str
    match_confidence: str
    evidence_age_days: int | None
    epss_age_days: int | None
    kev_age_days: int | None
    fix_reference: str  # "patch_reference_published" | "unknown" (informative)
    assessed_on: str  # ISO date, used for due-date suggestions
    # Sprint 05.1 (model v2). Optional and left out of the stored inputs / hash when
    # None, so that every v1 evaluation keeps reproducing byte for byte.
    compensating_control_verified: bool | None = None
    match_status: str | None = None

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in _OPTIONAL_INPUTS:
            if data.get(key) is None:
                data.pop(key, None)
        return data


_OPTIONAL_INPUTS = ("compensating_control_verified", "match_status")
# Statuses in which an auditor has confirmed the match (assessments are only saved there).
_CONFIRMED_STATUSES = frozenset(
    {
        "CONFIRMED",
        "RISK_ASSESSED",
        "REMEDIATION_REQUIRED",
        "REMEDIATION_IN_PROGRESS",
        "READY_FOR_RETEST",
        "RETESTED",
        "CLOSED",
    }
)


@dataclass
class RiskResult:
    engine_version: str
    score: Decimal | None
    level: RiskLevel
    confidence: str
    missing: list[str]
    factors: list[dict[str, Any]]
    justification: list[dict[str, Any]]
    priority: RemediationPriority
    suggested_due_date: str | None
    inputs_sha256: str = ""
    provisional_score: Decimal | None = field(default=None)
    # Model v2: preview of a match not confirmed by an auditor (no priority suggested).
    provisional: bool = False
    # The product exceeded max_score and was capped (scores at the cap are not ordered).
    saturated: bool = False


def _d(value: float | str) -> Decimal:
    return Decimal(str(value))


def _down(conf: str, steps: int = 1) -> str:
    return _CONF[max(0, _CONF.index(conf) - steps)] if conf in _CONF else "low"


def _level(score: Decimal, config: dict[str, Any]) -> RiskLevel:
    for t in config["thresholds"]:
        if score >= _d(t["min"]):
            return RiskLevel(t["level"])
    return RiskLevel.NONE


_LEVEL_RANK = [RiskLevel.NONE, RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]


def compute(inputs: RiskInputs, config: dict[str, Any], model_version: int) -> RiskResult:
    engine = f"{config['engine']}+model{model_version}"
    factors: list[dict[str, Any]] = []
    why: list[dict[str, Any]] = []
    missing: list[str] = []

    # --- CVSS (the only mandatory input) ---------------------------------------
    cvss = _d(inputs.cvss_base_score) if inputs.cvss_base_score is not None else None
    usable_cvss = cvss is not None and inputs.cvss_validation in ("valid", "score_mismatch")
    factors.append(
        {
            "name": "cvss_base",
            "value": inputs.cvss_base_score,
            "version": inputs.cvss_version,
            "validation": inputs.cvss_validation,
        }
    )

    # --- threat ----------------------------------------------------------------
    threat = _d(config["threat"]["default"])
    threat_reason = "default"
    epss_stale = bool(
        config.get("epss_stale_not_used")
        and inputs.epss_score is not None
        and inputs.epss_age_days is not None
        and inputs.epss_age_days > config["stale_feed_days"]["epss"]
    )
    if epss_stale:
        # v2: an outdated probability is not evidence of current exploitation activity.
        missing.append("epss")
        why.append({"code": "risk.epss_stale_ignored", "params": {"days": inputs.epss_age_days}})
    if inputs.kev_listed:
        threat, threat_reason = _d(config["threat"]["kev"]), "kev_listed"
        why.append({"code": "risk.kev_listed", "params": {"due": inputs.kev_due_date}})
    elif inputs.epss_score is not None and not epss_stale:
        epss = _d(inputs.epss_score)
        for band in config["threat"]["epss_bands"]:
            if epss >= _d(band["min"]):
                threat, threat_reason = _d(band["factor"]), f"epss>={band['min']}"
                break
        why.append({"code": "risk.epss", "params": {"epss": inputs.epss_score}})
    if inputs.epss_score is None:
        missing.append("epss")
        why.append({"code": "risk.epss_missing", "params": {}})
    if not inputs.kev_known:
        missing.append("kev_status")
        why.append({"code": "risk.kev_unknown", "params": {}})
    factors.append({"name": "threat", "factor": str(threat), "reason": threat_reason})

    # --- exposure --------------------------------------------------------------
    exposure = _d(config["exposure"].get(inputs.exposure, config["exposure"]["unknown"]))
    if inputs.exposure == "unknown":
        missing.append("exposure")
        why.append({"code": "risk.exposure_unknown", "params": {}})
    else:
        why.append({"code": "risk.exposure", "params": {"exposure": inputs.exposure}})
    factors.append({"name": "exposure", "factor": str(exposure), "value": inputs.exposure})

    # --- asset impact ----------------------------------------------------------
    known = [v for v in inputs.impacts.values() if v in _IMPACT_ORDER]
    if not known:
        missing.append("business_impact")
        why.append({"code": "risk.business_impact_unknown", "params": {}})
    candidates = [*known, inputs.criticality] if inputs.criticality in _IMPACT_ORDER else known
    top = max(candidates, key=_IMPACT_ORDER.index) if candidates else "unknown"
    impact = _d(config["asset_impact"].get(top, config["asset_impact"]["unknown"]))
    factors.append({"name": "asset_impact", "factor": str(impact), "value": top})
    why.append({"code": "risk.asset_impact", "params": {"level": top}})

    # --- compensating controls -------------------------------------------------
    comp = _d(1)
    control_unverified = bool(
        inputs.compensating_control_exception
        and config.get("compensating_control_requires_verification")
        and not inputs.compensating_control_verified
    )
    if control_unverified:
        # v2: declared / approved by the client but not verified by an auditor.
        why.append(
            {
                "code": "risk.compensating_control_unverified",
                "params": {"exception": inputs.compensating_control_exception},
            }
        )
    elif inputs.compensating_control_exception:
        comp = _d(config["compensating_control"])
        why.append(
            {
                "code": "risk.compensating_control",
                "params": {"exception": inputs.compensating_control_exception},
            }
        )
    comp_factor: dict[str, Any] = {"name": "compensating_control", "factor": str(comp)}
    if config.get("compensating_control_requires_verification"):
        comp_factor["verified"] = bool(inputs.compensating_control_verified)
    factors.append(comp_factor)
    if inputs.risk_accepted_exception:
        why.append(
            {"code": "risk.risk_accepted", "params": {"exception": inputs.risk_accepted_exception}}
        )
    factors.append({"name": "fix_reference", "value": inputs.fix_reference, "affects_score": False})

    # --- confidence ------------------------------------------------------------
    confidence = inputs.match_confidence if inputs.match_confidence in _CONF else "low"
    if inputs.cvss_validation == "score_mismatch":
        confidence = _down(confidence)
        why.append({"code": "risk.cvss_mismatch", "params": {}})
    if inputs.cvss_version == "2.0":
        confidence = _down(confidence)
        why.append({"code": "risk.cvss_v2_only", "params": {}})
    if inputs.evidence_age_days is None or inputs.evidence_age_days > config["stale_evidence_days"]:
        confidence = _down(confidence)
        why.append({"code": "risk.evidence_stale", "params": {"days": inputs.evidence_age_days}})
    stale = config["stale_feed_days"]
    if (inputs.epss_age_days is not None and inputs.epss_age_days > stale["epss"]) or (
        inputs.kev_age_days is not None and inputs.kev_age_days > stale["kev"]
    ):
        confidence = _down(confidence)
        why.append({"code": "risk.feed_stale", "params": {}})
    if len(missing) >= 2:
        confidence = _down(confidence)

    sha = canonical_sha256({"inputs": inputs.as_dict(), "model_version": model_version})

    if not usable_cvss or cvss is None:
        why.insert(
            0, {"code": "risk.cvss_unavailable", "params": {"validation": inputs.cvss_validation}}
        )
        return RiskResult(
            engine,
            None,
            RiskLevel.UNKNOWN,
            "low",
            ["cvss", *missing],
            factors,
            why,
            RemediationPriority.UNSET,
            None,
            sha,
        )

    raw = cvss * threat * exposure * impact * comp
    score = min(_d(config["max_score"]), raw).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    level = _level(score, config)
    if inputs.kev_listed:
        floor = RiskLevel(config["kev_floor"])
        if _LEVEL_RANK.index(level) < _LEVEL_RANK.index(floor):
            level = floor
            why.append({"code": "risk.kev_floor", "params": {"level": floor.value}})
    result_factor: dict[str, Any] = {
        "name": "result",
        "raw": str(raw.quantize(Decimal("0.001"))),
        "score": str(score),
    }
    v2 = config["engine"] == "cyberaudit-risk/2"
    saturated = v2 and raw > _d(config["max_score"])
    if v2:
        result_factor["saturated"] = saturated
    if saturated:
        why.append({"code": "risk.score_capped", "params": {"raw": result_factor["raw"]}})
    factors.append(result_factor)

    context_missing = [m for m in missing if m in CONTEXT_FACTORS]
    # v2: exposure and every business-impact field unknown -> the only organisational
    # input left is the declared criticality label, which is not enough to rank risk.
    no_org_context = bool(
        config.get("require_organisational_context")
        and "exposure" in context_missing
        and "business_impact" in context_missing
    )
    if no_org_context or len(context_missing) > config["max_missing_context"]:
        code = "risk.no_organisational_context" if no_org_context else "risk.insufficient_data"
        why.insert(0, {"code": code, "params": {"missing": context_missing}})
        return RiskResult(
            engine,
            None,
            RiskLevel.INSUFFICIENT_DATA,
            "low",
            missing,
            factors,
            why,
            RemediationPriority.UNSET,
            None,
            sha,
            provisional_score=score,
            saturated=saturated,
        )

    if (
        config.get("provisional_unless_confirmed")
        and inputs.match_status is not None
        and inputs.match_status not in _CONFIRMED_STATUSES
    ):
        # v2: the auditor has not confirmed that the product/version is affected.
        why.insert(0, {"code": "risk.provisional_unconfirmed_match", "params": {}})
        return RiskResult(
            engine,
            score,
            level,
            "low",
            missing,
            factors,
            why,
            RemediationPriority.UNSET,
            None,
            sha,
            provisional=True,
            saturated=saturated,
        )

    priority, due = _priority(level, inputs, config)
    return RiskResult(
        engine,
        score,
        level,
        confidence,
        missing,
        factors,
        why,
        priority,
        due,
        sha,
        saturated=saturated,
    )


def _priority(
    level: RiskLevel, inputs: RiskInputs, config: dict[str, Any]
) -> tuple[RemediationPriority, str | None]:
    """Suggested remediation priority and due date (the auditor may override, with a
    justification). KEV due dates are used when they are later than today."""
    today = date.fromisoformat(inputs.assessed_on)
    for name in ("P1", "P2", "P3", "P4"):
        rule = config["priority"][name]
        if level.value in rule["levels"] or (rule.get("or_kev") and inputs.kev_listed):
            due = today + timedelta(days=int(rule["due_days"]))
            if inputs.kev_listed and inputs.kev_due_date:
                kev_due = date.fromisoformat(inputs.kev_due_date)
                if kev_due > today:
                    due = min(due, kev_due)
            return RemediationPriority(name), due.isoformat()
    return RemediationPriority.UNSET, None


def validate_config(config: dict[str, Any]) -> list[str]:
    """Structural checks for a new risk model version (platform admin). Returns error
    codes; an empty list means the configuration can be stored."""
    errors: list[str] = []

    def factor(value: Any, name: str) -> None:
        if not isinstance(value, int | float) or isinstance(value, bool) or not 0.1 <= value <= 3:
            errors.append(f"{name}:factor_out_of_range")

    try:
        if not isinstance(config.get("engine"), str):
            errors.append("engine:missing")
        threat = config["threat"]
        factor(threat["kev"], "threat.kev")
        factor(threat["default"], "threat.default")
        for band in threat["epss_bands"]:
            factor(band["factor"], "threat.epss_bands")
            if not 0 <= band["min"] <= 1:
                errors.append("threat.epss_bands:min_out_of_range")
        for key in ("internet_facing", "internal", "isolated", "unknown"):
            factor(config["exposure"][key], f"exposure.{key}")
        for key in ("low", "medium", "high", "critical", "unknown"):
            factor(config["asset_impact"][key], f"asset_impact.{key}")
        factor(config["compensating_control"], "compensating_control")
        if config["max_score"] != 10.0 and config["max_score"] != 10:
            errors.append("max_score:must_be_10")
        mins = [t["min"] for t in config["thresholds"]]
        levels = [t["level"] for t in config["thresholds"]]
        if levels != ["CRITICAL", "HIGH", "MEDIUM", "LOW"] or mins != sorted(mins, reverse=True):
            errors.append("thresholds:invalid_order")
        if any(not 0 < m <= 10 for m in mins):
            errors.append("thresholds:out_of_range")
        if config["kev_floor"] not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            errors.append("kev_floor:invalid")
        if (
            not isinstance(config["max_missing_context"], int)
            or not 0 <= config["max_missing_context"] <= 4
        ):
            errors.append("max_missing_context:invalid")
        if not isinstance(config["stale_evidence_days"], int) or config["stale_evidence_days"] < 1:
            errors.append("stale_evidence_days:invalid")
        for key in ("epss", "kev", "nvd"):
            if not isinstance(config["stale_feed_days"][key], int):
                errors.append(f"stale_feed_days.{key}:invalid")
        for key in ("P1", "P2", "P3", "P4"):
            rule = config["priority"][key]
            if not isinstance(rule["due_days"], int) or not 1 <= rule["due_days"] <= 730:
                errors.append(f"priority.{key}:due_days_invalid")
            if not isinstance(rule["levels"], list):
                errors.append(f"priority.{key}:levels_invalid")
        if config["engine"] not in ("cyberaudit-risk/1", "cyberaudit-risk/2"):
            errors.append("engine:unknown")
        for flag in (
            "compensating_control_requires_verification",
            "epss_stale_not_used",
            "require_organisational_context",
            "provisional_unless_confirmed",
        ):
            if flag in config and not isinstance(config[flag], bool):
                errors.append(f"{flag}:invalid")
    except (KeyError, TypeError):
        errors.append("config:missing_keys")
    return errors
