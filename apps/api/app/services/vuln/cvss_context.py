"""CVSS v3.1 Temporal and Environmental scores, calculated internally (Sprint 05.1).

What this module does — and does not do:

* it starts from the **official NVD CVSS v3.1 base vector** of a vulnerability and never
  changes it (nor the published base score: both are copied unchanged into the result);
* an auditor supplies Temporal (E, RL, RC) and/or Environmental (CR, IR, AR and the
  modified base metrics) values with a justification; every value is checked against the
  CVSS v3.1 specification (§2-§4: metric names and allowed values);
* the scores come from the ``cvss`` package (Red Hat Product Security). Their formulas
  are the CVSS v3.1 specification §7.2 (Temporal) and §7.3 (Environmental) — see
  docs/RISK_SCORING_METHODOLOGY.md. The package was cross-checked against an independent
  implementation written from the specification text (tests/cvss3_spec.py): 0 differences
  on 50 000 random v3.1 vectors, plus fixed regression vectors in the test suite;
* results are labelled ``calculated internally — not an NVD score`` everywhere they are
  shown, stored append-only (``cvss_context_assessments``) and are **not** an input of the
  risk model (the risk model already weighs exploitation and asset context itself; using
  both would count them twice).

Not supported (``INCOMPLETE``): CVSS v3.0 — its Roundup is defined on decimals but the
reference behaviour on floating-point edge cases could not be confirmed against FIRST's
calculator (98 / 50 000 random vectors differ by 0.1 between the specification-exact and
the floating-point interpretation); CVSS v4.0 Threat/Environmental (macro-vector lookup
tables that this sprint could not validate independently); CVSS v2.0.
"""

from __future__ import annotations

import importlib.metadata
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from cvss import CVSS3
from cvss.exceptions import CVSSError

SUPPORTED_VERSION = "3.1"
CALCULATOR = f"cvss=={importlib.metadata.version('cvss')}"
LABEL = "calculated_internally_not_nvd"
FORMULA_REF = "CVSS v3.1 Specification Document, rev. 1, §7.2 and §7.3 (FIRST)"
STATUS = {"3.1": "AVAILABLE", "3.0": "INCOMPLETE", "4.0": "INCOMPLETE", "2.0": "INCOMPLETE"}

BASE_KEYS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
TEMPORAL = {"E": "XUPFH", "RL": "XOTWU", "RC": "XURC"}
ENVIRONMENTAL = {
    "CR": "XLMH",
    "IR": "XLMH",
    "AR": "XLMH",
    "MAV": "XNALP",
    "MAC": "XLH",
    "MPR": "XNLH",
    "MUI": "XNR",
    "MS": "XUC",
    "MC": "XNLH",
    "MI": "XNLH",
    "MA": "XNLH",
}
ORDER = (*TEMPORAL, *ENVIRONMENTAL)


class ContextError(Exception):
    def __init__(self, code: str, detail: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class ContextResult:
    cvss_version: str
    base_vector: str
    base_score_computed: Decimal
    supplemental_metrics: dict[str, str]
    full_vector: str
    temporal_score: Decimal | None
    environmental_score: Decimal | None
    calculator: str = CALCULATOR
    label: str = LABEL
    formula: str = FORMULA_REF

    def as_dict(self) -> dict[str, Any]:
        return {
            "cvss_version": self.cvss_version,
            "base_vector": self.base_vector,
            "base_score_computed": str(self.base_score_computed),
            "supplemental_metrics": self.supplemental_metrics,
            "full_vector": self.full_vector,
            "temporal_score": None if self.temporal_score is None else str(self.temporal_score),
            "environmental_score": None
            if self.environmental_score is None
            else str(self.environmental_score),
            "calculator": self.calculator,
            "label": self.label,
            "formula": self.formula,
        }


def _base_part(vector: str) -> str:
    """The base metrics of an official vector, in specification order; anything else in
    the published vector is refused rather than silently dropped."""
    prefix, *parts = vector.strip().split("/")
    if prefix != f"CVSS:{SUPPORTED_VERSION}":
        raise ContextError("cvss_version_not_supported", prefix)
    metrics: dict[str, str] = {}
    for part in parts:
        key, sep, value = part.partition(":")
        if not sep or key in metrics:
            raise ContextError("invalid_base_vector")
        metrics[key] = value
    if set(metrics) != set(BASE_KEYS):
        raise ContextError("invalid_base_vector")
    return "/".join([prefix, *(f"{k}:{metrics[k]}" for k in BASE_KEYS)])


def calculate(cvss_version: str, base_vector: str, supplemental: dict[str, str]) -> ContextResult:
    """Validate and calculate. Raises ``ContextError`` for an unsupported version, an
    invalid base vector, an unknown metric or a value the specification does not allow."""
    if cvss_version != SUPPORTED_VERSION:
        raise ContextError("cvss_version_not_supported", cvss_version)
    base = _base_part(base_vector)
    chosen: dict[str, str] = {}
    for key, value in supplemental.items():
        allowed = TEMPORAL.get(key) or ENVIRONMENTAL.get(key)
        if allowed is None:
            raise ContextError("unknown_metric", key)
        if not isinstance(value, str) or len(value) != 1 or value not in allowed:
            raise ContextError("invalid_metric_value", key)
        if value != "X":  # "Not Defined" is the default: kept out of the vector
            chosen[key] = value
    if not chosen:
        raise ContextError("no_supplemental_metrics")
    full = "/".join([base, *(f"{k}:{chosen[k]}" for k in ORDER if k in chosen)])
    try:
        b, t, e = CVSS3(full).scores()
    except CVSSError as exc:
        raise ContextError("invalid_vector", str(exc)[:200]) from None
    has_t = any(k in chosen for k in TEMPORAL)
    has_e = any(k in chosen for k in ENVIRONMENTAL)
    return ContextResult(
        cvss_version=cvss_version,
        base_vector=base,
        base_score_computed=Decimal(str(b)),
        supplemental_metrics=chosen,
        full_vector=full,
        temporal_score=Decimal(str(t)) if has_t else None,
        # The environmental equation includes the temporal multipliers (§7.3).
        environmental_score=Decimal(str(e)) if has_e else None,
    )
