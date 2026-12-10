"""CVSS validation (Sprint 05).

Rules (sprint §5):

* the score published by the source is always kept as received;
* the vector is parsed for its *declared* version and its prefix must agree with it;
* the base score is recomputed only with a verified implementation — the ``cvss``
  package (Red Hat Product Security, BSD licence), which reproduces the NVD base scores
  of every fixture in ``tests/fixtures/vuln``;
* a difference between the computed and the published score is recorded
  (``SCORE_MISMATCH``) and both values are stored — nothing is overwritten;
* a missing or invalid vector never produces a score and is never turned into 0.

Only base scores are handled: CVSS v4.0 "CVSS-B". Threat/environmental metrics are not
invented from organisational context; that is the risk engine's job, kept separate.
"""

from __future__ import annotations

import importlib.metadata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from app.core.vuln import CvssValidation

SUPPORTED_VERSIONS = ("2.0", "3.0", "3.1", "4.0")
CALCULATOR = f"cvss=={importlib.metadata.version('cvss')}"

# NVD metric keys that carry CVSS data. Other keys (e.g. ``ssvcV203``) are not CVSS and
# are left in the raw record only.
NVD_METRIC_KEYS: dict[str, str] = {
    "cvssMetricV40": "4.0",
    "cvssMetricV31": "3.1",
    "cvssMetricV30": "3.0",
    "cvssMetricV2": "2.0",
}

# Selection order for the single metric used by the risk engine. v3.x first because the
# risk model thresholds were calibrated on v3.x, which also has the widest coverage;
# v2.0 is only a fallback and lowers the confidence of the evaluation.
_PREFERENCE: tuple[tuple[str, str], ...] = (
    ("Primary", "3.1"),
    ("Primary", "3.0"),
    ("Primary", "4.0"),
    ("Secondary", "3.1"),
    ("Secondary", "3.0"),
    ("Secondary", "4.0"),
    ("Primary", "2.0"),
    ("Secondary", "2.0"),
)


@dataclass(frozen=True)
class CvssCheck:
    validation: CvssValidation
    computed_score: Decimal | None
    detail: str | None


@dataclass(frozen=True)
class ParsedMetric:
    position: int
    version: str
    source: str
    metric_type: str | None
    vector: str | None
    source_score: Decimal | None
    source_severity: str | None
    check: CvssCheck = field(compare=False)

    @property
    def usable(self) -> bool:
        """Can feed the risk engine: the vector parsed and the source gave a score."""
        return self.source_score is not None and self.check.validation in (
            CvssValidation.VALID,
            CvssValidation.SCORE_MISMATCH,
        )


def _decimal(value: Any) -> Decimal | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        d = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None
    if not d.is_finite() or d < 0 or d > 10:
        return None
    return d.quantize(Decimal("0.1"))


def _compute(version: str, vector: str) -> Decimal:
    if version == "4.0":
        return Decimal(str(CVSS4(vector).base_score)).quantize(Decimal("0.1"))
    if version in ("3.0", "3.1"):
        return Decimal(str(CVSS3(vector).scores()[0])).quantize(Decimal("0.1"))
    return Decimal(str(CVSS2(vector).scores()[0])).quantize(Decimal("0.1"))


def validate(version: str | None, vector: str | None, source_score: Any) -> CvssCheck:
    """Validate one (version, vector, score) triple without altering any of them."""
    if not vector or not isinstance(vector, str):
        return CvssCheck(CvssValidation.MISSING, None, "no vector")
    if version not in SUPPORTED_VERSIONS:
        return CvssCheck(CvssValidation.UNSUPPORTED_VERSION, None, f"version {version!r}")
    vector = vector.strip()
    if version == "2.0":
        if vector.startswith("CVSS:"):
            return CvssCheck(CvssValidation.VERSION_MISMATCH, None, "v3/v4 prefix on v2")
    elif not vector.startswith(f"CVSS:{version}/"):
        return CvssCheck(CvssValidation.VERSION_MISMATCH, None, f"prefix does not match {version}")
    try:
        computed = _compute(version, vector)
    except (CVSSError, ValueError, KeyError, IndexError) as exc:
        return CvssCheck(CvssValidation.INVALID_VECTOR, None, str(exc)[:200])
    published = _decimal(source_score)
    if published is None:
        # A valid vector but no published score: the computed value is recorded for
        # the auditor, but the source score stays absent (see ParsedMetric.usable).
        return CvssCheck(CvssValidation.VALID, computed, "source published no score")
    if published != computed:
        return CvssCheck(
            CvssValidation.SCORE_MISMATCH,
            computed,
            f"source {published} != computed {computed}",
        )
    return CvssCheck(CvssValidation.VALID, computed, None)


def parse_nvd_metrics(metrics: Mapping[str, Any] | None) -> list[ParsedMetric]:
    """Every CVSS metric of an NVD ``metrics`` object, validated, in source order."""
    out: list[ParsedMetric] = []
    if not isinstance(metrics, Mapping):
        return out
    for key, declared in NVD_METRIC_KEYS.items():
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            data = entry.get("cvssData")
            data = data if isinstance(data, Mapping) else {}
            version = str(data.get("version") or declared)
            if version != declared:
                # e.g. a "3.0" metric listed under cvssMetricV31: keep it, flag it.
                check = CvssCheck(
                    CvssValidation.VERSION_MISMATCH,
                    None,
                    f"cvssData.version {version} under {key}",
                )
            else:
                check = validate(version, data.get("vectorString"), data.get("baseScore"))
            severity = data.get("baseSeverity") or entry.get("baseSeverity")
            out.append(
                ParsedMetric(
                    position=len(out),
                    version=version,
                    source=str(entry.get("source") or "unknown")[:200],
                    metric_type=str(entry["type"])[:20] if entry.get("type") else None,
                    vector=str(data["vectorString"])[:300] if data.get("vectorString") else None,
                    source_score=_decimal(data.get("baseScore")),
                    source_severity=str(severity)[:16] if severity else None,
                    check=check,
                )
            )
    return out


def select_metric(metrics: Iterable[ParsedMetric]) -> ParsedMetric | None:
    """The metric the risk engine uses, or None (=> UNKNOWN, never 0).

    Validated metrics are preferred over score mismatches; within each group the
    ``_PREFERENCE`` order applies. Invalid / missing vectors are never selected.
    """
    usable = [m for m in metrics if m.usable]
    if not usable:
        return None

    def rank(m: ParsedMetric) -> tuple[int, int, int]:
        key = (m.metric_type or "Secondary", m.version)
        pref = _PREFERENCE.index(key) if key in _PREFERENCE else len(_PREFERENCE)
        mismatch = 0 if m.check.validation == CvssValidation.VALID else 1
        return (mismatch, pref, m.position)

    return min(usable, key=rank)
