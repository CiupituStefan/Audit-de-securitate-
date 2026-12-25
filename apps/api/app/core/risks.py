"""Organisational risk register (Sprint 09): methodology grammar, statuses, transitions.

A *risk methodology* belongs to a provider organisation and is versioned like a
questionnaire template: a published version is frozen (database trigger), every change
is a new version. Its definition is a closed JSON document::

    {
      "title": {"ro": ..., "en": ...},
      "description": {"ro": ..., "en": ...},            # optional
      "likelihood": [{"value": 1, "label": {...}, "description": {...}}, ...],
      "impact":     [{"value": 1, "label": {...}, "description": {...}}, ...],
      "matrix": [["low", "low", ...], ...],             # matrix[likelihood-1][impact-1]
      "categories": [{"key": "operational", "label": {...}}, ...],
      "acceptance_threshold": "medium"
    }

Scales have 3 to 5 levels numbered 1..n. The matrix gives a level for every cell and
must not decrease when likelihood or impact grows. Every text exists in RO and EN.

A risk's level is always *read from the matrix* of the methodology version frozen in the
audit's register, from a likelihood and an impact that a person chose. Sources
(vulnerabilities, compliance assessments, questionnaire answers) only show evidence:
nothing in this module or the services built on it creates, scores, accepts or closes a
risk automatically. The web client reads the matrix the same way
(``src/lib/risk.ts``), the server being the authority.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Any


class MethodologyStatus(StrEnum):
    DRAFT = "DRAFT"
    PUBLISHED = "PUBLISHED"
    RETIRED = "RETIRED"  # still referenced by registers; cannot be used for new ones


class OrgRiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


LEVEL_ORDER: dict[str, int] = {lvl.value: i for i, lvl in enumerate(OrgRiskLevel)}


class RegisterStatus(StrEnum):
    DRAFT = "DRAFT"  # internal to the audit team
    SHARED = "SHARED"  # the client sees the assessed risks


class RiskStatus(StrEnum):
    IDENTIFIED = "IDENTIFIED"  # recorded, not yet assessed (internal)
    ASSESSED = "ASSESSED"  # inherent likelihood and impact chosen
    TREATMENT_PLANNED = "TREATMENT_PLANNED"  # treatment, owner and due date set
    IN_TREATMENT = "IN_TREATMENT"
    MONITORED = "MONITORED"  # residual level assessed after the treatment
    ACCEPTED = "ACCEPTED"  # only through the acceptance flow
    CLOSED = "CLOSED"  # terminal; a reason is mandatory


# Transitions an auditor may request directly. ACCEPTED is reached only through the
# acceptance flow (client owner, four-eyes above the threshold).
RISK_TRANSITIONS: dict[RiskStatus, frozenset[RiskStatus]] = {
    RiskStatus.IDENTIFIED: frozenset({RiskStatus.ASSESSED, RiskStatus.CLOSED}),
    RiskStatus.ASSESSED: frozenset({RiskStatus.TREATMENT_PLANNED, RiskStatus.CLOSED}),
    RiskStatus.TREATMENT_PLANNED: frozenset(
        {RiskStatus.IN_TREATMENT, RiskStatus.ASSESSED, RiskStatus.CLOSED}
    ),
    RiskStatus.IN_TREATMENT: frozenset({RiskStatus.MONITORED, RiskStatus.CLOSED}),
    RiskStatus.MONITORED: frozenset({RiskStatus.IN_TREATMENT, RiskStatus.CLOSED}),
    RiskStatus.ACCEPTED: frozenset({RiskStatus.IN_TREATMENT, RiskStatus.CLOSED}),
    RiskStatus.CLOSED: frozenset(),
}

# Statuses from which the client owner may ask for an acceptance.
ACCEPTABLE_FROM: frozenset[RiskStatus] = frozenset(
    {
        RiskStatus.ASSESSED,
        RiskStatus.TREATMENT_PLANNED,
        RiskStatus.IN_TREATMENT,
        RiskStatus.MONITORED,
    }
)
OPEN_RISK: frozenset[RiskStatus] = frozenset(
    {
        RiskStatus.IDENTIFIED,
        RiskStatus.ASSESSED,
        RiskStatus.TREATMENT_PLANNED,
        RiskStatus.IN_TREATMENT,
        RiskStatus.MONITORED,
    }
)
# The client never sees a risk that has not been assessed yet.
CLIENT_VISIBLE_RISK: frozenset[RiskStatus] = frozenset(RiskStatus) - {RiskStatus.IDENTIFIED}


class Treatment(StrEnum):
    MITIGATE = "mitigate"
    TRANSFER = "transfer"
    AVOID = "avoid"
    ACCEPT = "accept"


class AcceptanceStatus(StrEnum):
    PENDING = "PENDING"  # above the threshold: waits for the independent reviewer
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    WITHDRAWN = "WITHDRAWN"  # the risk changed before a decision


class SourceKind(StrEnum):
    VULNERABILITY = "vulnerability"  # a confirmed vulnerability match
    FINDING = "finding"  # a confirmed technical finding
    COMPLIANCE = "compliance"  # a NON_COMPLIANT / PARTIALLY_COMPLIANT assessment
    QUESTIONNAIRE_ANSWER = "questionnaire_answer"  # a reviewed client answer
    DOCUMENT = "document"  # Sprint 10: a library version shared with the audit


class UpdateKind(StrEnum):
    COMMENT = "comment"
    TREATMENT_PROPOSAL = "treatment_proposal"  # reviewed by the auditor before it applies
    PROGRESS = "progress"


class UpdateStatus(StrEnum):
    OPEN = "OPEN"  # proposals only
    APPLIED = "APPLIED"
    DECLINED = "DECLINED"
    NOTED = "NOTED"  # comments and progress notes


# ---------------------------------------------------------------------------
# Methodology grammar
# ---------------------------------------------------------------------------

KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
LANGS = ("ro", "en")
MIN_LEVELS, MAX_LEVELS = 3, 5
MAX_CATEGORIES = 12
MAX_LABEL = 80
MAX_DESCRIPTION = 500
MAX_TITLE = 200


class MethodologyError(ValueError):
    def __init__(self, code: str, where: str = "") -> None:
        super().__init__(f"{code} at {where}")
        self.code = code
        self.where = where


def _text(value: Any, where: str, limit: int, *, required: bool = True) -> None:
    if value is None and not required:
        return
    if not isinstance(value, dict) or set(value) != set(LANGS):
        raise MethodologyError("risk.invalid_text", where)
    for lang in LANGS:
        v = value[lang]
        if not isinstance(v, str) or not v.strip() or len(v) > limit:
            raise MethodologyError("risk.invalid_text", where)


def _scale(value: Any, name: str) -> int:
    if not isinstance(value, list) or not MIN_LEVELS <= len(value) <= MAX_LEVELS:
        raise MethodologyError("risk.invalid_scale", name)
    for i, item in enumerate(value, start=1):
        where = f"{name}.{i}"
        if not isinstance(item, dict) or set(item) - {"value", "label", "description"}:
            raise MethodologyError("risk.invalid_scale", where)
        if item.get("value") != i or isinstance(item.get("value"), bool):
            raise MethodologyError("risk.invalid_scale", where)
        _text(item.get("label"), where, MAX_LABEL)
        _text(item.get("description"), where, MAX_DESCRIPTION, required=False)
    return len(value)


def validate_methodology(definition: Any) -> None:
    """Raises :class:`MethodologyError` naming the first offending element."""
    if not isinstance(definition, dict):
        raise MethodologyError("risk.invalid_methodology", "")
    allowed = {
        "title",
        "description",
        "likelihood",
        "impact",
        "matrix",
        "categories",
        "acceptance_threshold",
    }
    if set(definition) - allowed:
        raise MethodologyError("risk.invalid_methodology", "")
    _text(definition.get("title"), "title", MAX_TITLE)
    _text(definition.get("description"), "description", MAX_DESCRIPTION, required=False)
    rows = _scale(definition.get("likelihood"), "likelihood")
    cols = _scale(definition.get("impact"), "impact")
    matrix = definition.get("matrix")
    if not isinstance(matrix, list) or len(matrix) != rows:
        raise MethodologyError("risk.invalid_matrix", "matrix")
    for li, row in enumerate(matrix, start=1):
        if not isinstance(row, list) or len(row) != cols:
            raise MethodologyError("risk.invalid_matrix", f"matrix.{li}")
        for ii, cell in enumerate(row, start=1):
            if cell not in LEVEL_ORDER:
                raise MethodologyError("risk.invalid_matrix", f"matrix.{li}.{ii}")
            # Monotonic: a higher likelihood or impact never lowers the level.
            if ii > 1 and LEVEL_ORDER[cell] < LEVEL_ORDER[row[ii - 2]]:
                raise MethodologyError("risk.matrix_not_monotonic", f"matrix.{li}.{ii}")
            if li > 1 and LEVEL_ORDER[cell] < LEVEL_ORDER[matrix[li - 2][ii - 1]]:
                raise MethodologyError("risk.matrix_not_monotonic", f"matrix.{li}.{ii}")
    cats = definition.get("categories")
    if not isinstance(cats, list) or not 1 <= len(cats) <= MAX_CATEGORIES:
        raise MethodologyError("risk.invalid_categories", "categories")
    seen: set[str] = set()
    for c in cats:
        key = c.get("key") if isinstance(c, dict) else None
        where = f"categories.{key}" if isinstance(key, str) else "categories"
        if not isinstance(c, dict) or set(c) != {"key", "label"}:
            raise MethodologyError("risk.invalid_categories", where)
        if not isinstance(key, str) or not KEY_RE.match(key) or key in seen:
            raise MethodologyError("risk.invalid_categories", where)
        seen.add(key)
        _text(c["label"], where, MAX_LABEL)
    if definition.get("acceptance_threshold") not in LEVEL_ORDER:
        raise MethodologyError("risk.invalid_threshold", "acceptance_threshold")


def scale_size(definition: dict[str, Any], axis: str) -> int:
    return len(definition[axis])


def level_of(definition: dict[str, Any], likelihood: int, impact: int) -> str:
    """The level of a likelihood x impact cell; raises ValueError outside the scales."""
    if isinstance(likelihood, bool) or isinstance(impact, bool):
        raise ValueError("risk.invalid_rating")
    if not 1 <= likelihood <= scale_size(definition, "likelihood"):
        raise ValueError("risk.invalid_rating")
    if not 1 <= impact <= scale_size(definition, "impact"):
        raise ValueError("risk.invalid_rating")
    level: str = definition["matrix"][likelihood - 1][impact - 1]
    return level


def needs_approval(definition: dict[str, Any], level: str) -> bool:
    """True when accepting a risk at ``level`` needs the independent reviewer."""
    return LEVEL_ORDER[level] > LEVEL_ORDER[definition["acceptance_threshold"]]


def category_keys(definition: dict[str, Any]) -> set[str]:
    return {c["key"] for c in definition["categories"]}


def heat_map(
    definition: dict[str, Any], cells: list[tuple[int, int]]
) -> list[list[dict[str, Any]]]:
    """Counts per cell: ``[likelihood-1][impact-1] -> {"level", "count"}``."""
    out = [
        [{"level": definition["matrix"][li][ii], "count": 0} for ii in range(len(row))]
        for li, row in enumerate(definition["matrix"])
    ]
    for li, ii in cells:
        out[li - 1][ii - 1]["count"] += 1
    return out
