"""Questionnaires (Sprint 08): types, statuses and the condition grammar.

A questionnaire *template* belongs to a provider organisation and is versioned: a
published version is frozen (database trigger), every change is a new version. An audit
questionnaire references one exact published version, so later edits of the template
change nothing in an engagement already under way.

Conditions ("show this question only if ...") are data, never code. The grammar is
closed and small::

    cond  := {"all": [cond, ...]} | {"any": [cond, ...]} | {"not": cond} | leaf
    leaf  := {"q": <question key>, "op": <op>, "value": <json>}

``op`` is one of :data:`CONDITION_OPS`. A leaf may only reference a question placed
*before* the conditional question (so a cycle is impossible), the operator must suit the
referenced question's type and the value must be valid for it. Depth and size are
bounded. The web client evaluates the same grammar (``src/lib/questionnaire.ts``) with
the same cases (tests on both sides), the server being the authority.

Client answers inform the auditor; they never decide. Nothing in this module or the
services built on it sets a compliance status, a risk score or a verdict.
"""

from __future__ import annotations

import math
import re
from datetime import date
from enum import StrEnum
from typing import Any


class QuestionType(StrEnum):
    YES_NO_NA = "yes_no_na"
    SINGLE_CHOICE = "single_choice"
    MULTI_CHOICE = "multi_choice"
    SHORT_TEXT = "short_text"
    LONG_TEXT = "long_text"
    NUMBER = "number"
    DATE = "date"
    FILE = "file"  # evidence files (secure upload pipeline); the answer has no value


class TemplateVersionStatus(StrEnum):
    DRAFT = "DRAFT"
    PUBLISHED = "PUBLISHED"
    RETIRED = "RETIRED"  # still referenced by audits; cannot be sent any more


class QuestionnaireStatus(StrEnum):
    DRAFT = "DRAFT"
    SENT = "SENT"
    IN_PROGRESS = "IN_PROGRESS"
    SUBMITTED = "SUBMITTED"
    UNDER_REVIEW = "UNDER_REVIEW"
    RETURNED = "RETURNED"  # more information needed; the client edits and resubmits
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"


QUESTIONNAIRE_TRANSITIONS: dict[QuestionnaireStatus, frozenset[QuestionnaireStatus]] = {
    QuestionnaireStatus.DRAFT: frozenset({QuestionnaireStatus.SENT, QuestionnaireStatus.CANCELLED}),
    QuestionnaireStatus.SENT: frozenset(
        {
            QuestionnaireStatus.IN_PROGRESS,
            QuestionnaireStatus.SUBMITTED,  # only optional questions, nothing to answer
            QuestionnaireStatus.CANCELLED,
        }
    ),
    QuestionnaireStatus.IN_PROGRESS: frozenset(
        {QuestionnaireStatus.SUBMITTED, QuestionnaireStatus.CANCELLED}
    ),
    QuestionnaireStatus.SUBMITTED: frozenset(
        {QuestionnaireStatus.UNDER_REVIEW, QuestionnaireStatus.CANCELLED}
    ),
    QuestionnaireStatus.UNDER_REVIEW: frozenset(
        {
            QuestionnaireStatus.RETURNED,
            QuestionnaireStatus.COMPLETED,
            QuestionnaireStatus.CANCELLED,
        }
    ),
    QuestionnaireStatus.RETURNED: frozenset(
        {QuestionnaireStatus.SUBMITTED, QuestionnaireStatus.CANCELLED}
    ),
    QuestionnaireStatus.COMPLETED: frozenset(),
    QuestionnaireStatus.CANCELLED: frozenset(),
}

# The client may change answers only in these statuses.
CLIENT_EDITABLE: frozenset[QuestionnaireStatus] = frozenset(
    {QuestionnaireStatus.SENT, QuestionnaireStatus.IN_PROGRESS, QuestionnaireStatus.RETURNED}
)
# Statuses in which the client sees the questionnaire at all.
CLIENT_VISIBLE_Q: frozenset[QuestionnaireStatus] = frozenset(
    set(QuestionnaireStatus) - {QuestionnaireStatus.DRAFT}
)
# Statuses waiting for the client (dashboards, deadline reminders).
WAITING_CLIENT_Q: frozenset[QuestionnaireStatus] = frozenset(CLIENT_EDITABLE)
# Statuses whose answers appear in a report snapshot ("information provided by the client").
REPORTABLE_Q: frozenset[QuestionnaireStatus] = frozenset(
    {
        QuestionnaireStatus.SUBMITTED,
        QuestionnaireStatus.UNDER_REVIEW,
        QuestionnaireStatus.RETURNED,
        QuestionnaireStatus.COMPLETED,
    }
)


class AnswerReview(StrEnum):
    ACCEPTED = "ACCEPTED"
    CLARIFICATION_NEEDED = "CLARIFICATION_NEEDED"
    NOT_VERIFIABLE = "NOT_VERIFIABLE"


YES_NO_NA_VALUES = ("yes", "no", "na")
KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
LANGS = ("ro", "en")

MAX_SECTIONS = 30
MAX_QUESTIONS = 300
MAX_OPTIONS = 50
MAX_CONTROLS_PER_QUESTION = 10
MAX_TEXT = 2000  # per language, question text and help
MAX_TITLE = 200
MAX_SHORT_ANSWER = 500
MAX_LONG_ANSWER = 10_000
MAX_CONDITION_DEPTH = 4
MAX_CONDITION_NODES = 25
MAX_CONDITION_BRANCHES = 10

CONDITION_OPS = (
    "eq",
    "neq",
    "in",
    "not_in",
    "includes",
    "answered",
    "gt",
    "gte",
    "lt",
    "lte",
)
_OPS_BY_TYPE: dict[QuestionType, frozenset[str]] = {
    QuestionType.YES_NO_NA: frozenset({"eq", "neq", "in", "not_in", "answered"}),
    QuestionType.SINGLE_CHOICE: frozenset({"eq", "neq", "in", "not_in", "answered"}),
    QuestionType.MULTI_CHOICE: frozenset({"includes", "answered"}),
    QuestionType.SHORT_TEXT: frozenset({"eq", "neq", "answered"}),
    QuestionType.LONG_TEXT: frozenset({"answered"}),
    QuestionType.NUMBER: frozenset({"eq", "neq", "gt", "gte", "lt", "lte", "answered"}),
    QuestionType.DATE: frozenset({"answered"}),
    QuestionType.FILE: frozenset({"answered"}),
}


class DefinitionError(ValueError):
    """A template definition (or a condition) is invalid. ``code`` is the API error code,
    ``where`` points at the offending element (section / question key)."""

    def __init__(self, code: str, where: str = "") -> None:
        super().__init__(f"{code} {where}".strip())
        self.code = code
        self.where = where


class AnswerError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------
# Definition validation
# ---------------------------------------------------------------------------


def _bilingual(value: Any, where: str, *, required: bool = True, limit: int = MAX_TEXT) -> None:
    if value is None and not required:
        return
    if not isinstance(value, dict) or set(value) != set(LANGS):
        raise DefinitionError("questionnaire.invalid_text", where)
    for lang in LANGS:
        text = value[lang]
        if not isinstance(text, str) or not text.strip() or len(text) > limit:
            raise DefinitionError("questionnaire.invalid_text", where)


def _is_number(v: Any) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool) and math.isfinite(v)


def _check_condition_value(q: dict[str, Any], op: str, value: Any, where: str) -> None:
    qtype = QuestionType(q["type"])
    if op == "answered":
        if not isinstance(value, bool):
            raise DefinitionError("questionnaire.invalid_condition", where)
        return
    allowed: set[str] | None = None
    if qtype == QuestionType.YES_NO_NA:
        allowed = set(YES_NO_NA_VALUES)
    elif qtype in (QuestionType.SINGLE_CHOICE, QuestionType.MULTI_CHOICE):
        allowed = {o["key"] for o in q["options"]}
    if op in ("in", "not_in"):
        if not isinstance(value, list) or not 1 <= len(value) <= MAX_OPTIONS:
            raise DefinitionError("questionnaire.invalid_condition", where)
        if allowed is None or any(v not in allowed for v in value):
            raise DefinitionError("questionnaire.invalid_condition", where)
        return
    if qtype == QuestionType.NUMBER:
        if not _is_number(value):
            raise DefinitionError("questionnaire.invalid_condition", where)
        return
    if allowed is not None:
        if value not in allowed:
            raise DefinitionError("questionnaire.invalid_condition", where)
        return
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_SHORT_ANSWER:
        raise DefinitionError("questionnaire.invalid_condition", where)


def validate_condition(cond: Any, earlier: dict[str, dict[str, Any]], where: str) -> None:
    """Validate ``cond`` against the questions placed before it (``earlier`` by key)."""
    nodes = 0

    def walk(node: Any, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_CONDITION_NODES or depth > MAX_CONDITION_DEPTH:
            raise DefinitionError("questionnaire.condition_too_complex", where)
        if not isinstance(node, dict) or len(node) == 0:
            raise DefinitionError("questionnaire.invalid_condition", where)
        if set(node) in ({"all"}, {"any"}):
            branches = next(iter(node.values()))
            if not isinstance(branches, list) or not 1 <= len(branches) <= MAX_CONDITION_BRANCHES:
                raise DefinitionError("questionnaire.invalid_condition", where)
            for b in branches:
                walk(b, depth + 1)
            return
        if set(node) == {"not"}:
            walk(node["not"], depth + 1)
            return
        if set(node) != {"q", "op", "value"}:
            raise DefinitionError("questionnaire.invalid_condition", where)
        key, op = node["q"], node["op"]
        if not isinstance(key, str) or key not in earlier:
            # Unknown, later or self reference: refused (no forward refs, no cycles).
            raise DefinitionError("questionnaire.condition_reference", where)
        if op not in CONDITION_OPS or op not in _OPS_BY_TYPE[QuestionType(earlier[key]["type"])]:
            raise DefinitionError("questionnaire.invalid_condition", where)
        _check_condition_value(earlier[key], op, node["value"], where)

    walk(cond, 1)


def validate_definition(
    definition: Any, known_controls: dict[str, set[str]] | None = None
) -> list[dict[str, Any]]:
    """Validate a whole template definition. Returns the questions in order (each with
    its ``section`` key and ``position``). ``known_controls`` maps framework key to its
    control identifiers (from the versioned compliance catalogue)."""
    if not isinstance(definition, dict):
        raise DefinitionError("questionnaire.invalid_definition")
    allowed_top = {"title", "description", "sections"}
    if not set(definition) <= allowed_top or "title" not in definition:
        raise DefinitionError("questionnaire.invalid_definition")
    _bilingual(definition["title"], "title", limit=MAX_TITLE)
    _bilingual(definition.get("description"), "description", required=False)
    sections = definition.get("sections")
    if not isinstance(sections, list) or not 1 <= len(sections) <= MAX_SECTIONS:
        raise DefinitionError("questionnaire.invalid_sections")
    seen_sections: set[str] = set()
    earlier: dict[str, dict[str, Any]] = {}
    ordered: list[dict[str, Any]] = []
    for s in sections:
        if not isinstance(s, dict) or not set(s) <= {"key", "title", "questions"}:
            raise DefinitionError("questionnaire.invalid_sections")
        skey = s.get("key")
        if not isinstance(skey, str) or not KEY_RE.match(skey) or skey in seen_sections:
            raise DefinitionError("questionnaire.invalid_key", str(skey))
        seen_sections.add(skey)
        _bilingual(s.get("title"), skey, limit=MAX_TITLE)
        questions = s.get("questions")
        if not isinstance(questions, list) or not questions:
            raise DefinitionError("questionnaire.empty_section", skey)
        for q in questions:
            _validate_question(q, earlier, known_controls)
            earlier[q["key"]] = q
            ordered.append({**q, "section": skey, "position": len(ordered)})
            if len(ordered) > MAX_QUESTIONS:
                raise DefinitionError("questionnaire.too_many_questions")
    return ordered


_QUESTION_KEYS = {
    "key",
    "type",
    "text",
    "help",
    "required",
    "options",
    "min",
    "max",
    "condition",
    "controls",
}


def _validate_question(
    q: Any, earlier: dict[str, dict[str, Any]], known_controls: dict[str, set[str]] | None
) -> None:
    if not isinstance(q, dict) or not set(q) <= _QUESTION_KEYS:
        raise DefinitionError("questionnaire.invalid_question")
    key = q.get("key")
    if not isinstance(key, str) or not KEY_RE.match(key) or key in earlier:
        raise DefinitionError("questionnaire.invalid_key", str(key))
    try:
        qtype = QuestionType(str(q.get("type")))
    except ValueError:
        raise DefinitionError("questionnaire.invalid_type", key) from None
    _bilingual(q.get("text"), key)
    _bilingual(q.get("help"), key, required=False)
    if not isinstance(q.get("required", False), bool):
        raise DefinitionError("questionnaire.invalid_question", key)
    options = q.get("options")
    if qtype in (QuestionType.SINGLE_CHOICE, QuestionType.MULTI_CHOICE):
        if not isinstance(options, list) or not 2 <= len(options) <= MAX_OPTIONS:
            raise DefinitionError("questionnaire.invalid_options", key)
        keys: set[str] = set()
        for o in options:
            if not isinstance(o, dict) or set(o) != {"key", "label"}:
                raise DefinitionError("questionnaire.invalid_options", key)
            if not isinstance(o["key"], str) or not KEY_RE.match(o["key"]) or o["key"] in keys:
                raise DefinitionError("questionnaire.invalid_options", key)
            keys.add(o["key"])
            _bilingual(o["label"], key, limit=MAX_TITLE)
    elif options is not None:
        raise DefinitionError("questionnaire.invalid_options", key)
    for bound in ("min", "max"):
        if q.get(bound) is not None and (qtype != QuestionType.NUMBER or not _is_number(q[bound])):
            raise DefinitionError("questionnaire.invalid_bounds", key)
    if (
        qtype == QuestionType.NUMBER
        and q.get("min") is not None
        and q.get("max") is not None
        and q["min"] > q["max"]
    ):
        raise DefinitionError("questionnaire.invalid_bounds", key)
    if q.get("condition") is not None:
        validate_condition(q["condition"], earlier, key)
    controls = q.get("controls", [])
    if not isinstance(controls, list) or len(controls) > MAX_CONTROLS_PER_QUESTION:
        raise DefinitionError("questionnaire.invalid_controls", key)
    seen: set[tuple[str, str]] = set()
    for c in controls:
        if not isinstance(c, dict) or set(c) != {"framework", "control_id"}:
            raise DefinitionError("questionnaire.invalid_controls", key)
        fw, cid = c["framework"], c["control_id"]
        if not isinstance(fw, str) or not isinstance(cid, str) or (fw, cid) in seen:
            raise DefinitionError("questionnaire.invalid_controls", key)
        if known_controls is not None and cid not in known_controls.get(fw, set()):
            raise DefinitionError("questionnaire.unknown_control", key)
        seen.add((fw, cid))


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def is_answered(qtype: QuestionType, value: Any, file_count: int = 0) -> bool:
    if qtype == QuestionType.FILE:
        return file_count > 0
    if value is None:
        return False
    if isinstance(value, list):
        return len(value) > 0
    if isinstance(value, str):
        return bool(value.strip())
    return True


def evaluate(cond: dict[str, Any], values: dict[str, Any], answered: dict[str, bool]) -> bool:
    """Evaluate a validated condition. ``values`` holds the answers of *visible*
    questions only; a missing answer makes every comparison false, except
    ``answered: false``."""
    if "all" in cond:
        return all(evaluate(c, values, answered) for c in cond["all"])
    if "any" in cond:
        return any(evaluate(c, values, answered) for c in cond["any"])
    if "not" in cond:
        return not evaluate(cond["not"], values, answered)
    key, op, expected = cond["q"], cond["op"], cond["value"]
    has = answered.get(key, False)
    if op == "answered":
        return has is expected
    if not has:
        return False
    actual = values.get(key)
    if op == "eq":
        return bool(actual == expected)
    if op == "neq":
        return bool(actual != expected)
    if op == "in":
        return actual in expected
    if op == "not_in":
        return actual not in expected
    if op == "includes":
        return isinstance(actual, list) and expected in actual
    if not _is_number(actual):
        return False
    if op == "gt":
        return bool(actual > expected)
    if op == "gte":
        return bool(actual >= expected)
    if op == "lt":
        return bool(actual < expected)
    return bool(actual <= expected)  # lte


def visibility(
    questions: list[dict[str, Any]], values: dict[str, Any], files: dict[str, int] | None = None
) -> dict[str, bool]:
    """Visibility of every question, in order. A question hidden by its condition does
    not count as answered for the questions after it."""
    files = files or {}
    visible: dict[str, bool] = {}
    vis_values: dict[str, Any] = {}
    answered: dict[str, bool] = {}
    for q in questions:
        cond = q.get("condition")
        shown = cond is None or evaluate(cond, vis_values, answered)
        visible[q["key"]] = shown
        if shown:
            qtype = QuestionType(q["type"])
            v = values.get(q["key"])
            answered[q["key"]] = is_answered(qtype, v, files.get(q["key"], 0))
            if answered[q["key"]]:
                vis_values[q["key"]] = v
    return visible


def normalize_answer(q: dict[str, Any], value: Any) -> Any:
    """Validate and normalise one answer value for question ``q``; ``None`` clears it."""
    qtype = QuestionType(q["type"])
    if value is None:
        return None
    if qtype == QuestionType.FILE:
        raise AnswerError("questionnaire.file_question")  # answered by uploading files
    if qtype == QuestionType.YES_NO_NA:
        if value not in YES_NO_NA_VALUES:
            raise AnswerError("questionnaire.invalid_answer")
        return value
    if qtype == QuestionType.SINGLE_CHOICE:
        if not isinstance(value, str) or value not in {o["key"] for o in q["options"]}:
            raise AnswerError("questionnaire.invalid_answer")
        return value
    if qtype == QuestionType.MULTI_CHOICE:
        keys = [o["key"] for o in q["options"]]
        if (
            not isinstance(value, list)
            or not value
            or len(set(value)) != len(value)
            or any(v not in keys for v in value)
        ):
            raise AnswerError("questionnaire.invalid_answer")
        return sorted(value, key=keys.index)  # canonical order
    if qtype in (QuestionType.SHORT_TEXT, QuestionType.LONG_TEXT):
        limit = MAX_SHORT_ANSWER if qtype == QuestionType.SHORT_TEXT else MAX_LONG_ANSWER
        if not isinstance(value, str):
            raise AnswerError("questionnaire.invalid_answer")
        text = value.strip()
        if not text:
            return None
        if len(text) > limit or "\x00" in text:
            raise AnswerError("questionnaire.invalid_answer")
        return text  # stored verbatim, rendered as text (never HTML)
    if qtype == QuestionType.NUMBER:
        if not _is_number(value):
            raise AnswerError("questionnaire.invalid_answer")
        if q.get("min") is not None and value < q["min"]:
            raise AnswerError("questionnaire.out_of_range")
        if q.get("max") is not None and value > q["max"]:
            raise AnswerError("questionnaire.out_of_range")
        return value
    # DATE
    if not isinstance(value, str):
        raise AnswerError("questionnaire.invalid_answer")
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        raise AnswerError("questionnaire.invalid_answer") from None
