"""Reading an organisation's list of controls from a CSV or JSON file (Sprint 17).

The file is data and nothing else: it is read once from memory, never stored, and no
formula, markup, reference or link in it is followed. What is read is bounded text; what
cannot be read is reported with its row, and a file with any error is not imported.

CSV: UTF-8, separated by comma, semicolon or tab, with a header row. JSON: a list of
objects, or ``{"controls": [...]}``. The same fields in both, only ``control_id``
required:

``control_id``, ``title``, ``title_ro``, ``title_en``, ``description``, ``parent``,
``kind`` (``requirement``, ``recommendation`` or ``heading``; a heading only groups other
controls and is not assessed).
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from app.core.compliance import CONTROL_ID_MAX, ControlKind

MAX_BYTES = 2 * 1024 * 1024
MAX_CONTROLS = 5000
MAX_ERRORS = 50
MAX_DEPTH = 10  # levels of headings above a control
FIELDS = ("control_id", "title", "title_ro", "title_en", "description", "parent", "kind")
LIMITS = {
    "control_id": CONTROL_ID_MAX,
    "parent": CONTROL_ID_MAX,
    "title": 1000,
    "title_ro": 1000,
    "title_en": 1000,
    "description": 20_000,
    "kind": 20,
}
KINDS = {
    "": ControlKind.NORMATIVE,
    "requirement": ControlKind.NORMATIVE,
    "recommendation": ControlKind.RECOMMENDATION,
    "heading": ControlKind.INFORMATIVE,
}
CONTROL_ID = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9 ._:()/\-]*[A-Za-z0-9.)])?")
# A spreadsheet runs a cell that starts with one of these.
_FORMULA = ("=", "+", "-", "@", "\t", "\r")
# Characters that change the reading order of the text around them.
_BIDI = {chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200E, 0x200F)}


@dataclass(frozen=True)
class RowError:
    row: int  # 1 is the first control; 0: the file as a whole
    code: str
    detail: str = ""


@dataclass
class Parsed:
    sha256: str
    controls: list[dict[str, Any]] = field(default_factory=list)
    errors: list[RowError] = field(default_factory=list)

    @property
    def text_included(self) -> bool:
        return any(c["title"] or c["body"] or c["title_translations"] for c in self.controls)


class _FileError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


def safe_cell(value: str | None) -> str:
    """A CSV cell that no spreadsheet reads as a formula."""
    v = value or ""
    return f"'{v}" if v.startswith(_FORMULA) else v


def _plain(value: str) -> str:
    """Undo ``safe_cell``, so that an exported list can be imported again."""
    return value[1:] if value[:1] == "'" and value[1:2] in _FORMULA else value


def parse(data: bytes, filename: str) -> Parsed:
    out = Parsed(hashlib.sha256(data).hexdigest())
    try:
        text = _decode(data)
        rows = _json_rows(text) if filename.lower().endswith(".json") else _csv_rows(text)
        if not rows:
            raise _FileError("empty")
        if len(rows) > MAX_CONTROLS:
            raise _FileError("too_many", str(MAX_CONTROLS))
    except _FileError as exc:
        out.errors.append(RowError(0, exc.code, exc.detail))
        return out
    for n, raw in enumerate(rows, start=1):
        control, errors = _control(n, raw)
        out.controls.append(control)
        out.errors.extend(errors)
        if len(out.errors) >= MAX_ERRORS:
            break
    else:
        out.errors.extend(structure_errors(out.controls))
    del out.errors[MAX_ERRORS:]
    return out


def _decode(data: bytes) -> str:
    if not data.strip():
        raise _FileError("empty")
    if len(data) > MAX_BYTES:
        raise _FileError("too_large", "2 MB")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _FileError("not_utf8") from None


def _csv_rows(text: str) -> list[dict[str, str]]:
    head = text.lstrip("\r\n").split("\n", 1)[0]
    delimiter = max(",;\t", key=head.count)
    try:
        lines = [
            r
            for r in csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True)
            if any(c.strip() for c in r)
        ]
    except csv.Error as exc:
        raise _FileError("csv_malformed", str(exc)[:100]) from None
    if not lines:
        raise _FileError("empty")
    header = [h.strip().lower() for h in lines[0]]
    _known(header)
    if len(set(header)) != len(header):
        raise _FileError("column_twice")
    if "control_id" not in header:
        raise _FileError("no_control_id")
    rows = []
    for n, line in enumerate(lines[1:], start=1):
        if len(line) > len(header):
            raise _FileError("extra_cells", str(n))
        rows.append(dict(zip(header, (_plain(c) for c in line), strict=False)))
    return rows


def _known(names: Iterable[str]) -> None:
    unknown = [n for n in names if n not in FIELDS]
    if unknown:
        raise _FileError("unknown_column", _shown(unknown[0]))


def _shown(value: str) -> str:
    return "".join(c for c in value if c.isprintable() and c not in _BIDI)[:40]


def _json_rows(text: str) -> list[dict[str, Any]]:
    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out = dict(pairs)
        if len(out) != len(pairs):
            raise _FileError("column_twice")
        return out

    try:
        data = json.loads(text, object_pairs_hook=once)
    except _FileError:
        raise
    except (ValueError, RecursionError):
        raise _FileError("json_malformed") from None
    if isinstance(data, dict):
        if set(data) != {"controls"}:
            raise _FileError("json_shape")
        data = data["controls"]
    if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
        raise _FileError("json_shape")
    for r in data[: MAX_CONTROLS + 1]:
        _known(r)
    return data


def _hidden(c: str) -> bool:
    return c in _BIDI or (unicodedata.category(c) == "Cc" and c not in "\n\r\t")


def _control(n: int, raw: dict[str, Any]) -> tuple[dict[str, Any], list[RowError]]:
    errors = []
    v: dict[str, str] = {}
    for name in FIELDS:
        value = raw.get(name)
        if value is None:
            value = ""
        if not isinstance(value, str):
            errors.append(RowError(n, "not_text", name))
            value = ""
        value = unicodedata.normalize("NFC", value).strip()
        if len(value) > LIMITS[name]:
            errors.append(RowError(n, "too_long", name))
            value = value[: LIMITS[name]]
        if any(_hidden(c) for c in value):
            errors.append(RowError(n, "hidden_characters", name))
            value = ""
        v[name] = value
    if not CONTROL_ID.fullmatch(v["control_id"]):
        errors.append(RowError(n, "control_id", _shown(v["control_id"])))
    kind = KINDS.get(v["kind"].lower())
    if kind is None:
        errors.append(RowError(n, "kind", _shown(v["kind"])))
    titles = {k: v[f"title_{k}"] for k in ("ro", "en") if v[f"title_{k}"]}
    return {
        "control_id": v["control_id"],
        "parent_control_id": v["parent"] or None,
        "position": n,
        "kind": (kind or ControlKind.NORMATIVE).value,
        "title": v["title"] or None,
        "body": v["description"] or None,
        "title_translations": titles,
        "requires_interpretation": True,
        "source_ref": None,
    }, errors


def structure_errors(controls: list[dict[str, Any]]) -> list[RowError]:
    """Identifiers used once, parents that exist and no control above itself (or too deep)."""
    errors = []
    parents: dict[str, str | None] = {}
    for n, c in enumerate(controls, start=1):
        if c["control_id"] in parents:
            errors.append(RowError(n, "duplicate", _shown(c["control_id"])))
        else:
            parents[c["control_id"]] = c.get("parent_control_id")
    for n, c in enumerate(controls, start=1):
        parent = c.get("parent_control_id")
        if parent is None:
            continue
        if parent not in parents:
            errors.append(RowError(n, "unknown_parent", _shown(parent)))
            continue
        steps = 0
        up: str | None = parent
        while up is not None and up != c["control_id"] and steps <= MAX_DEPTH:
            up, steps = parents.get(up), steps + 1
        if up is not None:
            errors.append(RowError(n, "parent_loop", _shown(c["control_id"])))
    if controls and all(c["kind"] == ControlKind.INFORMATIVE for c in controls):
        errors.append(RowError(0, "only_headings"))
    return errors[:MAX_ERRORS]


def export_csv(controls: Iterable[Any]) -> bytes:
    """A list as CSV (UTF-8 with a mark that spreadsheets recognise)."""
    names = {v: k for k, v in KINDS.items() if k}
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(FIELDS)
    for c in controls:
        w.writerow(
            safe_cell(x)
            for x in (
                c.control_id,
                c.title,
                c.title_translations.get("ro"),
                c.title_translations.get("en"),
                c.body,
                c.parent_control_id,
                names[ControlKind(c.kind)],
            )
        )
    return out.getvalue().encode("utf-8-sig")
