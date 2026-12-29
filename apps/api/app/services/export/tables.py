"""One section as a program (JSON), a spreadsheet (CSV) and a person (HTML) read it.

Everything in a record may have been typed by somebody: HTML is escaped and has no
script, and no CSV cell can be read as a formula.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.core.i18n import Locale
from app.services.compliance.importing import safe_cell
from app.services.export import labels
from app.services.export.collect import Column, Record, Section

FORMAT = "cyberaudit-client-export"
FORMAT_VERSION = 1
ROWS_PER_PAGE = 1000

# Free-form details: one cell with the JSON, not a column for each key.
_WHOLE = frozenset(
    {
        "details",
        "definition",
        "dataset",
        "evidence",
        "params",
        "result_summary",
        "provenance",
        "artifact_validation",
        "business_context",
        "signing_policy",
        "methodology_version",
    }
)

_STYLE = """
:root{color-scheme:light}
body{font:16px/1.5 system-ui,sans-serif;color:#1b2430;background:#fff;margin:0 auto;
max-width:90rem;padding:1.5rem}
h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2rem}
a{color:#0b4f9e}a:focus-visible,[tabindex]:focus-visible{outline:3px solid #0b4f9e}
.wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.92rem}
caption{text-align:left;padding:.4rem 0;color:#445}
th,td{border:1px solid #c3cad4;padding:.4rem .55rem;text-align:left;vertical-align:top}
th{background:#eef2f7}
td{white-space:pre-wrap;overflow-wrap:anywhere;min-width:5rem;unicode-bidi:isolate}
.note{background:#fff6e0;border-left:4px solid #b26a00;padding:.6rem .9rem}
code{overflow-wrap:anywhere}
"""


@dataclass(frozen=True)
class Look:
    lang: Locale
    organization: str
    gone: frozenset[str]  # files that turned out missing or altered when read


def page(look: Look, title: str, body: Iterable[str], *, up: str = "") -> str:
    """A complete page: no script, no style or picture from elsewhere, no request."""
    heading = escape(title)
    return "".join(
        [
            f'<!DOCTYPE html>\n<html lang="{look.lang}">\n<head>\n<meta charset="utf-8">\n',
            '<meta http-equiv="Content-Security-Policy" '
            "content=\"default-src 'none'; style-src 'unsafe-inline'\">\n",
            '<meta name="referrer" content="no-referrer">\n',
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n',
            f"<title>{heading} - {escape(look.organization)}</title>\n",
            f"<style>{_STYLE}</style>\n</head>\n<body>\n<main>\n",
            f'<p><a href="{up}index.html">{escape(labels.word(labels.TEXT, "back", look.lang))}'
            "</a></p>\n"
            if up
            else "",
            f"<h1>{heading}</h1>\n",
            *body,
            "</main>\n</body>\n</html>\n",
        ]
    )


def table(caption: str, head: Iterable[str], rows: Iterable[Iterable[str]]) -> Iterator[str]:
    """Cells are HTML already; the caption and the headings are text."""
    text = escape(caption)
    yield f'<div class="wrap" role="region" aria-label="{text}" tabindex="0">\n<table>\n'
    yield f"<caption>{text}</caption>\n<thead><tr>"
    yield from (f'<th scope="col">{escape(h)}</th>' for h in head)
    yield "</tr></thead>\n<tbody>\n"
    for row in rows:
        yield "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>\n"
    yield "</tbody>\n</table>\n</div>\n"


def link(path: str, text: str, *, up: str = "") -> str:
    return f'<a href="{up}{escape(quote(path), quote=True)}">{escape(text)}</a>'


# --- reading a record -----------------------------------------------------------------


def pick(record: Any, path: str) -> Any:
    """``a.b`` and ``list[].b``; ``None`` when any step is absent."""
    here = record
    steps = path.split(".")
    for i, step in enumerate(steps):
        name = step.removesuffix("[]")
        here = here.get(name) if isinstance(here, dict) else None
        if here is None:
            return None
        if step.endswith("[]"):
            rest = ".".join(steps[i + 1 :])
            return [pick(x, rest) for x in here] if rest else here
    return here


def _words(value: Any, look: Look) -> str:
    if value is None or value == "" or value == []:
        return labels.word(labels.TEXT, "none", look.lang)
    if isinstance(value, bool):
        return labels.word(labels.TEXT, "yes" if value else "no", look.lang)
    if isinstance(value, list):
        return "; ".join(_words(v, look) for v in value)
    if isinstance(value, dict):
        if "ro" in value or "en" in value:
            return str(value.get(look.lang) or value.get("en") or value.get("ro") or "")
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _time(value: Any, look: Look) -> str:
    if not isinstance(value, str) or not value:
        return _words(value, look)
    return f"{datetime.fromisoformat(value):%Y-%m-%d %H:%M} UTC"


def _file(item: Record, look: Look) -> str:
    name = str(item.get("filename") or item.get("label") or "")
    path = item.get("archive_path")
    if path:
        return link(path, name, up="../")
    state = "disposed" if item.get("disposed_at") else item.get("scan_status")
    reason = {"infected": "infected", "disposed": "disposed", "clean": "missing"}.get(
        str(state), "missing" if state is None else "not_scanned"
    )
    return f"{escape(name)} ({escape(labels.word(labels.FILE_STATUS, reason, look.lang))})"


def _cell(record: Record, column: Column, look: Look) -> str:
    value = pick(record, column.path)
    if column.kind == "files" and value:
        return "<br>".join(_file(f, look) for f in value)
    if column.kind == "path" and value:
        return link(value, value.rpartition("/")[2], up="../")
    if column.kind == "time":
        return escape(_time(value, look))
    if column.kind[0].isupper() and isinstance(value, str):
        return escape(labels.value(column.kind, value, look.lang))
    return escape(_words(value, look))


def _without_gone(value: Any, gone: frozenset[str]) -> Any:
    if isinstance(value, dict):
        return {
            k: None if k == "archive_path" and v in gone else _without_gone(v, gone)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_without_gone(v, gone) for v in value]
    return value


# --- CSV ------------------------------------------------------------------------------


def flat(record: Record, prefix: str = "", depth: int = 0) -> Iterator[tuple[str, Any]]:
    for key, value in record.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict) and value and depth < 2 and key not in _WHOLE:
            yield from flat(value, f"{name}.", depth + 1)
        elif isinstance(value, list) and all(not isinstance(v, dict | list) for v in value):
            yield name, "; ".join("" if v is None else str(v) for v in value)
        elif isinstance(value, dict | list):
            yield name, json.dumps(value, ensure_ascii=False)
        else:
            yield name, value


def _csv_cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return value
    return safe_cell(str(value))


# --- a section ------------------------------------------------------------------------


@dataclass
class Written:
    key: str
    records: int
    paths: list[str]  # json, csv, then the pages


def write_section(
    root: Path, section: Section, rows: Callable[[], Iterator[Record]], look: Look
) -> Written:
    """``rows`` may be read several times: a section is never held in memory whole."""

    def records() -> Iterator[Record]:
        for r in rows():
            yield _without_gone(r, look.gone) if look.gone else r

    paths = [f"data/{section.key}.json", f"tables/{section.key}.csv"]
    for path in (*paths, "pages/x"):
        (root / path).parent.mkdir(parents=True, exist_ok=True)

    count = 0
    head = {"format": FORMAT, "format_version": FORMAT_VERSION, "section": section.key}
    columns: dict[str, None] = {}
    with (root / paths[0]).open("w", encoding="utf-8", newline="\n") as out:
        out.write(json.dumps(head, ensure_ascii=False)[:-1] + ', "records": [')
        for r in records():
            out.write(("," if count else "") + "\n" + json.dumps(r, ensure_ascii=False))
            columns.update(dict.fromkeys(k for k, _ in flat(r)))
            count += 1
        out.write("\n]}\n")

    with (root / paths[1]).open("w", encoding="utf-8-sig", newline="") as sheet:
        writer = csv.writer(sheet)
        names = list(columns)
        writer.writerow(safe_cell(n) for n in names)
        for r in records():
            values = dict(flat(r))
            writer.writerow(_csv_cell(values.get(n)) for n in names)

    paths += _pages(root, section, records(), count, look)
    return Written(section.key, count, paths)


def _pages(
    root: Path, section: Section, records: Iterator[Record], count: int, look: Look
) -> list[str]:
    title = labels.word(labels.SECTIONS, section.key, look.lang)
    total = max(1, -(-count // ROWS_PER_PAGE))
    names = [f"pages/{section.key}{f'-{n}' if total > 1 else ''}.html" for n in range(1, total + 1)]
    heads = [labels.word(labels.FIELDS, c.label, look.lang) for c in section.columns]
    for n, name in enumerate(names, 1):
        body = io.StringIO()
        note = labels.word(labels.TEXT, "page_note", look.lang)
        body.write(f"<p>{escape(note)}</p>\n")
        caption = f"{title}: {count}"
        if total > 1:
            of = labels.word(labels.TEXT, "page_of", look.lang, n=n, total=total)
            caption = f"{caption}. {of}"
            links = (
                f"<strong>{i}</strong>" if i == n else link(p[len("pages/") :], str(i))
                for i, p in enumerate(names, 1)
            )
            body.write(f'<nav aria-label="{escape(of)}"><p>{" ".join(links)}</p></nav>\n')
        if count:
            rows = (
                [_cell(r, c, look) for c in section.columns]
                for r, _ in zip(records, range(ROWS_PER_PAGE), strict=False)
            )
            body.writelines(table(caption, heads, rows))
        else:
            body.write(f"<p>{escape(labels.word(labels.TEXT, 'empty', look.lang))}</p>\n")
        (root / name).write_text(page(look, title, [body.getvalue()], up="../"), encoding="utf-8")
    return names
