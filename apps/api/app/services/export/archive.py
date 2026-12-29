"""The archive: parts of a bounded size, a page to start from, a sum for every file."""

from __future__ import annotations

import hashlib
import json
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from app.core.i18n import Locale
from app.services.export import labels
from app.services.export.collect import SECTIONS
from app.services.export.files import Files, FileStatus
from app.services.export.tables import (
    FORMAT,
    FORMAT_VERSION,
    Look,
    Written,
    link,
    page,
    table,
)

MIB = 1024 * 1024
_PACKED = (".pdf", ".png", ".jpg", ".jpeg", ".zip", ".docx", ".xlsx", ".pptx", ".odt", ".gz")


class TooLargeError(Exception):
    """More than the configured total: said so, never cut short in silence."""


@dataclass
class Entry:
    path: str
    size: int
    sha256: str
    part: int


@dataclass
class Part:
    number: int
    file: Path
    size: int
    sha256: str


@dataclass
class Packer:
    """Writes entries into numbered ZIP parts.

    The first part stays open to the end: it receives the starting page and the list of
    sums. Any other part is handed to ``done`` as soon as it is full, then removed from
    the disk, so an export needs room for two parts and not for the whole."""

    root: Path
    limit: int
    total_limit: int
    at: datetime
    done: Callable[[Part], None]
    reserve: int = 0  # kept free in the first part for the pages and tables
    entries: list[Entry] = field(default_factory=list)
    _open: dict[int, zipfile.ZipFile] = field(default_factory=dict)
    _finished: int = 0
    _last: int = 1

    def _zip(self, number: int) -> zipfile.ZipFile:
        if number not in self._open:
            self._open[number] = zipfile.ZipFile(
                self._file(number), "x", zipfile.ZIP_DEFLATED, compresslevel=6
            )
        return self._open[number]

    def _file(self, number: int) -> Path:
        return self.root / f"part-{number}.zip"

    def _used(self, number: int) -> int:
        z = self._open.get(number)
        return 0 if z is None or z.fp is None else z.fp.tell()

    def _place(self, size: int, *, first: bool) -> int:
        """The part for an entry of about ``size`` packed bytes. One entry larger than
        the limit gets a part of its own."""
        if first:
            used = self._used(1)
            if used == 0 or used + size <= self.limit:
                return 1
        elif self._last == 1 and self._used(1) + size <= self.limit - self.reserve:
            return 1
        if self._last == 1:
            self._last = 2
        elif self._used(self._last) and self._used(self._last) + size > self.limit:
            self._close(self._last)
            self._last += 1
        return self._last

    def add(self, path: str, data: bytes) -> None:
        packed = path.lower().endswith(_PACKED)
        self._write(path, data, self._place(len(data), first=False), stored=packed)

    def add_page(self, path: str, data: bytes) -> None:
        """Pages, tables and data: text, which shrinks to well under a quarter."""
        self._write(path, data, self._place(len(data) // 4, first=True), stored=False)

    def add_last(self, path: str, data: bytes) -> None:
        self._write(path, data, 1, stored=False)

    def _write(self, path: str, data: bytes, part: int, *, stored: bool) -> None:
        info = zipfile.ZipInfo(path, date_time=self.at.timetuple()[:6])
        info.compress_type = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        self._zip(part).writestr(info, data)
        self.entries.append(Entry(path, len(data), hashlib.sha256(data).hexdigest(), part))
        if self._finished + sum(self._used(n) for n in self._open) > self.total_limit:
            raise TooLargeError

    @property
    def parts(self) -> int:
        return self._last

    def _close(self, number: int) -> None:
        self._open.pop(number).close()
        file = self._file(number)
        digest = hashlib.sha256()
        with file.open("rb") as fh:
            while chunk := fh.read(MIB):
                digest.update(chunk)
        size = file.stat().st_size
        self._finished += size
        self.done(Part(number, file, size, digest.hexdigest()))
        file.unlink()

    def close(self) -> None:
        for number in sorted(self._open, reverse=True):
            self._close(number)


@dataclass(frozen=True)
class About:
    organization_id: str
    organization: str
    requested_by: str
    snapshot_at: datetime
    lang: Locale


def _taken(files: Files) -> tuple[int, int]:
    included = sum(1 for f in files if f.status == FileStatus.INCLUDED)
    return included, len(files) - included


def _size(value: int) -> str:
    return f"{value / MIB:.1f} MB" if value >= MIB else f"{max(1, round(value / 1024))} KB"


def files_page(look: Look, files: Files, parts: dict[str, int]) -> str:
    def word(key: str, **values: object) -> str:
        return labels.word(labels.TEXT, key, look.lang, **values)

    included, left = _taken(files)

    def rows() -> Iterator[list[str]]:
        for f in sorted(files, key=lambda f: (f.status == FileStatus.INCLUDED, f.path)):
            here = f.status == FileStatus.INCLUDED
            yield [
                link(f.path, f.path.removeprefix("files/"), up="../") if here else escape(f.name),
                escape(labels.word(labels.FILE_STATUS, f.status.value, look.lang)),
                str(parts[f.path]) if here else escape(word("none")),
                _size(f.size) if f.size else escape(word("none")),
                f"<code>{escape(f.sha256)}</code>" if f.sha256 else escape(word("none")),
            ]

    intro = word("files_intro", included=included, left=left)
    status = labels.word(labels.FIELDS, "status", look.lang)
    file = labels.word(labels.FIELDS, "file", look.lang)
    heads = [file, status, word("part"), word("size"), word("sha256")]
    body = [f"<p>{escape(intro)}</p>\n"]
    if len(files):
        body += table(word("files_title"), heads, rows())
    return page(look, word("files_title"), body, up="../")


def index_page(look: Look, about: About, written: list[Written], files: Files, parts: int) -> str:
    def word(key: str, **values: object) -> str:
        return escape(labels.word(labels.TEXT, key, look.lang, **values))

    at = f"{about.snapshot_at.astimezone(UTC):%Y-%m-%d %H:%M}"
    body = [
        f"<p>{word('taken', at=at, by=about.requested_by)}</p>\n",
        f'<p class="note">{word("confidential")}</p>\n',
    ]
    if parts > 1:
        body.append(f"<p>{word('parts', n=parts)}</p>\n")
    body.append(f"<h2>{word('contents')}</h2>\n")
    by_key = {w.key: w for w in written}
    for chapter in labels.CHAPTERS:
        inside = [s for s in SECTIONS if s.chapter == chapter and s.key in by_key]
        rows = (
            [
                link(by_key[s.key].paths[2], labels.word(labels.SECTIONS, s.key, look.lang)),
                str(by_key[s.key].records),
                f"{link(by_key[s.key].paths[1], labels.word(labels.TEXT, 'table', look.lang))}, "
                f"{link(by_key[s.key].paths[0], labels.word(labels.TEXT, 'data', look.lang))}",
            ]
            for s in inside
        )
        heads = [labels.word(labels.TEXT, k, look.lang) for k in ("section", "records", "formats")]
        body += table(labels.word(labels.CHAPTERS, chapter, look.lang), heads, rows)
    included, left = _taken(files)
    body += [
        f"<h2>{word('files_title')}</h2>\n",
        f"<p>{word('files_intro', included=included, left=left)} ",
        link("pages/files.html", labels.word(labels.TEXT, "files_title", look.lang)),
        "</p>\n",
        f"<h2>{word('not_included_title')}</h2>\n<p>{word('not_included')}</p>\n",
        f"<h2>{word('check_title')}</h2>\n<p>{word('check')}</p>\n",
    ]
    title = labels.word(labels.TEXT, "title", look.lang, name=about.organization)
    return page(look, title, body)


def manifest(
    about: About, written: list[Written], files: Files, packer: Packer, parts: int
) -> dict[str, Any]:
    where = {e.path: e.part for e in packer.entries}
    return {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "organization": {"id": about.organization_id, "name": about.organization},
        "snapshot_at": about.snapshot_at.isoformat(),
        "requested_by": about.requested_by,
        "language": about.lang,
        "parts": parts,
        "sections": [
            {
                "section": w.key,
                "records": w.records,
                "json": w.paths[0],
                "csv": w.paths[1],
                "pages": w.paths[2:],
            }
            for w in written
        ],
        "files": [{**f.record(), "part": where.get(f.path)} for f in files],
        "entries": [
            {"path": e.path, "size_bytes": e.size, "sha256": e.sha256, "part": e.part}
            for e in packer.entries
        ],
    }


def finish(about: About, look: Look, written: list[Written], files: Files, packer: Packer) -> None:
    """The starting page, the list of files, the manifest and the sums."""
    where = {e.path: e.part for e in packer.entries}
    packer.add_last("pages/files.html", files_page(look, files, where).encode())
    parts = packer.parts
    packer.add_last("index.html", index_page(look, about, written, files, parts).encode())
    text = json.dumps(manifest(about, written, files, packer, parts), ensure_ascii=False, indent=1)
    packer.add_last("manifest.json", text.encode())
    sums = "".join(f"{e.sha256}  {e.path}\n" for e in packer.entries)
    packer.add_last("SHA256SUMS", sums.encode())
    packer.close()
