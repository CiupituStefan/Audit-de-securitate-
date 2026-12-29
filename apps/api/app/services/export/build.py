"""From the client's pages to the parts of an archive.

First everything is read, at one instant of the database, and set aside on disk; the
database is then left alone while the files are fetched and packed.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.i18n import Locale
from app.core.rbac import Permission, has_permission
from app.models import Membership, User
from app.services.export import archive, tables
from app.services.export.collect import SECTIONS, Record, Source
from app.services.export.files import Files, FileStatus, content
from app.services.export.reader import Reader
from app.services.storage import DocumentStore

Progress = Callable[[int], None]  # percent
_READING = 60  # the share of the work spent reading; the rest is files and packing


class RequesterGoneError(Exception):
    """The person who asked is no longer an administrator of an active client."""


@dataclass
class Collected:
    spool: Path
    files: Files
    about: archive.About

    def rows(self, key: str) -> Iterator[Record]:
        with (self.spool / f"{key}.jsonl").open(encoding="utf-8") as fh:
            for line in fh:
                yield json.loads(line)


def collect(
    db: Session,
    spool: Path,
    *,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
    lang: Locale,
    snapshot_at: datetime,
    progress: Progress = lambda _: None,
) -> Collected:
    """``db`` is a :func:`~app.services.export.reader.snapshot` session."""
    membership = db.scalar(
        select(Membership).where(
            Membership.organization_id == organization_id,
            Membership.user_id == user_id,
            Membership.is_active.is_(True),
        )
    )
    user = db.get(User, user_id)
    if (
        membership is None
        or user is None
        or not (user.is_active and membership.organization.is_active)
        or not has_permission(membership.role, Permission.CLIENT_DATA_EXPORT)
    ):
        raise RequesterGoneError
    spool.mkdir(parents=True, exist_ok=True)
    files = Files()
    with Reader(db, user, membership, lang) as reader:
        source = Source(reader, files, snapshot_at)
        for n, section in enumerate(SECTIONS, 1):
            with (spool / f"{section.key}.jsonl").open("w", encoding="utf-8") as out:
                for record in section.read(source):
                    out.write(json.dumps(record, ensure_ascii=False) + "\n")
            progress(_READING * n // len(SECTIONS))
    files.locate(db, organization_id)
    about = archive.About(
        organization_id=str(organization_id),
        organization=membership.organization.name,
        requested_by=user.full_name,
        snapshot_at=snapshot_at,
        lang=lang,
    )
    return Collected(spool, files, about)


def pack(
    collected: Collected,
    root: Path,
    store: DocumentStore,
    organization_id: uuid.UUID,
    *,
    part_bytes: int,
    total_bytes: int,
    done: Callable[[archive.Part], None],
    progress: Progress = lambda _: None,
) -> dict[str, Any]:
    """Write the parts and return what the export contains, in figures."""
    text = sum(p.stat().st_size for p in collected.spool.iterdir())
    packer = archive.Packer(
        root=root,
        limit=part_bytes,
        total_limit=total_bytes,
        at=collected.about.snapshot_at,
        done=done,
        reserve=min(part_bytes // 2, text // 2),  # three formats, each packed well
    )
    files = collected.files
    for n, ref in enumerate(files, 1):
        data = content(store, organization_id, ref)
        if data is not None:
            packer.add(ref.path, data)
        progress(_READING + 30 * n // len(files))
    look = tables.Look(
        lang=collected.about.lang,
        organization=collected.about.organization,
        gone=frozenset(
            f.path for f in files if f.status in (FileStatus.MISSING, FileStatus.ALTERED)
        ),
    )
    out = root / "text"
    written = []
    for section in SECTIONS:

        def rows(key: str = section.key) -> Iterator[Record]:
            return collected.rows(key)

        done_section = tables.write_section(out, section, rows, look)
        for path in done_section.paths:
            packer.add_page(path, (out / path).read_bytes())
            (out / path).unlink()
        written.append(done_section)
    archive.finish(collected.about, look, written, files, packer)
    progress(99)
    by_status: dict[str, int] = {}
    for f in files:
        by_status[f.status.value] = by_status.get(f.status.value, 0) + 1
    return {
        "sections": {w.key: w.records for w in written},
        "files": by_status,
        "entries": len(packer.entries),
    }
