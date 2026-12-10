"""Offline import of a FIRST EPSS daily file (Sprint 05.1).

Accepted format — the official daily CSV published by FIRST (plain ``.csv`` or the
``.csv.gz`` it is distributed as, https://epss.empiricalsecurity.com/ — formerly
epss.cyentia.com):

    #model_version:v2025.03.14,score_date:2025-03-15T12:55:00Z
    cve,epss,percentile
    CVE-1999-0001,0.01141,0.77823
    ...

The whole file is validated before anything is written, and written in one transaction:

* size caps (compressed and decompressed bytes, number of rows); a truncated gzip stream
  is refused;
* the metadata line (model version, score date — not in the future), the exact header,
  three fields per row, a valid CVE identifier, probabilities in ``[0, 1]``, no duplicate
  CVE; any error refuses the whole file (``FileImportError``) and writes no score;
* every attempt — refused or not — is recorded as a ``feed_sync_runs`` row (mode
  ``file_import``) with the file name, SHA-256, size, the importing administrator and UTC
  timestamps. A refused or failed import never counts as a refresh of the source;
* scores go to ``vulnerability_epss_scores`` (one row per CVE and score date). An
  existing row is never changed (a different value for the same CVE and date is counted
  as a conflict and kept as it was); the current value on ``vulnerabilities`` moves only
  forward in time — an older file adds history but never replaces a newer score;
* CVEs the platform does not track are counted, not created (EPSS data never creates
  CVE records).
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import re
import uuid
import zlib
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.vuln import FeedSource, SyncStatus, SyncTrigger
from app.db.base import utcnow
from app.models.vulnerability import FeedSyncRun, Vulnerability, VulnerabilityEpssScore
from app.services.vuln import feeds
from app.services.vuln.feeds import FileImportError
from app.services.vuln.http import FeedError

MODE = "file_import"
MAX_FILE_BYTES = 32 * 1024 * 1024  # as uploaded (a full gzip file is ~2-3 MiB)
MAX_CSV_BYTES = 64 * 1024 * 1024  # decompressed (a full file is ~10 MiB)
MAX_ROWS = 600_000  # the full daily file has ~300k rows
FIRST_DAILY_FILE = date(2021, 4, 14)  # first published daily EPSS file
CHUNK = 5_000

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_META = re.compile(r"^#model_version:(?P<model>[^,\s]{1,40}),score_date:(?P<date>\S{10,40})$")
HEADER = ["cve", "epss", "percentile"]


@dataclass(frozen=True)
class EpssFile:
    model_version: str
    score_date: date
    rows: dict[str, tuple[Decimal, Decimal]]


def _prob(text: str) -> Decimal:
    try:
        value = Decimal(text.strip())
    except InvalidOperation:
        raise FileImportError("invalid_score") from None
    if not value.is_finite():
        raise FileImportError("invalid_score")
    if value < 0 or value > 1:
        raise FileImportError("score_out_of_range")
    return value.quantize(Decimal("0.000000001"))


def _decompress(raw: bytes) -> bytes:
    if raw[:2] != b"\x1f\x8b":
        return raw
    out = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as fh:
            while chunk := fh.read(1024 * 1024):
                out += chunk
                if len(out) > MAX_CSV_BYTES:
                    raise FileImportError("too_large")
    except (EOFError, OSError, zlib.error):
        raise FileImportError("truncated_or_corrupt") from None
    return bytes(out)


def parse(raw: bytes, *, today: date | None = None) -> EpssFile:
    """Validate a whole EPSS file; raise ``FileImportError(code)`` on the first error."""
    if len(raw) > MAX_FILE_BYTES:
        raise FileImportError("too_large")
    if not raw.strip():
        raise FileImportError("empty")
    data = _decompress(raw)
    if len(data) > MAX_CSV_BYTES:
        raise FileImportError("too_large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise FileImportError("invalid_encoding") from None
    lines = text.splitlines()
    if not lines:
        raise FileImportError("empty")
    meta = _META.match(lines[0].strip())
    if meta is None:
        raise FileImportError("missing_metadata")
    try:
        stamp = datetime.fromisoformat(meta.group("date").replace("Z", "+00:00"))
    except ValueError:
        raise FileImportError("invalid_score_date") from None
    score_date = stamp.astimezone(UTC).date() if stamp.tzinfo else stamp.date()
    today = today or utcnow().date()
    if score_date > today + timedelta(days=1):
        raise FileImportError("score_date_in_future")
    if score_date < FIRST_DAILY_FILE:
        raise FileImportError("invalid_score_date")
    if len(lines) < 2 or [h.strip() for h in lines[1].split(",")] != HEADER:
        raise FileImportError("invalid_header")
    rows: dict[str, tuple[Decimal, Decimal]] = {}
    for fields in csv.reader(lines[2:]):
        if not fields:
            continue
        if len(rows) >= MAX_ROWS:
            raise FileImportError("too_many_rows")
        if len(fields) != 3:
            raise FileImportError("invalid_row")
        cve = fields[0].strip()
        if not _CVE.match(cve):
            raise FileImportError("invalid_cve_id")
        if cve in rows:
            raise FileImportError("duplicate_cve")
        rows[cve] = (_prob(fields[1]), _prob(fields[2]))
    if not rows:
        raise FileImportError("empty")
    return EpssFile(meta.group("model"), score_date, rows)


def _record_refusal(
    db: Session, user_id: uuid.UUID | None, origin: dict[str, Any], code: str
) -> FeedSyncRun:
    run = feeds._start_run(db, FeedSource.FIRST_EPSS, SyncTrigger.MANUAL, MODE, origin, user_id)
    run.cursor = origin
    return feeds._finish(db, run, SyncStatus.FAILED, feeds._Counters(), None, error=FeedError(code))


def import_epss(
    db: Session,
    raw: bytes,
    file_name: str,
    user_id: uuid.UUID | None = None,
    *,
    today: date | None = None,
) -> FeedSyncRun:
    """Validate and import one EPSS file. Raises ``FileImportError`` for a refused file
    (after recording the refused attempt) and ``SyncAlreadyRunningError`` when another
    EPSS sync is running."""
    origin: dict[str, Any] = {
        "file": file_name[:200],
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "format": "first-epss-csv",
    }
    try:
        parsed = parse(raw, today=today)
    except FileImportError as exc:
        _record_refusal(db, user_id, origin, exc.code)
        raise
    origin.update(
        model_version=parsed.model_version,
        score_date=parsed.score_date.isoformat(),
        rows=len(parsed.rows),
    )
    run = feeds._start_run(db, FeedSource.FIRST_EPSS, SyncTrigger.MANUAL, MODE, origin, user_id)
    c = feeds._Counters()
    conflicts = unknown = older = 0
    try:
        c.fetched = len(parsed.rows)
        cves = list(parsed.rows)
        for i in range(0, len(cves), CHUNK):
            batch = cves[i : i + CHUNK]
            vulns = db.scalars(select(Vulnerability).where(Vulnerability.cve_id.in_(batch))).all()
            unknown += len(batch) - len(vulns)
            if not vulns:
                continue
            existing = {
                row.vulnerability_id: row
                for row in db.scalars(
                    select(VulnerabilityEpssScore).where(
                        VulnerabilityEpssScore.vulnerability_id.in_([v.id for v in vulns]),
                        VulnerabilityEpssScore.score_date == parsed.score_date,
                    )
                )
            }
            new_rows = []
            for v in vulns:
                epss, pct = parsed.rows[v.cve_id]
                prior = existing.get(v.id)
                if prior is not None:
                    if (prior.epss, prior.percentile) != (epss, pct):
                        conflicts += 1  # history is never rewritten
                    else:
                        c.unchanged += 1
                else:
                    new_rows.append(
                        {
                            "id": uuid.uuid4(),
                            "vulnerability_id": v.id,
                            "score_date": parsed.score_date,
                            "epss": epss,
                            "percentile": pct,
                            "model_version": parsed.model_version,
                            "sync_run_id": run.id,
                            "recorded_at": utcnow(),
                        }
                    )
                    c.created += 1
                if v.epss_date is not None and v.epss_date > parsed.score_date:
                    older += 1  # a newer score is current: keep it
                    continue
                if v.epss_date == parsed.score_date and v.epss_score is not None:
                    continue
                previous = v.epss_score
                v.epss_score = epss
                v.epss_percentile = pct
                v.epss_date = parsed.score_date
                v.epss_model_version = parsed.model_version
                v.epss_checked_at = utcnow()
                v.epss_raw = {
                    "cve": v.cve_id,
                    "epss": str(epss),
                    "percentile": str(pct),
                    "date": parsed.score_date.isoformat(),
                    "source": "file_import",
                    "sha256": origin["sha256"],
                }
                if previous is None or abs(epss - previous) >= feeds.EPSS_CHANGE_THRESHOLD:
                    feeds._history(
                        db,
                        v,
                        FeedSource.FIRST_EPSS,
                        "epss_first" if previous is None else "epss_change",
                        {} if previous is None else {"epss": str(previous)},
                        {"epss": str(epss), "date": parsed.score_date.isoformat()},
                        run,
                    )
                c.updated += 1
            if new_rows:
                db.execute(
                    insert(VulnerabilityEpssScore)
                    .values(new_rows)
                    .on_conflict_do_nothing(constraint="uq_epss_score_cve_date")
                )
            _checkpoint(i)
        run.dataset_version = parsed.score_date.isoformat()
        run.cursor = {
            **origin,
            "unknown_cves": unknown,
            "history_conflicts": conflicts,
            "older_than_current": older,
        }
        db.commit()
        return feeds._finish(db, run, SyncStatus.SUCCEEDED, c, None)
    except Exception:
        # Interrupted: nothing of this file is kept, the run is marked failed.
        db.rollback()
        run = db.merge(run)
        run.cursor = origin
        feeds._finish(
            db, run, SyncStatus.FAILED, feeds._Counters(), None, error=FeedError("interrupted")
        )
        raise


def _checkpoint(offset: int) -> None:
    """Hook between chunks (used by tests to simulate an interruption)."""
    del offset


def write_history(
    db: Session,
    vuln: Vulnerability,
    score_date: date,
    epss: Decimal,
    percentile: Decimal,
    model_version: str | None,
    run_id: uuid.UUID | None,
) -> None:
    """History row for an API sync (no-op when this CVE/date is already recorded)."""
    db.execute(
        insert(VulnerabilityEpssScore)
        .values(
            id=uuid.uuid4(),
            vulnerability_id=vuln.id,
            score_date=score_date,
            epss=epss,
            percentile=percentile,
            model_version=model_version,
            sync_run_id=run_id,
            recorded_at=utcnow(),
        )
        .on_conflict_do_nothing(constraint="uq_epss_score_cve_date")
    )


def last_import(db: Session) -> FeedSyncRun | None:
    return db.scalars(
        select(FeedSyncRun)
        .where(
            FeedSyncRun.source == FeedSource.FIRST_EPSS,
            FeedSyncRun.mode == MODE,
            FeedSyncRun.status == SyncStatus.SUCCEEDED,
        )
        .order_by(FeedSyncRun.finished_at.desc())
        .limit(1)
    ).first()
