"""Synchronisation of the global vulnerability intelligence (NVD, CISA KEV, FIRST EPSS).

Guarantees:

* every run is recorded in ``feed_sync_runs`` (who/what/when, counters, cursor, error
  code) and at most one run per source is active (partial unique index);
* raw source records are stored unchanged; normalised values are derived from them;
* a CVE is never deleted: rejected / removed / no-longer-listed CVEs keep their history;
* an unavailable source leaves the existing data untouched and the run ``failed``;
* volumes are bounded (page cap per run, size cap per response, batch caps);
* the NVD key is only a request header and is never written to a run or a log.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.vuln import CvssValidation, FeedSource, SyncStatus, SyncTrigger
from app.db.base import utcnow
from app.models.vulnerability import (
    FeedSyncRun,
    Vulnerability,
    VulnerabilityCpeRange,
    VulnerabilityCvssMetric,
    VulnerabilityHistory,
    VulnerabilityMatch,
    VulnerabilityMatchEvent,
)
from app.services.fixes import following as fixes
from app.services.vuln.cvss import CALCULATOR, select_metric
from app.services.vuln.http import FeedClient, FeedError
from app.services.vuln.nvd import (
    CVE_ID_RE,
    InvalidRecordError,
    NvdCve,
    canonical_sha256,
    parse_item,
    validate_envelope,
)
from app.services.vuln.review import needs_review

logger = logging.getLogger("cyberaudit.vuln.feeds")

NVD_MAX_WINDOW = timedelta(days=120)
STALE_RUNNING_AFTER = timedelta(hours=2)
# A new KEV catalogue that lists far fewer CVEs than we currently consider listed is
# treated as suspicious: entries are still added/updated but nothing is removed.
KEV_SHRINK_GUARD = 0.9
EPSS_CHANGE_THRESHOLD = Decimal("0.1")
NVD_BACKFILL_PER_RUN = 20


class SyncAlreadyRunningError(Exception):
    pass


@dataclass
class _Counters:
    fetched: int = 0
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    rejected: int = 0
    invalid: int = 0
    removed: int = 0


def make_client(source: FeedSource) -> FeedClient:
    settings = get_settings()
    interval = 0.0
    if source == FeedSource.NVD:
        # NVD: 5 requests / 30 s without a key, 50 with one.
        interval = 0.6 if settings.nvd_api_key else 6.0
    return FeedClient(
        timeout=settings.feed_timeout_seconds,
        max_retries=settings.feed_max_retries,
        max_bytes=settings.feed_max_response_bytes,
        min_interval=interval,
    )


# ---------------------------------------------------------------------------
# Run bookkeeping
# ---------------------------------------------------------------------------


def _start_run(
    db: Session,
    source: FeedSource,
    trigger: SyncTrigger,
    mode: str,
    params: dict[str, Any],
    user_id: uuid.UUID | None,
) -> FeedSyncRun:
    # A run left "running" by a crashed worker must not block the source forever.
    db.execute(
        update(FeedSyncRun)
        .where(
            FeedSyncRun.source == source,
            FeedSyncRun.status == SyncStatus.RUNNING,
            FeedSyncRun.started_at < utcnow() - STALE_RUNNING_AFTER,
        )
        .values(status=SyncStatus.FAILED, error_code="abandoned", finished_at=utcnow())
    )
    run = FeedSyncRun(
        source=source,
        trigger=trigger,
        mode=mode,
        params=params,
        status=SyncStatus.RUNNING,
        triggered_by_user_id=user_id,
        cursor={},
    )
    try:
        with db.begin_nested():
            db.add(run)
            db.flush()
    except IntegrityError:
        raise SyncAlreadyRunningError(source.value) from None
    db.commit()
    return run


def _finish(
    db: Session,
    run: FeedSyncRun,
    status: SyncStatus,
    counters: _Counters,
    client: FeedClient | None,
    *,
    error: FeedError | None = None,
) -> FeedSyncRun:
    run.status = status
    run.finished_at = utcnow()
    run.fetched = counters.fetched
    run.created = counters.created
    run.updated = counters.updated
    run.unchanged = counters.unchanged
    run.rejected_records = counters.rejected
    run.invalid_records = counters.invalid
    run.removed = counters.removed
    run.requests = client.requests if client else 0
    if error is not None:
        run.error_code = error.code[:80]
        run.error_detail = error.detail
    db.commit()
    logger.info(
        "feed sync source=%s mode=%s status=%s fetched=%s created=%s updated=%s error=%s",
        run.source.value,
        run.mode,
        status.value,
        counters.fetched,
        counters.created,
        counters.updated,
        run.error_code,
    )
    return run


def last_successful_run(
    db: Session, source: FeedSource, mode: str | None = None
) -> FeedSyncRun | None:
    stmt = select(FeedSyncRun).where(
        FeedSyncRun.source == source,
        FeedSyncRun.status.in_([SyncStatus.SUCCEEDED, SyncStatus.SKIPPED]),
    )
    if mode is not None:
        stmt = stmt.where(FeedSyncRun.mode == mode)
    return db.scalars(stmt.order_by(FeedSyncRun.finished_at.desc()).limit(1)).first()


def _history(
    db: Session,
    vuln: Vulnerability,
    source: FeedSource,
    change: str,
    previous: dict[str, Any],
    current: dict[str, Any],
    run: FeedSyncRun | None,
) -> None:
    db.add(
        VulnerabilityHistory(
            vulnerability_id=vuln.id,
            source=source,
            change=change,
            previous=previous,
            current=current,
            sync_run_id=run.id if run else None,
        )
    )


def _flag_matches(db: Session, vuln: Vulnerability, reason: str, details: dict[str, Any]) -> None:
    """A source change on a CVE already correlated in audits needs a human look.
    It never changes a match's status by itself."""
    matches = db.scalars(
        select(VulnerabilityMatch).where(VulnerabilityMatch.vulnerability_id == vuln.id)
    ).all()
    needs_review(db, matches, reason)
    for match in matches:
        db.add(
            VulnerabilityMatchEvent(
                match_id=match.id,
                organization_id=match.organization_id,
                kind="source_updated",
                actor_side="system",
                details={"reason": reason, **details},
            )
        )


# ---------------------------------------------------------------------------
# NVD
# ---------------------------------------------------------------------------


def _cvss_snapshot(v: Vulnerability) -> dict[str, Any]:
    return {
        "version": v.cvss_version,
        "score": str(v.cvss_base_score) if v.cvss_base_score is not None else None,
        "vector": v.cvss_vector,
        "source": v.cvss_source,
        "validation": v.cvss_validation.value if v.cvss_validation else None,
    }


def upsert_nvd(db: Session, parsed: NvdCve, run: FeedSyncRun | None) -> str:
    """Store one parsed NVD record. Returns created / updated / unchanged."""
    now = utcnow()
    vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == parsed.cve_id))
    created = vuln is None
    if vuln is None:
        vuln = Vulnerability(cve_id=parsed.cve_id, cwes=[], references=[])
        db.add(vuln)
        db.flush()
    elif vuln.nvd_raw_sha256 == parsed.raw_sha256:
        vuln.nvd_checked_at = now
        return "unchanged"

    before_status = vuln.nvd_status
    before_cvss = _cvss_snapshot(vuln)

    vuln.description = parsed.description
    vuln.nvd_status = parsed.status
    vuln.nvd_source_identifier = parsed.source_identifier
    vuln.published_at = parsed.published
    vuln.nvd_last_modified = parsed.last_modified
    vuln.cwes = parsed.cwes
    vuln.references = parsed.references
    vuln.nvd_raw = parsed.raw
    vuln.nvd_raw_sha256 = parsed.raw_sha256
    vuln.nvd_imported_at = now
    vuln.nvd_checked_at = now

    # Derived children are rebuilt from the (stored) raw record.
    vuln.metrics.clear()
    vuln.cpe_ranges.clear()
    db.flush()
    for m in parsed.metrics:
        vuln.metrics.append(
            VulnerabilityCvssMetric(
                position=m.position,
                version=m.version,
                source=m.source,
                metric_type=m.metric_type,
                vector=m.vector,
                source_base_score=m.source_score,
                source_severity=m.source_severity,
                computed_base_score=m.check.computed_score,
                validation=m.check.validation,
                validation_detail=m.check.detail,
                calculator=CALCULATOR,
            )
        )
    for i, r in enumerate(parsed.cpe_ranges):
        vuln.cpe_ranges.append(
            VulnerabilityCpeRange(
                position=i,
                configuration_index=r.configuration_index,
                has_conditions=r.has_conditions,
                vulnerable=r.vulnerable,
                criteria=r.criteria,
                part=r.part,
                vendor=r.vendor,
                product=r.product,
                version=r.version,
                version_start_including=r.version_start_including,
                version_start_excluding=r.version_start_excluding,
                version_end_including=r.version_end_including,
                version_end_excluding=r.version_end_excluding,
                match_criteria_id=r.match_criteria_id,
            )
        )

    selected = select_metric(parsed.metrics)
    if selected is None:
        # No usable CVSS: UNKNOWN. Never 0, never a guess.
        vuln.cvss_version = None
        vuln.cvss_vector = None
        vuln.cvss_base_score = None
        vuln.cvss_severity = None
        vuln.cvss_source = None
        worst = {m.check.validation for m in parsed.metrics}
        vuln.cvss_validation = (
            next(iter(worst - {CvssValidation.VALID, CvssValidation.SCORE_MISMATCH}), None)
            or CvssValidation.MISSING
        )
    else:
        vuln.cvss_version = selected.version
        vuln.cvss_vector = selected.vector
        vuln.cvss_base_score = selected.source_score  # the published value, unaltered
        vuln.cvss_severity = selected.source_severity
        vuln.cvss_source = f"{selected.source} ({selected.metric_type or 'n/a'})"[:200]
        vuln.cvss_validation = selected.check.validation

    after_cvss = _cvss_snapshot(vuln)
    if created:
        _history(
            db,
            vuln,
            FeedSource.NVD,
            "created",
            {},
            {"status": parsed.status, "cvss": after_cvss},
            run,
        )
        return "created"
    if before_status != parsed.status:
        change = "rejected" if parsed.rejected else "nvd_status"
        _history(
            db,
            vuln,
            FeedSource.NVD,
            change,
            {"status": before_status},
            {"status": parsed.status},
            run,
        )
        _flag_matches(
            db,
            vuln,
            "cve_rejected" if parsed.rejected else "source_updated",
            {"field": "nvd_status", "from": before_status, "to": parsed.status},
        )
    if before_cvss != after_cvss:
        _history(db, vuln, FeedSource.NVD, "cvss", before_cvss, after_cvss, run)
        _flag_matches(db, vuln, "source_updated", {"field": "cvss"})
    return "updated"


def _ingest_page(db: Session, items: list[Any], run: FeedSyncRun, c: _Counters) -> None:
    for item in items:
        c.fetched += 1
        try:
            parsed = parse_item(item)
        except InvalidRecordError:
            c.invalid += 1
            continue
        if parsed.rejected:
            c.rejected += 1
        outcome = upsert_nvd(db, parsed, run)
        if outcome == "created":
            c.created += 1
        elif outcome == "updated":
            c.updated += 1
        else:
            c.unchanged += 1


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def sync_nvd(
    db: Session,
    *,
    trigger: SyncTrigger = SyncTrigger.SCHEDULED,
    mode: str = "incremental",
    cve_id: str | None = None,
    virtual_match: str | None = None,
    user_id: uuid.UUID | None = None,
    client: FeedClient | None = None,
    now: datetime | None = None,
) -> FeedSyncRun:
    """Modes: ``incremental`` (lastModified window since the last success), ``cve`` (one
    CVE), ``product`` (``virtualMatchString`` CPE prefix), ``backfill`` (CVEs known only
    from KEV, a few per run)."""
    settings = get_settings()
    now = now or utcnow()
    base: dict[str, Any] = {"resultsPerPage": settings.nvd_results_per_page}
    params: dict[str, Any] = {}
    targets: list[str] = []
    if mode == "cve":
        if not cve_id or not CVE_ID_RE.match(cve_id):
            raise ValueError("invalid CVE id")
        params = {"cveId": cve_id}
        targets = [cve_id]
    elif mode == "product":
        if (
            not virtual_match
            or not virtual_match.startswith("cpe:2.3:")
            or len(virtual_match) > 300
        ):
            raise ValueError("invalid CPE match string")
        params = {"virtualMatchString": virtual_match}
    elif mode == "incremental":
        last = last_successful_run(db, FeedSource.NVD, "incremental")
        start = None
        if last and isinstance(last.cursor.get("window_end"), str):
            start = datetime.fromisoformat(last.cursor["window_end"])
        if start is None:
            start = now - timedelta(days=settings.nvd_initial_window_days)
        end = min(now, start + NVD_MAX_WINDOW)
        params = {"lastModStartDate": _iso(start), "lastModEndDate": _iso(end)}
    elif mode == "backfill":
        targets = list(
            db.scalars(
                select(Vulnerability.cve_id)
                .where(Vulnerability.nvd_raw.is_(None))
                .order_by(Vulnerability.nvd_checked_at.asc().nulls_first(), Vulnerability.cve_id)
                .limit(NVD_BACKFILL_PER_RUN)
            )
        )
    else:
        raise ValueError("unknown mode")

    run = _start_run(
        db, FeedSource.NVD, trigger, mode, {**params, "targets": len(targets)}, user_id
    )
    own = client is None
    client = client or make_client(FeedSource.NVD)
    headers = {}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key.get_secret_value()
    c = _Counters()
    try:
        if mode == "backfill":
            return _backfill(db, run, client, headers, targets, base, c)
        start_index = 0
        pages = 0
        while True:
            try:
                resp = client.get_json(
                    settings.nvd_api_url,
                    params={**base, **params, "startIndex": start_index},
                    headers=headers,
                )
                total, got_start, _per_page, items = validate_envelope(resp.data)
            except InvalidRecordError as exc:
                err = FeedError("invalid_format", str(exc))
                status = SyncStatus.PARTIAL if pages else SyncStatus.FAILED
                run.cursor = {**run.cursor, "next_start_index": start_index}
                return _finish(db, run, status, c, client, error=err)
            except FeedError as feed_err:
                status = SyncStatus.PARTIAL if pages else SyncStatus.FAILED
                run.cursor = {**run.cursor, "next_start_index": start_index}
                return _finish(db, run, status, c, client, error=feed_err)
            if got_start != start_index:
                return _finish(
                    db,
                    run,
                    SyncStatus.PARTIAL if pages else SyncStatus.FAILED,
                    c,
                    client,
                    error=FeedError("invalid_format", "startIndex mismatch"),
                )
            _ingest_page(db, items, run, c)
            pages += 1
            start_index += len(items)
            run.cursor = {"total": total, "next_start_index": start_index, "pages": pages}
            run.dataset_version = (
                str(resp.data.get("timestamp"))[:80] if resp.data.get("timestamp") else None
            )
            db.commit()
            if mode == "cve" and total == 0:
                # The CVE is not (or no longer) published by NVD. Keep what we have.
                existing = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve_id))
                if existing is not None:
                    existing.nvd_checked_at = utcnow()
                run.cursor = {**run.cursor, "not_found": True}
            if not items or start_index >= total:
                break
            if pages >= settings.nvd_max_pages_per_run:
                return _finish(db, run, SyncStatus.PARTIAL, c, client, error=FeedError("page_cap"))
        if mode == "incremental":
            run.cursor = {**run.cursor, "window_end": params["lastModEndDate"]}
        return _finish(db, run, SyncStatus.SUCCEEDED, c, client)
    except Exception:
        db.rollback()
        _finish(db, run, SyncStatus.FAILED, c, client, error=FeedError("internal_error"))
        raise
    finally:
        if own:
            client.close()


def _backfill(
    db: Session,
    run: FeedSyncRun,
    client: FeedClient,
    headers: dict[str, str],
    targets: list[str],
    base: dict[str, Any],
    c: _Counters,
) -> FeedSyncRun:
    settings = get_settings()
    failures = 0
    last_error: FeedError | None = None
    for cve in targets:
        try:
            resp = client.get_json(
                settings.nvd_api_url, params={**base, "cveId": cve}, headers=headers
            )
            _total, _s, _p, items = validate_envelope(resp.data)
        except (FeedError, InvalidRecordError) as exc:
            failures += 1
            last_error = (
                exc if isinstance(exc, FeedError) else FeedError("invalid_format", str(exc))
            )
            continue
        _ingest_page(db, items, run, c)
        if not items:
            v = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve))
            if v is not None:
                v.nvd_checked_at = utcnow()
        db.commit()
    if failures and failures == len(targets):
        return _finish(db, run, SyncStatus.FAILED, c, client, error=last_error)
    if failures:
        return _finish(db, run, SyncStatus.PARTIAL, c, client, error=last_error)
    return _finish(db, run, SyncStatus.SUCCEEDED, c, client)


# ---------------------------------------------------------------------------
# CISA KEV
# ---------------------------------------------------------------------------


def _parse_date(value: Any) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _kev_entry_ok(entry: Any) -> bool:
    return (
        isinstance(entry, dict)
        and isinstance(entry.get("cveID"), str)
        and bool(CVE_ID_RE.match(entry["cveID"]))
        and _parse_date(entry.get("dateAdded")) is not None
    )


def sync_kev(
    db: Session,
    *,
    trigger: SyncTrigger = SyncTrigger.SCHEDULED,
    user_id: uuid.UUID | None = None,
    client: FeedClient | None = None,
    origin: dict[str, Any] | None = None,
) -> FeedSyncRun:
    settings = get_settings()
    last = last_successful_run(db, FeedSource.CISA_KEV)
    headers: dict[str, str] = {}
    if last is not None:
        if last.cursor.get("etag"):
            headers["If-None-Match"] = str(last.cursor["etag"])
        if last.cursor.get("last_modified"):
            headers["If-Modified-Since"] = str(last.cursor["last_modified"])
    run = _start_run(
        db,
        FeedSource.CISA_KEV,
        trigger,
        "file_import" if origin else "catalog",
        {"conditional": bool(headers), **(origin or {})},
        user_id,
    )
    own = client is None
    client = client or make_client(FeedSource.CISA_KEV)
    c = _Counters()
    try:
        try:
            resp = client.get_json(settings.kev_url, headers=headers)
        except FeedError as err:
            return _finish(db, run, SyncStatus.FAILED, c, client, error=err)
        if resp.status == 304:
            run.cursor = dict(last.cursor) if last else {}
            run.dataset_version = last.dataset_version if last else None
            return _finish(db, run, SyncStatus.SKIPPED, c, client)
        data = resp.data
        entries = data.get("vulnerabilities") if isinstance(data, dict) else None
        if (
            not isinstance(data, dict)
            or not isinstance(entries, list)
            or not isinstance(data.get("catalogVersion"), str)
        ):
            return _finish(db, run, SyncStatus.FAILED, c, client, error=FeedError("invalid_format"))
        if isinstance(data.get("count"), int) and data["count"] != len(entries):
            return _finish(
                db,
                run,
                SyncStatus.FAILED,
                c,
                client,
                error=FeedError("invalid_format", "count does not match entries"),
            )
        version = data["catalogVersion"][:40]
        if last is not None and last.dataset_version == version:
            run.cursor = {
                **last.cursor,
                "etag": resp.headers.get("etag"),
                "last_modified": resp.headers.get("last-modified"),
            }
            run.dataset_version = version
            return _finish(db, run, SyncStatus.SKIPPED, c, client)

        seen: set[str] = set()
        now = utcnow()
        for entry in entries:
            c.fetched += 1
            if not _kev_entry_ok(entry):
                c.invalid += 1
                continue
            cve = entry["cveID"]
            if cve in seen:
                c.invalid += 1  # duplicate entry in the catalogue: first one wins
                continue
            seen.add(cve)
            outcome = _upsert_kev(db, entry, version, now, run)
            setattr(c, outcome, getattr(c, outcome) + 1)

        # Removals (never deletions).
        listed = db.scalars(select(Vulnerability).where(Vulnerability.kev_listed.is_(True))).all()
        gone = [v for v in listed if v.cve_id not in seen]
        guard_tripped = bool(listed) and len(seen) < KEV_SHRINK_GUARD * len(listed)
        if not guard_tripped:
            for v in gone:
                v.kev_listed = False
                v.kev_removed_at = now
                v.kev_checked_at = now
                _history(
                    db,
                    v,
                    FeedSource.CISA_KEV,
                    "kev_removed",
                    {"catalog_version": v.kev_catalog_version},
                    {"catalog_version": version},
                    run,
                )
                _flag_matches(db, v, "source_updated", {"field": "kev", "to": "removed"})
                c.removed += 1
        run.dataset_version = version
        run.cursor = {
            "etag": resp.headers.get("etag"),
            "last_modified": resp.headers.get("last-modified"),
            "catalog_count": len(entries),
            "sha256": resp.sha256,
        }
        db.commit()
        if guard_tripped:
            return _finish(
                db,
                run,
                SyncStatus.PARTIAL,
                c,
                client,
                error=FeedError("kev_shrink_guard", f"{len(seen)} listed vs {len(listed)} known"),
            )
        return _finish(db, run, SyncStatus.SUCCEEDED, c, client)
    except Exception:
        db.rollback()
        _finish(db, run, SyncStatus.FAILED, c, client, error=FeedError("internal_error"))
        raise
    finally:
        if own:
            client.close()


def _upsert_kev(
    db: Session, entry: dict[str, Any], version: str, now: datetime, run: FeedSyncRun
) -> str:
    cve = entry["cveID"]
    vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve))
    created = vuln is None
    if vuln is None:
        # Known only from KEV for now; NVD details are fetched by the backfill mode.
        vuln = Vulnerability(cve_id=cve, cwes=[], references=[])
        db.add(vuln)
        db.flush()
    raw_changed = vuln.kev_raw is None or canonical_sha256(vuln.kev_raw) != canonical_sha256(entry)
    was_listed = vuln.kev_listed
    vuln.kev_checked_at = now
    vuln.kev_catalog_version = version
    if not raw_changed and was_listed:
        return "unchanged"
    vuln.kev_listed = True
    vuln.kev_removed_at = None
    vuln.kev_date_added = _parse_date(entry.get("dateAdded"))
    vuln.kev_due_date = _parse_date(entry.get("dueDate"))
    vuln.kev_required_action = entry.get("requiredAction")
    vuln.kev_notes = entry.get("notes")
    ransomware = entry.get("knownRansomwareCampaignUse")
    vuln.kev_ransomware_use = str(ransomware)[:20] if ransomware else None
    vuln.kev_raw = entry
    if not was_listed:
        _history(
            db,
            vuln,
            FeedSource.CISA_KEV,
            "kev_added",
            {},
            {"date_added": entry.get("dateAdded"), "catalog_version": version},
            run,
        )
        if not created:
            _flag_matches(db, vuln, "source_updated", {"field": "kev", "to": "listed"})
            fixes.on_kev(db, vuln)
    else:
        _history(
            db, vuln, FeedSource.CISA_KEV, "kev_updated", {}, {"catalog_version": version}, run
        )
    return "created" if created else "updated"


# ---------------------------------------------------------------------------
# FIRST EPSS
# ---------------------------------------------------------------------------


def _prob(value: Any) -> Decimal | None:
    try:
        d = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None
    if not d.is_finite() or d < 0 or d > 1:
        return None
    return d.quantize(Decimal("0.000000001"))


def _chunks(items: list[str], size: int) -> Iterable[list[str]]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


def sync_epss(
    db: Session,
    *,
    trigger: SyncTrigger = SyncTrigger.SCHEDULED,
    user_id: uuid.UUID | None = None,
    cve_ids: list[str] | None = None,
    client: FeedClient | None = None,
) -> FeedSyncRun:
    """EPSS for the CVEs the platform tracks (oldest check first, bounded per run).
    A CVE absent from the answer keeps no EPSS value (never 0)."""
    settings = get_settings()
    if cve_ids is None:
        cve_ids = list(
            db.scalars(
                select(Vulnerability.cve_id)
                .order_by(Vulnerability.epss_checked_at.asc().nulls_first(), Vulnerability.cve_id)
                .limit(settings.epss_max_cves_per_run)
            )
        )
    cve_ids = [c for c in cve_ids if CVE_ID_RE.match(c)]
    run = _start_run(db, FeedSource.FIRST_EPSS, trigger, "batch", {"cves": len(cve_ids)}, user_id)
    own = client is None
    client = client or make_client(FeedSource.FIRST_EPSS)
    c = _Counters()
    dataset: str | None = None
    batches_ok = 0
    error: FeedError | None = None
    try:
        for batch in _chunks(cve_ids, settings.epss_batch_size):
            try:
                resp = client.get_json(settings.epss_api_url, params={"cve": ",".join(batch)})
            except FeedError as err:
                error = err
                break
            data = resp.data
            rows = data.get("data") if isinstance(data, dict) else None
            if not isinstance(rows, list) or (
                isinstance(data, dict) and data.get("status") != "OK"
            ):
                error = FeedError("invalid_format")
                break
            by_cve: dict[str, dict[str, Any]] = {}
            for row in rows:
                c.fetched += 1
                if (
                    not isinstance(row, dict)
                    or row.get("cve") not in batch
                    or _prob(row.get("epss")) is None
                    or _prob(row.get("percentile")) is None
                    or _parse_date(row.get("date")) is None
                ):
                    c.invalid += 1
                    continue
                by_cve[row["cve"]] = row
            now = utcnow()
            vulns = db.scalars(select(Vulnerability).where(Vulnerability.cve_id.in_(batch))).all()
            for v in vulns:
                v.epss_checked_at = now
                row = by_cve.get(v.cve_id)
                if row is None:
                    c.unchanged += 1  # FIRST has no score for this CVE: leave it absent
                    continue
                score = _prob(row["epss"])
                assert score is not None
                previous = v.epss_score
                v.epss_score = score
                v.epss_percentile = _prob(row["percentile"])
                v.epss_date = _parse_date(row["date"])
                v.epss_model_version = str(data.get("version") or "")[:40] or None
                v.epss_raw = row
                dataset = row["date"]
                epss_date = v.epss_date
                assert epss_date is not None and v.epss_percentile is not None
                # Sprint 05.1: per-date history (never rewritten).
                from app.services.vuln.epss_import import write_history

                write_history(
                    db, v, epss_date, score, v.epss_percentile, v.epss_model_version, run.id
                )
                if previous is None:
                    _history(
                        db,
                        v,
                        FeedSource.FIRST_EPSS,
                        "epss_first",
                        {},
                        {"epss": row["epss"], "date": row["date"]},
                        run,
                    )
                    c.created += 1
                elif abs(score - previous) >= EPSS_CHANGE_THRESHOLD:
                    _history(
                        db,
                        v,
                        FeedSource.FIRST_EPSS,
                        "epss_change",
                        {"epss": str(previous)},
                        {"epss": row["epss"], "date": row["date"]},
                        run,
                    )
                    c.updated += 1
                else:
                    c.updated += 1
            db.commit()
            batches_ok += 1
        run.dataset_version = dataset
        run.cursor = {"batches": batches_ok}
        if error is not None:
            status = SyncStatus.PARTIAL if batches_ok else SyncStatus.FAILED
            return _finish(db, run, status, c, client, error=error)
        return _finish(db, run, SyncStatus.SUCCEEDED, c, client)
    except Exception:
        db.rollback()
        _finish(db, run, SyncStatus.FAILED, c, client, error=FeedError("internal_error"))
        raise
    finally:
        if own:
            client.close()


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------


# Only runs that refresh the source as a whole say anything about its freshness: a
# targeted NVD fetch (one CVE, one product) or a file import does not.
DATASET_MODES = {
    FeedSource.NVD: "incremental",
    FeedSource.CISA_KEV: "catalog",
    FeedSource.FIRST_EPSS: "batch",
}


def feed_status(db: Session, stale_days: dict[str, int]) -> list[dict[str, Any]]:
    """Per source: last run, last dataset-wide success, and whether the data is stale/unknown."""
    now = utcnow()
    out = []
    keys = {FeedSource.NVD: "nvd", FeedSource.CISA_KEV: "kev", FeedSource.FIRST_EPSS: "epss"}
    for source, key in keys.items():
        last_run = db.scalars(
            select(FeedSyncRun)
            .where(FeedSyncRun.source == source)
            .order_by(FeedSyncRun.started_at.desc())
            .limit(1)
        ).first()
        ok = last_successful_run(db, source, DATASET_MODES[source])
        limit = timedelta(days=stale_days.get(key, 7))
        reference = ok.finished_at if ok else None
        if source == FeedSource.FIRST_EPSS:
            # Sprint 05.1: a successful offline import of a FIRST daily file counts by the
            # date of its scores (known from the file), never by when it was imported.
            imported = last_successful_run(db, source, "file_import")
            if imported is not None and imported.dataset_version:
                try:
                    scored = datetime.combine(
                        date.fromisoformat(imported.dataset_version), datetime.min.time(), UTC
                    )
                except ValueError:
                    scored = None
                if scored is not None and (reference is None or scored > reference):
                    ok, reference = imported, scored
        if ok is None or reference is None:
            freshness = "never_synced"
        elif now - reference > limit:
            freshness = "stale"
        else:
            freshness = "fresh"
        out.append(
            {
                "source": source.value,
                "freshness": freshness,
                "last_success_at": ok.finished_at if ok else None,
                "dataset_version": ok.dataset_version if ok else None,
                "last_run": last_run,
            }
        )
    return out


# --- Offline import of files in the official formats (air-gapped installations) ---------


class FileImportError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _read_feed_file(path: str) -> tuple[Any, str, str]:
    """(parsed JSON, sha256, file name) of a local feed file, size-capped like a download."""
    import hashlib
    import json
    import os

    limit = get_settings().feed_max_response_bytes
    try:
        with open(path, "rb") as fh:
            raw = fh.read(limit + 1)
    except OSError:
        raise FileImportError("unreadable") from None
    if len(raw) > limit:
        raise FileImportError("too_large")
    try:
        data = json.loads(raw)
    except ValueError:
        raise FileImportError("invalid_json") from None
    return data, hashlib.sha256(raw).hexdigest(), os.path.basename(path)[:200]


def import_nvd_file(db: Session, path: str, user_id: uuid.UUID | None = None) -> FeedSyncRun:
    """Import one NVD CVE API 2.0 response saved to disk (mode ``file_import``).

    The records go through exactly the same parsing, CVSS validation and history as an API
    sync. The run records the file name and SHA-256 as provenance; it never advances the
    incremental cursor and does not make the NVD dataset count as fresh.
    """
    data, digest, name = _read_feed_file(path)
    try:
        total, _start, _per_page, items = validate_envelope(data)
    except InvalidRecordError:
        raise FileImportError("invalid_format") from None
    if len(items) > total:
        raise FileImportError("invalid_format")
    run = _start_run(
        db,
        FeedSource.NVD,
        SyncTrigger.MANUAL,
        "file_import",
        {"file": name, "sha256": digest, "items": len(items)},
        user_id,
    )
    c = _Counters()
    try:
        _ingest_page(db, items, run, c)
        run.cursor = {"file": name, "sha256": digest, "timestamp": data.get("timestamp")}
        db.commit()
        status = SyncStatus.SUCCEEDED if len(items) == total else SyncStatus.PARTIAL
        err = None if len(items) == total else FeedError("partial_file", f"{len(items)}/{total}")
        return _finish(db, run, status, c, None, error=err)
    except Exception:
        db.rollback()
        _finish(db, run, SyncStatus.FAILED, c, None, error=FeedError("internal_error"))
        raise


def import_kev_file(db: Session, path: str, user_id: uuid.UUID | None = None) -> FeedSyncRun:
    """Import a saved copy of the full CISA KEV catalogue (same rules as ``sync_kev``,
    including the shrink guard: a partial catalogue cannot silently de-list entries).

    Recorded as mode ``file_import``: the age of a saved file is unknown, so it does not
    make the KEV source count as fresh (its ``catalogVersion`` is kept as the version)."""
    import json

    import httpx

    data, digest, name = _read_feed_file(path)
    body = json.dumps(data).encode()
    settings = get_settings()
    client = FeedClient(
        timeout=settings.feed_timeout_seconds,
        max_retries=0,
        max_bytes=settings.feed_max_response_bytes,
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200, content=body, headers={"content-type": "application/json"}
            )
        ),
    )
    try:
        return sync_kev(
            db,
            trigger=SyncTrigger.MANUAL,
            user_id=user_id,
            client=client,
            origin={"file": name, "sha256": digest},
        )
    finally:
        client.close()
