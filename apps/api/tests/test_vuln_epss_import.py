"""Sprint 05.1 — offline import of FIRST EPSS daily files.

The fixture ``epss_scores_subset.csv(.gz)`` is a reduced copy of the real FIRST daily
file (rows unmodified, see tests/fixtures/vuln/README.md). Variants (empty, malformed,
out of range...) are derived from it in the tests.
"""

from __future__ import annotations

import gzip
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.vuln import FeedSource, SyncStatus
from app.models.vulnerability import FeedSyncRun, Vulnerability, VulnerabilityEpssScore
from app.services.vuln import epss_import, feeds
from app.services.vuln.feeds import FileImportError
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_vuln_workflow import ingest as ingest_feeds

FIXTURES = Path(__file__).parent / "fixtures" / "vuln"
CSV = (FIXTURES / "epss_scores_subset.csv").read_bytes()
GZ = (FIXTURES / "epss_scores_subset.csv.gz").read_bytes()
TODAY = date(2026, 12, 10)
META = b"#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z"


def variant(meta: bytes | None = None, extra: bytes = b"", drop_rows: int = 0) -> bytes:
    lines = CSV.splitlines()
    if meta is not None:
        lines[0] = meta
    if drop_rows:
        lines = lines[:-drop_rows]
    return b"\n".join(lines) + b"\n" + extra


def vuln(db: Session, cve: str) -> Vulnerability:
    v = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve))
    assert v is not None
    return v


def history(db: Session, v: Vulnerability) -> list[VulnerabilityEpssScore]:
    return list(
        db.scalars(
            select(VulnerabilityEpssScore)
            .where(VulnerabilityEpssScore.vulnerability_id == v.id)
            .order_by(VulnerabilityEpssScore.score_date)
        )
    )


def runs(db: Session) -> list[FeedSyncRun]:
    return list(
        db.scalars(
            select(FeedSyncRun)
            .where(FeedSyncRun.source == FeedSource.FIRST_EPSS, FeedSyncRun.mode == "file_import")
            .order_by(FeedSyncRun.started_at)
        )
    )


def test_real_format_parses_plain_and_gzip() -> None:
    for raw in (CSV, GZ):
        parsed = epss_import.parse(raw, today=TODAY)
        assert parsed.model_version == "v2026.06.15"
        assert parsed.score_date == date(2026, 12, 10)
        assert parsed.rows["CVE-2021-41773"] == (Decimal("0.99992"), Decimal("0.99985"))
        assert parsed.rows["CVE-2021-44228"] == (Decimal("0.99999"), Decimal("1.0"))


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b"", "empty"),
        (b"   \n", "empty"),
        (META + b"\ncve,epss,percentile\n", "empty"),
        (b"cve,epss,percentile\nCVE-2021-41773,0.5,0.5\n", "missing_metadata"),
        (META + b"\ncve,score\nCVE-2021-41773,0.5\n", "invalid_header"),
        (variant(extra=b"CVE-2021-0001,1.5,0.2\n"), "score_out_of_range"),
        (variant(extra=b"CVE-2021-0001,-0.1,0.2\n"), "score_out_of_range"),
        (variant(extra=b"CVE-2021-0001,0.1,1.0001\n"), "score_out_of_range"),
        (variant(extra=b"CVE-2021-0001,abc,0.2\n"), "invalid_score"),
        (variant(extra=b"CVE-2021-0001,NaN,0.2\n"), "invalid_score"),
        (variant(extra=b"CVE-21-1,0.1,0.2\n"), "invalid_cve_id"),
        (variant(extra=b"cve-2021-0001,0.1,0.2\n"), "invalid_cve_id"),
        (variant(extra=b"CVE-2021-41773,0.1,0.2\n"), "duplicate_cve"),
        (variant(extra=b"CVE-2021-0001,0.1\n"), "invalid_row"),  # partial last line
        (
            variant(meta=b"#model_version:v1,score_date:2099-01-01T00:00:00Z"),
            "score_date_in_future",
        ),
        (variant(meta=b"#model_version:v1,score_date:2019-01-01T00:00:00Z"), "invalid_score_date"),
        (variant(meta=b"#model_version:v1,score_date:yesterday-ish"), "invalid_score_date"),
        (GZ[: len(GZ) // 2], "truncated_or_corrupt"),  # interrupted download
        (b"\xff\xfe" + CSV, "invalid_encoding"),
        (bytes([0xC3, 0x28]) + CSV, "invalid_encoding"),
    ],
)
def test_malformed_files_are_refused(raw: bytes, code: str) -> None:
    with pytest.raises(FileImportError) as exc:
        epss_import.parse(raw, today=TODAY)
    assert exc.value.code == code


def test_size_and_row_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(epss_import, "MAX_FILE_BYTES", 1000)
    with pytest.raises(FileImportError) as exc:
        epss_import.parse(CSV, today=TODAY)
    assert exc.value.code == "too_large"
    monkeypatch.setattr(epss_import, "MAX_FILE_BYTES", 10_000_000)
    monkeypatch.setattr(epss_import, "MAX_CSV_BYTES", 1000)
    with pytest.raises(FileImportError) as exc:  # gzip bomb guard
        epss_import.parse(gzip.compress(CSV * 10), today=TODAY)
    assert exc.value.code == "too_large"
    monkeypatch.setattr(epss_import, "MAX_CSV_BYTES", 10_000_000)
    monkeypatch.setattr(epss_import, "MAX_ROWS", 10)
    with pytest.raises(FileImportError) as exc:
        epss_import.parse(CSV, today=TODAY)
    assert exc.value.code == "too_many_rows"


def test_valid_import_history_provenance_and_freshness(
    eng: Engagement,
    privileged,
    db: Session,  # noqa: F811
) -> None:
    ingest_feeds(db)  # NVD CVE-2021-41773 + API EPSS (score date 2026-12-09)
    v = vuln(db, "CVE-2021-41773")
    api_score = v.epss_score
    assert v.epss_date == date(2026, 12, 9)
    assert [h.score_date for h in history(db, v)] == [date(2026, 12, 9)]  # API sync history
    admin = privileged(None, None, platform_admin=True)

    r = admin.post(
        "/admin/vulnerability-feeds/epss/import",
        files={"file": ("epss_scores-2026-12-10.csv.gz", GZ, "application/gzip")},
    )
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["status"] == "succeeded" and run["mode"] == "file_import"
    assert run["dataset_version"] == "2026-12-10"
    assert run["params"]["file"] == "epss_scores-2026-12-10.csv.gz"
    assert len(run["params"]["sha256"]) == 64 and run["params"]["bytes"] == len(GZ)
    assert run["params"]["model_version"] == "v2026.06.15"
    assert run["triggered_by_user_id"] == str(admin.user.id)
    # Known CVEs: CVE-2021-41773 (NVD) and CVE-2021-44228 (KEV).
    assert run["fetched"] == 57 and run["created"] == 2
    # Unknown CVEs are counted, never created.
    assert run["cursor"]["unknown_cves"] == 55
    assert db.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-1999-0001")) is None

    db.expire_all()
    v = vuln(db, "CVE-2021-41773")
    assert v.epss_score == Decimal("0.99992") and v.epss_date == date(2026, 12, 10)
    hist = history(db, v)
    assert [(h.score_date, h.epss) for h in hist] == [
        (date(2026, 12, 9), api_score),
        (date(2026, 12, 10), Decimal("0.99992")),
    ]
    assert str(hist[1].sync_run_id) == run["id"]
    status = {s["source"]: s for s in feeds.feed_status(db, {"epss": 3650})}
    assert status["first_epss"]["freshness"] == "fresh"
    assert feeds.last_successful_run(db, FeedSource.FIRST_EPSS, "file_import") is not None


def test_repeated_and_older_imports_never_rewrite_history(db: Session) -> None:
    ingest_feeds(db)
    first = epss_import.import_epss(db, CSV, "a.csv", today=TODAY)
    assert first.created == 2  # CVE-2021-41773 and CVE-2021-44228
    # Same file again: nothing new, nothing rewritten.
    again = epss_import.import_epss(db, CSV, "a.csv", today=TODAY)
    assert again.status == SyncStatus.SUCCEEDED
    assert (again.created, again.unchanged) == (0, 2)
    # Same date, different value: kept as it was (counted as a conflict).
    changed = CSV.replace(b"CVE-2021-41773,0.99992,", b"CVE-2021-41773,0.10000,")
    conflict = epss_import.import_epss(db, changed, "b.csv", today=TODAY)
    assert conflict.cursor["history_conflicts"] == 1
    v = vuln(db, "CVE-2021-41773")
    assert v.epss_score == Decimal("0.99992")
    # An older file adds history, but the newer score stays current.
    old = variant(meta=b"#model_version:v2025.03.14,score_date:2026-11-01T12:00:00Z")
    run = epss_import.import_epss(db, old, "old.csv", today=TODAY)
    assert run.cursor["older_than_current"] == 2 and run.created == 2
    db.expire_all()
    v = vuln(db, "CVE-2021-41773")
    assert v.epss_date == date(2026, 12, 10) and v.epss_score == Decimal("0.99992")
    assert [h.score_date for h in history(db, v)] == [
        date(2026, 11, 1),
        date(2026, 12, 9),
        date(2026, 12, 10),
    ]


def test_refused_and_interrupted_imports_write_nothing_and_stay_unfresh(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    ingest_feeds(db)
    before = vuln(db, "CVE-2021-41773").epss_score
    with pytest.raises(FileImportError):
        epss_import.import_epss(db, variant(extra=b"CVE-2021-0001,7,0\n"), "bad.csv", today=TODAY)
    refused = runs(db)[-1]
    assert refused.status == SyncStatus.FAILED and refused.error_code == "score_out_of_range"
    assert refused.params["file"] == "bad.csv" and len(refused.params["sha256"]) == 64

    def boom(offset: int) -> None:
        raise RuntimeError("worker killed")

    monkeypatch.setattr(epss_import, "_checkpoint", boom)
    with pytest.raises(RuntimeError):
        epss_import.import_epss(db, CSV, "good.csv", today=TODAY)
    interrupted = runs(db)[-1]
    assert interrupted.status == SyncStatus.FAILED and interrupted.error_code == "interrupted"
    db.expire_all()
    v = vuln(db, "CVE-2021-41773")
    assert v.epss_score == before and v.epss_date == date(2026, 12, 9)
    assert [h.score_date for h in history(db, v)] == [date(2026, 12, 9)]
    # Only the API batch sync counts for freshness; no failed import does.
    assert feeds.last_successful_run(db, FeedSource.FIRST_EPSS, "file_import") is None


def test_only_platform_admins_can_import(
    eng: Engagement,
    privileged,
    db: Session,  # noqa: F811
) -> None:
    files = {"file": ("epss.csv", CSV, "text/csv")}
    for s in (eng.lead, eng.auditor, eng.client_admin, eng.client_user):
        r = s.post("/admin/vulnerability-feeds/epss/import", files=files)
        assert r.status_code in (401, 403), r.text
    assert runs(db) == []
    admin = privileged(None, None, platform_admin=True)
    r = admin.post(
        "/admin/vulnerability-feeds/epss/import",
        files={"file": ("bad.csv", b"not an epss file", "text/csv")},
    )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "vuln.epss_import_refused"
    assert "missing_metadata" in r.json()["error"]["message"]
    assert runs(db)[-1].error_code == "missing_metadata"  # the refused attempt is recorded


def test_cli_import(tmp_path: Any, db: Session, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    from app import cli

    monkeypatch.setattr(cli, "get_sessionmaker", lambda: lambda: _NoClose(db))
    path = tmp_path / "epss_scores.csv.gz"
    path.write_bytes(GZ)
    cli.main(["vuln-import", "--source", "epss", "--file", str(path)])
    assert "status=succeeded" in capsys.readouterr().out
    bad = tmp_path / "bad.csv"
    bad.write_bytes(b"")
    with pytest.raises(SystemExit) as exc:
        cli.main(["vuln-import", "--source", "epss", "--file", str(bad)])
    assert exc.value.code == 2


class _NoClose:
    def __init__(self, db: Session) -> None:
        self._db = db

    def __getattr__(self, name: str) -> Any:
        return getattr(self._db, name)

    def close(self) -> None:
        pass
