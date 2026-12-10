"""Sprint 05 §17 A/B — feed ingestion and CVSS validation (deterministic, real fixtures)."""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.vuln import CvssValidation, FeedSource, SyncStatus, SyncTrigger
from app.db.base import utcnow
from app.models.vulnerability import (
    FeedSyncRun,
    Vulnerability,
    VulnerabilityCpeRange,
    VulnerabilityHistory,
)
from app.services.vuln import cvss as cvss_mod
from app.services.vuln import feeds
from app.services.vuln.http import FeedError
from tests.vuln_helpers import Recorder, json_response, load, nvd_single


def _vuln(db: Session, cve: str) -> Vulnerability:
    v = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve))
    assert v is not None
    return v


# --------------------------------------------------------------------------- CVSS (§17 B)


def test_cvss_v31_valid_matches_nvd() -> None:
    check = cvss_mod.validate("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)
    assert check.validation == CvssValidation.VALID
    assert check.computed_score == Decimal("9.8")


def test_cvss_v40_valid_matches_nvd_fixture() -> None:
    page = load("nvd_page_mixed.json")
    cve = next(i for i in page["vulnerabilities"] if i["cve"]["id"] == "CVE-2026-111881")
    data = cve["cve"]["metrics"]["cvssMetricV40"][0]["cvssData"]
    check = cvss_mod.validate("4.0", data["vectorString"], data["baseScore"])
    assert check.validation == CvssValidation.VALID
    assert check.computed_score == Decimal(str(data["baseScore"]))


def test_cvss_invalid_vector_never_scored() -> None:
    check = cvss_mod.validate("3.1", "CVSS:3.1/AV:Q/AC:L", 9.8)
    assert check.validation == CvssValidation.INVALID_VECTOR
    assert check.computed_score is None


def test_cvss_version_prefix_mismatch() -> None:
    check = cvss_mod.validate("3.1", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)
    assert check.validation == CvssValidation.VERSION_MISMATCH
    assert check.computed_score is None


def test_cvss_missing_vector_is_not_zero() -> None:
    check = cvss_mod.validate("3.1", None, None)
    assert check.validation == CvssValidation.MISSING
    assert check.computed_score is None


def test_cvss_score_mismatch_keeps_both() -> None:
    check = cvss_mod.validate("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 7.0)
    assert check.validation == CvssValidation.SCORE_MISMATCH
    assert check.computed_score == Decimal("9.8")


def test_cvss_unsupported_version() -> None:
    assert cvss_mod.validate("5.0", "CVSS:5.0/AV:N", 1).validation == (
        CvssValidation.UNSUPPORTED_VERSION
    )


def test_select_metric_prefers_primary_v31_and_skips_invalid() -> None:
    metrics = cvss_mod.parse_nvd_metrics(
        {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:X",
                        "baseScore": 9.0,
                    },
                },
                {
                    "source": "cna",
                    "type": "Secondary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8,
                    },
                },
            ],
            "ssvcV203": [{"source": "x", "other": {}}],
        }
    )
    assert [m.check.validation for m in metrics] == [
        CvssValidation.INVALID_VECTOR,
        CvssValidation.VALID,
    ]
    chosen = cvss_mod.select_metric(metrics)
    assert chosen is not None and chosen.source == "cna"


# --------------------------------------------------------------------------- NVD (§17 A)


def test_nvd_valid_record_is_stored_with_provenance(db: Session) -> None:
    rec = Recorder(nvd_single("nvd_cve_2021_41773.json"))
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client())
    assert run.status == SyncStatus.SUCCEEDED and run.created == 1
    v = _vuln(db, "CVE-2021-41773")
    assert v.nvd_raw is not None and v.nvd_raw["id"] == "CVE-2021-41773"
    assert len(v.nvd_raw_sha256 or "") == 64
    assert v.cvss_version == "3.1" and v.cvss_base_score == Decimal("9.8")
    assert v.cvss_validation == CvssValidation.VALID
    assert "nvd@nist.gov" in (v.cvss_source or "")
    assert {m.version for m in v.metrics} == {"3.1", "2.0"}
    assert "CWE-22" in v.cwes
    ranges = db.scalars(
        select(VulnerabilityCpeRange).where(VulnerabilityCpeRange.vulnerability_id == v.id)
    ).all()
    assert any(
        r.vendor == "apache" and r.product == "http_server" and r.version == "2.4.49"
        for r in ranges
    )
    assert rec.requests[0].url.params["cveId"] == "CVE-2021-41773"
    assert "apiKey" not in rec.requests[0].headers


def test_nvd_mixed_page_statuses_and_missing_cvss(db: Session) -> None:
    rec = Recorder(lambda _r: json_response(load("nvd_page_mixed.json")))
    run = feeds.sync_nvd(db, mode="product", virtual_match="cpe:2.3:a:x:y", client=rec.client())
    assert run.status == SyncStatus.SUCCEEDED
    assert run.created == 5 and run.rejected_records == 1
    received = _vuln(db, "CVE-2026-143484")
    assert received.cvss_base_score is None  # UNKNOWN, never 0
    assert received.cvss_validation == CvssValidation.MISSING
    rejected = _vuln(db, "CVE-2026-6991")
    assert rejected.nvd_status == "Rejected"
    v2only = _vuln(db, "CVE-2008-2066")
    assert v2only.cvss_version == "2.0" and v2only.cvss_base_score == Decimal("4.3")
    v4 = _vuln(db, "CVE-2026-111881")
    assert v4.cvss_version == "3.1" and {m.version for m in v4.metrics} == {"4.0", "3.1"}


def test_nvd_invalid_records_are_counted_not_stored(db: Session) -> None:
    page = load("nvd_page_mixed.json")
    page["vulnerabilities"].append({"cve": {"id": "NOT-A-CVE"}})
    page["vulnerabilities"].append({"nope": 1})
    rec = Recorder(lambda _r: json_response(page))
    run = feeds.sync_nvd(db, mode="product", virtual_match="cpe:2.3:a:x:y", client=rec.client())
    assert run.invalid_records == 2 and run.created == 5


def test_nvd_invalid_envelope_fails_without_changes(db: Session) -> None:
    rec = Recorder(lambda _r: json_response({"format": "SOMETHING", "vulnerabilities": []}))
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client())
    assert run.status == SyncStatus.FAILED and run.error_code == "invalid_format"
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 0


def test_nvd_unavailable_retries_then_fails(db: Session) -> None:
    rec = Recorder(lambda _r: httpx.Response(503))
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client(max_retries=2))
    assert run.status == SyncStatus.FAILED and run.error_code == "unavailable"
    assert len(rec.requests) == 3 and rec.sleeps == [1.0, 2.0]


def test_nvd_timeout(db: Session) -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    rec = Recorder(boom)
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client(max_retries=1))
    assert run.status == SyncStatus.FAILED and run.error_code == "timeout"
    assert len(rec.requests) == 2


def test_nvd_retry_after_is_honoured_then_succeeds(db: Session) -> None:
    calls = {"n": 0}
    good = load("nvd_cve_2021_41773.json")

    def flaky(_r: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return json_response(good)

    rec = Recorder(flaky)
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client())
    assert run.status == SyncStatus.SUCCEEDED and rec.sleeps == [7.0]


def test_nvd_http_error_not_retried(db: Session) -> None:
    rec = Recorder(lambda _r: httpx.Response(404))
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client())
    assert run.error_code == "http_404" and len(rec.requests) == 1


def test_nvd_response_size_cap(db: Session) -> None:
    rec = Recorder(nvd_single("nvd_cve_2021_41773.json"))
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client(max_bytes=2048))
    assert run.status == SyncStatus.FAILED and run.error_code == "too_large"


def test_nvd_pagination_follows_start_index(db: Session) -> None:
    p0, p1 = load("nvd_nginx_p0.json"), load("nvd_nginx_p1.json")
    # Real pages of a 41-result query; we stop after the two downloaded pages by
    # declaring the total that they cover (the records themselves are unmodified).
    p0["totalResults"] = p1["totalResults"] = len(p0["vulnerabilities"]) + len(
        p1["vulnerabilities"]
    )

    def pages(r: httpx.Request) -> httpx.Response:
        return json_response(p0 if r.url.params["startIndex"] == "0" else p1)

    rec = Recorder(pages)
    run = feeds.sync_nvd(
        db, mode="product", virtual_match="cpe:2.3:a:f5:nginx", client=rec.client()
    )
    assert run.status == SyncStatus.SUCCEEDED
    assert [r.url.params["startIndex"] for r in rec.requests] == [
        "0",
        str(len(p0["vulnerabilities"])),
    ]
    assert run.created == p0["totalResults"]


def test_nvd_page_cap_gives_partial_with_cursor(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "nvd_max_pages_per_run", 1)
    p0 = load("nvd_nginx_p0.json")  # totalResults 41, 3 per page
    rec = Recorder(lambda _r: json_response(p0))
    run = feeds.sync_nvd(
        db, mode="product", virtual_match="cpe:2.3:a:f5:nginx", client=rec.client()
    )
    assert run.status == SyncStatus.PARTIAL and run.error_code == "page_cap"
    assert run.cursor["next_start_index"] == 3 and run.cursor["total"] == 41


def test_nvd_later_page_failure_is_partial(db: Session) -> None:
    p0 = load("nvd_nginx_p0.json")

    def pages(r: httpx.Request) -> httpx.Response:
        return json_response(p0) if r.url.params["startIndex"] == "0" else httpx.Response(500)

    rec = Recorder(pages)
    run = feeds.sync_nvd(
        db, mode="product", virtual_match="cpe:2.3:a:f5:nginx", client=rec.client(max_retries=0)
    )
    assert run.status == SyncStatus.PARTIAL and run.created == 3
    assert run.cursor["next_start_index"] == 3


def test_nvd_duplicate_and_unchanged_records(db: Session) -> None:
    rec = Recorder(nvd_single("nvd_cve_2021_41773.json"))
    feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client())
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client())
    assert run.unchanged == 1 and run.created == 0 and run.updated == 0
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 1
    # Duplicate inside one page: stored once.
    page = load("nvd_cve_2021_41773.json")
    page["vulnerabilities"] *= 2
    page["totalResults"] = page["resultsPerPage"] = 2
    run = feeds.sync_nvd(
        db,
        mode="cve",
        cve_id="CVE-2021-41773",
        client=Recorder(lambda _r: json_response(page)).client(),
    )
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 1


def test_nvd_modified_record_keeps_history(db: Session) -> None:
    feeds.sync_nvd(
        db,
        mode="cve",
        cve_id="CVE-2021-41773",
        client=Recorder(nvd_single("nvd_cve_2021_41773.json")).client(),
    )
    changed = load("nvd_cve_2021_41773.json")
    cve = changed["vulnerabilities"][0]["cve"]
    cve["vulnStatus"] = "Modified"
    cve["lastModified"] = "2026-12-10T00:00:00.000"
    cve["metrics"].pop("cvssMetricV31")
    run = feeds.sync_nvd(
        db,
        mode="cve",
        cve_id="CVE-2021-41773",
        client=Recorder(lambda _r: json_response(changed)).client(),
    )
    assert run.updated == 1
    v = _vuln(db, "CVE-2021-41773")
    assert v.cvss_version == "2.0"
    changes = db.scalars(
        select(VulnerabilityHistory.change).where(VulnerabilityHistory.vulnerability_id == v.id)
    ).all()
    assert {"created", "nvd_status", "cvss"} <= set(changes)


def test_nvd_cve_no_longer_published_is_kept(db: Session) -> None:
    feeds.sync_nvd(
        db,
        mode="cve",
        cve_id="CVE-2021-41773",
        client=Recorder(nvd_single("nvd_cve_2021_41773.json")).client(),
    )
    empty = load("nvd_cve_2021_41773.json")
    empty["vulnerabilities"] = []
    empty["totalResults"] = 0
    run = feeds.sync_nvd(
        db,
        mode="cve",
        cve_id="CVE-2021-41773",
        client=Recorder(lambda _r: json_response(empty)).client(),
    )
    assert run.status == SyncStatus.SUCCEEDED and run.cursor.get("not_found") is True
    v = _vuln(db, "CVE-2021-41773")
    assert v.nvd_raw is not None and v.cvss_base_score == Decimal("9.8")


def test_nvd_incremental_window_and_cursor(db: Session) -> None:
    empty = {
        "resultsPerPage": 0,
        "startIndex": 0,
        "totalResults": 0,
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2026-12-10T00:00:00.000",
        "vulnerabilities": [],
    }
    rec = Recorder(lambda _r: json_response(empty))
    now = utcnow()
    run1 = feeds.sync_nvd(db, client=rec.client(), now=now)
    assert run1.status == SyncStatus.SUCCEEDED
    p = rec.requests[0].url.params
    assert p["lastModStartDate"] and p["lastModEndDate"]
    run2 = feeds.sync_nvd(db, client=rec.client(), now=now + timedelta(hours=1))
    assert rec.requests[1].url.params["lastModStartDate"] == run1.cursor["window_end"]
    assert run2.status == SyncStatus.SUCCEEDED


def test_nvd_api_key_header_not_persisted(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    from pydantic import SecretStr

    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "nvd_api_key", SecretStr("k-test-123"))
    rec = Recorder(nvd_single("nvd_cve_2021_41773.json"))
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773", client=rec.client())
    assert rec.requests[0].headers["apiKey"] == "k-test-123"
    assert "k-test-123" not in str(run.params) + str(run.cursor) + str(run.error_detail)


def test_one_running_sync_per_source(db: Session) -> None:
    db.add(
        FeedSyncRun(
            source=FeedSource.NVD,
            trigger=SyncTrigger.MANUAL,
            mode="x",
            params={},
            status=SyncStatus.RUNNING,
            cursor={},
        )
    )
    db.commit()
    with pytest.raises(feeds.SyncAlreadyRunningError):
        feeds.sync_nvd(
            db,
            mode="cve",
            cve_id="CVE-2021-41773",
            client=Recorder(nvd_single("nvd_cve_2021_41773.json")).client(),
        )


def test_abandoned_running_sync_is_released(db: Session) -> None:
    db.add(
        FeedSyncRun(
            source=FeedSource.NVD,
            trigger=SyncTrigger.MANUAL,
            mode="x",
            params={},
            status=SyncStatus.RUNNING,
            cursor={},
            started_at=utcnow() - timedelta(hours=3),
        )
    )
    db.commit()
    run = feeds.sync_nvd(
        db,
        mode="cve",
        cve_id="CVE-2021-41773",
        client=Recorder(nvd_single("nvd_cve_2021_41773.json")).client(),
    )
    assert run.status == SyncStatus.SUCCEEDED


def test_invalid_mode_arguments_rejected(db: Session) -> None:
    with pytest.raises(ValueError):
        feeds.sync_nvd(db, mode="cve", cve_id="CVE-1")
    with pytest.raises(ValueError):
        feeds.sync_nvd(db, mode="product", virtual_match="http://evil")


# --------------------------------------------------------------------------- KEV (§17 A)


def test_kev_catalog_ingested_with_placeholders(db: Session) -> None:
    rec = Recorder(lambda _r: json_response(load("cisa_kev_subset.json"), headers={"ETag": '"e1"'}))
    run = feeds.sync_kev(db, client=rec.client())
    assert run.status == SyncStatus.SUCCEEDED and run.created == 3
    assert run.dataset_version == "2026.12.09" and run.cursor["etag"] == '"e1"'
    v = _vuln(db, "CVE-2021-41773")
    assert v.kev_listed and str(v.kev_date_added) == "2021-11-03"
    assert v.kev_ransomware_use == "Known" and v.kev_raw is not None
    assert v.nvd_raw is None  # placeholder until the NVD backfill


def test_kev_conditional_get_304_is_skipped(db: Session) -> None:
    feeds.sync_kev(
        db,
        client=Recorder(
            lambda _r: json_response(load("cisa_kev_subset.json"), headers={"ETag": '"e1"'})
        ).client(),
    )
    rec = Recorder(
        lambda r: (
            httpx.Response(304) if r.headers.get("if-none-match") == '"e1"' else httpx.Response(500)
        )
    )
    run = feeds.sync_kev(db, client=rec.client())
    assert run.status == SyncStatus.SKIPPED and run.dataset_version == "2026.12.09"


def test_kev_count_mismatch_is_invalid(db: Session) -> None:
    data = load("cisa_kev_subset.json")
    data["count"] = 99
    run = feeds.sync_kev(db, client=Recorder(lambda _r: json_response(data)).client())
    assert run.status == SyncStatus.FAILED and run.error_code == "invalid_format"


def test_kev_invalid_and_duplicate_entries(db: Session) -> None:
    data = load("cisa_kev_subset.json")
    data["vulnerabilities"].append(dict(data["vulnerabilities"][0]))
    data["vulnerabilities"].append({"cveID": "bad", "dateAdded": "x"})
    data["count"] = len(data["vulnerabilities"])
    run = feeds.sync_kev(db, client=Recorder(lambda _r: json_response(data)).client())
    assert run.created == 3 and run.invalid_records == 2


def test_kev_removal_marks_never_deletes(db: Session) -> None:
    feeds.sync_kev(
        db, client=Recorder(lambda _r: json_response(load("cisa_kev_subset.json"))).client()
    )
    data = load("cisa_kev_subset.json")
    removed = data["vulnerabilities"].pop(2)["cveID"]
    data["count"] = 2
    data["catalogVersion"] = "2026.12.10"
    # Two of three still listed trips the 90 % guard: no removal applied.
    run = feeds.sync_kev(db, client=Recorder(lambda _r: json_response(data)).client())
    assert run.status == SyncStatus.PARTIAL and run.error_code == "kev_shrink_guard"
    assert _vuln(db, removed).kev_listed


def test_kev_removal_applied_below_guard(db: Session) -> None:
    data = load("cisa_kev_subset.json")
    # Build a bigger catalogue from the real entries (only cveID varied) so that removing
    # one stays above the 90 % guard.
    base = data["vulnerabilities"][0]
    data["vulnerabilities"] = [dict(base, cveID=f"CVE-2099-{1000 + i}") for i in range(20)]
    data["count"] = 20
    feeds.sync_kev(db, client=Recorder(lambda _r: json_response(data)).client())
    gone = data["vulnerabilities"].pop()["cveID"]
    data["count"] = 19
    data["catalogVersion"] = "2026.12.10"
    run = feeds.sync_kev(db, client=Recorder(lambda _r: json_response(data)).client())
    assert run.status == SyncStatus.SUCCEEDED and run.removed == 1
    v = _vuln(db, gone)
    assert v.kev_listed is False and v.kev_removed_at is not None and v.kev_raw is not None


def test_kev_unavailable_keeps_data(db: Session) -> None:
    feeds.sync_kev(
        db, client=Recorder(lambda _r: json_response(load("cisa_kev_subset.json"))).client()
    )
    run = feeds.sync_kev(db, client=Recorder(lambda _r: httpx.Response(502)).client(max_retries=0))
    assert run.status == SyncStatus.FAILED
    assert _vuln(db, "CVE-2021-44228").kev_listed


def test_nvd_backfill_completes_kev_placeholders(db: Session) -> None:
    feeds.sync_kev(
        db, client=Recorder(lambda _r: json_response(load("cisa_kev_subset.json"))).client()
    )
    files = {
        "CVE-2021-41773": "nvd_cve_2021_41773.json",
        "CVE-2021-44228": "nvd_cve_2021_44228.json",
    }

    def by_id(r: httpx.Request) -> httpx.Response:
        name = files.get(r.url.params["cveId"])
        return json_response(load(name)) if name else httpx.Response(404)

    run = feeds.sync_nvd(db, mode="backfill", client=Recorder(by_id).client(max_retries=0))
    assert run.status == SyncStatus.PARTIAL  # one CVE (CVE-2026-23871) answered 404
    assert _vuln(db, "CVE-2021-44228").cvss_base_score == Decimal("10.0")


# --------------------------------------------------------------------------- EPSS (§17 A)


def test_epss_batch_stores_scores_and_missing_stays_null(db: Session) -> None:
    feeds.sync_nvd(
        db,
        mode="product",
        virtual_match="cpe:2.3:a:x:y",
        client=Recorder(lambda _r: json_response(load("nvd_page_mixed.json"))).client(),
    )
    db.add(Vulnerability(cve_id="CVE-1999-0000", cwes=[], references=[]))
    db.commit()
    rec = Recorder(lambda _r: json_response(load("epss_batch.json")))
    run = feeds.sync_epss(db, client=rec.client())
    assert run.status == SyncStatus.SUCCEEDED and run.dataset_version == "2026-12-09"
    assert _vuln(db, "CVE-2008-2066").epss_score == Decimal("0.017000000")
    missing = _vuln(db, "CVE-1999-0000")
    assert missing.epss_score is None and missing.epss_checked_at is not None
    assert "CVE-1999-0000" in rec.requests[0].url.params["cve"]


def test_epss_invalid_values_rejected(db: Session) -> None:
    db.add(Vulnerability(cve_id="CVE-2021-41773", cwes=[], references=[]))
    db.commit()
    data = load("epss_batch.json")
    for row in data["data"]:
        row["epss"] = "1.7"
    run = feeds.sync_epss(db, client=Recorder(lambda _r: json_response(data)).client())
    assert run.invalid_records == len(data["data"])
    assert _vuln(db, "CVE-2021-41773").epss_score is None


def test_epss_unavailable_fails(db: Session) -> None:
    db.add(Vulnerability(cve_id="CVE-2021-41773", cwes=[], references=[]))
    db.commit()
    run = feeds.sync_epss(db, client=Recorder(lambda _r: httpx.Response(503)).client(max_retries=0))
    assert run.status == SyncStatus.FAILED and run.error_code == "unavailable"


def test_feed_status_never_stale_fresh(db: Session) -> None:
    status = {s["source"]: s for s in feeds.feed_status(db, {"nvd": 30, "kev": 7, "epss": 7})}
    assert status["cisa_kev"]["freshness"] == "never_synced"
    feeds.sync_kev(
        db, client=Recorder(lambda _r: json_response(load("cisa_kev_subset.json"))).client()
    )
    status = {s["source"]: s for s in feeds.feed_status(db, {"nvd": 30, "kev": 7, "epss": 7})}
    assert status["cisa_kev"]["freshness"] == "fresh"
    run = db.scalars(select(FeedSyncRun).where(FeedSyncRun.source == FeedSource.CISA_KEV)).one()
    run.finished_at = utcnow() - timedelta(days=30)
    db.commit()
    status = {s["source"]: s for s in feeds.feed_status(db, {"nvd": 30, "kev": 7, "epss": 7})}
    assert status["cisa_kev"]["freshness"] == "stale"


def test_feed_error_has_safe_code() -> None:
    err = FeedError("timeout", "x" * 1000)
    assert err.code == "timeout" and len(err.detail or "") == 300


# --- freshness only from dataset-wide runs; offline file import ------------------------


def test_targeted_fetch_does_not_make_nvd_fresh(db: Session) -> None:
    feeds.sync_nvd(
        db,
        mode="cve",
        cve_id="CVE-2021-41773",
        client=Recorder(nvd_single("nvd_cve_2021_41773.json")).client(),
    )
    status = {s["source"]: s for s in feeds.feed_status(db, {"nvd": 30, "kev": 7, "epss": 7})}
    assert status["nvd"]["freshness"] == "never_synced"
    assert status["nvd"]["last_run"].mode == "cve"


def test_import_nvd_file_records_provenance(db: Session, tmp_path) -> None:  # type: ignore[no-untyped-def]
    from tests.vuln_helpers import FIXTURES

    run = feeds.import_nvd_file(db, str(FIXTURES / "nvd_cve_2021_44228.json"))
    assert run.status == SyncStatus.SUCCEEDED and run.mode == "file_import"
    assert run.trigger == SyncTrigger.MANUAL and run.created == 1
    assert run.params["file"] == "nvd_cve_2021_44228.json" and len(run.params["sha256"]) == 64
    v = db.scalars(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2021-44228")).one()
    assert v.cvss_base_score == Decimal("10.0") and v.nvd_raw is not None
    # A file import says nothing about how current the NVD data is.
    status = {s["source"]: s for s in feeds.feed_status(db, {"nvd": 30, "kev": 7, "epss": 7})}
    assert status["nvd"]["freshness"] == "never_synced"
    # Importing the same file again changes nothing.
    again = feeds.import_nvd_file(db, str(FIXTURES / "nvd_cve_2021_44228.json"))
    assert again.unchanged == 1 and again.created == 0


def test_import_file_rejects_bad_input(db: Session, tmp_path) -> None:  # type: ignore[no-untyped-def]
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(feeds.FileImportError) as e1:
        feeds.import_nvd_file(db, str(bad))
    assert e1.value.code == "invalid_json"
    wrong = tmp_path / "wrong.json"
    wrong.write_text('{"format": "OTHER", "vulnerabilities": []}')
    with pytest.raises(feeds.FileImportError) as e2:
        feeds.import_nvd_file(db, str(wrong))
    assert e2.value.code == "invalid_format"
    with pytest.raises(feeds.FileImportError) as e3:
        feeds.import_nvd_file(db, str(tmp_path / "missing.json"))
    assert e3.value.code == "unreadable"
    assert db.scalar(select(func.count()).select_from(FeedSyncRun)) == 0


def test_import_kev_file_applies_catalog_rules(db: Session) -> None:
    from tests.vuln_helpers import FIXTURES

    run = feeds.import_kev_file(db, str(FIXTURES / "cisa_kev_subset.json"))
    assert run.status == SyncStatus.SUCCEEDED and run.mode == "file_import"
    assert run.dataset_version == "2026.12.09" and run.params["file"] == "cisa_kev_subset.json"
    assert (
        db.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(Vulnerability.kev_listed.is_(True))
        )
        == run.created
    )
    status = {s["source"]: s for s in feeds.feed_status(db, {"nvd": 30, "kev": 7, "epss": 7})}
    assert status["cisa_kev"]["freshness"] == "never_synced"
