"""Sprint 05 — integration tests against the REAL official services (opt-in).

Run with ``CA_TEST_LIVE_FEEDS=1``. They download one NVD record, the full CISA KEV
catalogue (~2 MB) and one EPSS batch through the production client (timeouts, retries,
NVD throttling). They are skipped by default because CI must not depend on third-party
availability; the deterministic tests (test_vuln_feeds.py) use versioned real fixtures.
"""

from __future__ import annotations

import os
from decimal import Decimal

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.vuln import CvssValidation, SyncStatus
from app.models.vulnerability import Vulnerability
from app.services.vuln import feeds

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_TEST_LIVE_FEEDS") != "1", reason="live feed tests are opt-in"
)


def test_live_nvd_single_cve(db: Session) -> None:
    run = feeds.sync_nvd(db, mode="cve", cve_id="CVE-2021-41773")
    assert run.status == SyncStatus.SUCCEEDED, run.error_code
    v = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2021-41773"))
    assert v is not None and v.nvd_raw is not None
    assert v.cvss_base_score == Decimal("9.8") and v.cvss_validation == CvssValidation.VALID


def test_live_kev_catalog(db: Session) -> None:
    run = feeds.sync_kev(db)
    assert run.status == SyncStatus.SUCCEEDED, run.error_code
    assert run.created > 1000 and run.invalid_records == 0
    assert run.cursor.get("etag") or run.cursor.get("last_modified")
    # Conditional request: unchanged catalogue is skipped.
    again = feeds.sync_kev(db)
    assert again.status == SyncStatus.SKIPPED


def test_live_epss_batch(db: Session) -> None:
    db.add_all(
        [
            Vulnerability(cve_id=c, cwes=[], references=[])
            for c in ("CVE-2021-44228", "CVE-1999-0000")
        ]
    )
    db.commit()
    run = feeds.sync_epss(db, cve_ids=["CVE-2021-44228", "CVE-1999-0000"])
    assert run.status == SyncStatus.SUCCEEDED, run.error_code
    log4j = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2021-44228"))
    missing = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-1999-0000"))
    assert log4j is not None and log4j.epss_score is not None and log4j.epss_score > Decimal("0.5")
    assert missing is not None and missing.epss_score is None
