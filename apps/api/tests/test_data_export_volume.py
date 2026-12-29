"""Sprint 18 — how long an export of the declared volume takes, and how much memory.

A measurement, run on its own:

    CA_RUN_VOLUME=1 pytest tests/test_data_export_volume.py -s --no-cov

The data set is the one of tests/test_dashboards_volume.py (200 audits with 50 findings
each, their vulnerabilities, risks, requests, tasks and library), for one client.
"""

from __future__ import annotations

import os
import resource
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from tests.conftest import owner_role
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_dashboards_volume import fill, methodology, people  # noqa: F401
from tests.test_data_export import Archive, ask, fetch

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_VOLUME") != "1", reason="measurement: run with CA_RUN_VOLUME=1"
)

AUDITS, FINDINGS = int(os.environ.get("CA_VOLUME_AUDITS", "200")), 50


def resident_mb() -> float:
    pages = int(Path("/proc/self/statm").read_text().split()[1])
    return pages * resource.getpagesize() / 1024**2


def test_an_export_of_the_declared_volume(
    eng: Engagement,  # noqa: F811
    people: Any,  # noqa: F811
    methodology: uuid.UUID,  # noqa: F811
    db: Session,
) -> None:
    fill(db, eng, people["reviewer"], methodology, range(AUDITS), FINDINGS)
    with owner_role(db):
        db.execute(text("ANALYZE"))

    peak = before = resident_mb()
    done = threading.Event()

    def watch() -> None:
        nonlocal peak
        while not done.wait(0.05):
            peak = max(peak, resident_mb())

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    started = time.perf_counter()
    r = ask(db, eng.client_admin, eng.client.id)
    seconds = time.perf_counter() - started
    done.set()
    watcher.join()
    assert r.status_code == 201 and r.json()["status"] == "READY", r.text
    export = r.json()
    archive: Archive = fetch(eng.client_admin, eng.client.id, export)
    unpacked = sum(len(v) for v in archive.entries.values())
    print(
        f"\nexport: {export['records']} records, {export['files_included']} files, "
        f"{len(export['parts'])} part(s), {export['size_bytes'] / 1024**2:.1f} MB "
        f"({unpacked / 1024**2:.1f} MB unpacked) in {seconds:.1f} s; "
        f"memory {before:.0f} MB before, {peak:.0f} MB at most"
    )
    assert len(archive.section("audits")) >= AUDITS
