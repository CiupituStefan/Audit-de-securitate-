"""Sprint 05.2 — EPSS score history is immutable at the database level (revision 0007).

The application never rewrites history rows (tests/test_vuln_epss_import.py); these
tests show that the database refuses it too, whoever connects: direct UPDATE, DELETE,
TRUNCATE, a cascading delete of the vulnerability, and that the migration can be
downgraded and re-applied with the triggers in place.
"""

from __future__ import annotations

import os
from datetime import date
from decimal import Decimal

import pytest
from alembic.config import Config
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from alembic import command
from app.core.vuln import SyncStatus
from app.db.session import get_engine
from app.models.vulnerability import FeedSyncRun, VulnerabilityEpssScore
from app.services.vuln import epss_import
from app.services.vuln.feeds import FileImportError
from tests.conftest import owner_role
from tests.test_vuln_epss_import import CSV, TODAY, history, variant, vuln
from tests.test_vuln_workflow import ingest as ingest_feeds

TRIGGERS = {
    "vulnerability_epss_scores_no_update_delete",
    "vulnerability_epss_scores_no_truncate",
}


def refused(db: Session, sql: str, **params: object) -> str:
    """Run ``sql`` in a savepoint and return the database error (it must fail).

    Sprint 06.1: the statement runs as the owner role, so this file tests the trigger
    itself. The runtime role is refused earlier, by a missing privilege
    (``tests/test_db_roles.py``).
    """
    with owner_role(db):
        nested = db.begin_nested()
        with pytest.raises(DBAPIError) as exc:
            db.execute(text(sql), params)
            db.flush()
        nested.rollback()
    return str(exc.value.orig)


def imported(db: Session) -> list[VulnerabilityEpssScore]:
    ingest_feeds(db)
    run = epss_import.import_epss(db, CSV, "a.csv", today=TODAY)
    assert run.status == SyncStatus.SUCCEEDED
    return history(db, vuln(db, "CVE-2021-41773"))


def test_triggers_are_installed(db: Session) -> None:
    names = set(
        db.scalars(
            text(
                "SELECT tgname FROM pg_trigger WHERE tgrelid = "
                "'vulnerability_epss_scores'::regclass AND NOT tgisinternal"
            )
        )
    )
    assert names >= TRIGGERS


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE vulnerability_epss_scores SET epss = 0.5 WHERE id = :id",
        "UPDATE vulnerability_epss_scores SET score_date = '2020-01-01' WHERE id = :id",
        "UPDATE vulnerability_epss_scores SET model_version = 'forged' WHERE id = :id",
        "UPDATE vulnerability_epss_scores SET sync_run_id = gen_random_uuid() WHERE id = :id",
        "DELETE FROM vulnerability_epss_scores WHERE id = :id",
    ],
)
def test_direct_update_and_delete_are_refused(db: Session, sql: str) -> None:
    row = imported(db)[-1]
    before = (row.epss, row.percentile, row.score_date, row.model_version)
    message = refused(db, sql, id=row.id)
    assert "vulnerability_epss_scores is append-only" in message
    db.expire_all()
    after = db.get(VulnerabilityEpssScore, row.id)
    assert after is not None
    assert (after.epss, after.percentile, after.score_date, after.model_version) == before


def test_truncate_and_cascading_delete_are_refused(db: Session) -> None:
    rows = imported(db)
    assert "append-only" in refused(db, "TRUNCATE vulnerability_epss_scores")
    v = vuln(db, "CVE-2021-41773")
    # Deleting the CVE would cascade to its history: refused as well.
    assert "append-only" in refused(db, "DELETE FROM vulnerabilities WHERE id = :id", id=v.id)
    db.expire_all()
    assert len(history(db, vuln(db, "CVE-2021-41773"))) == len(rows)


def test_deleting_a_feed_run_only_detaches_history(db: Session) -> None:
    """ON DELETE SET NULL of sync_run_id is the one change the guard lets through."""
    row = imported(db)[-1]
    run_id = row.sync_run_id
    assert run_id is not None
    db.execute(text("DELETE FROM feed_sync_runs WHERE id = :id"), {"id": run_id})
    db.flush()
    db.expire_all()
    after = db.get(VulnerabilityEpssScore, row.id)
    assert after is not None and after.sync_run_id is None
    assert after.epss == row.epss and after.score_date == row.score_date


def test_import_paths_with_triggers_in_place(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    """New, duplicate, same-date-different-value, older, refused and interrupted imports
    all work through inserts only — no path needs UPDATE or DELETE on history."""
    rows = imported(db)
    assert [r.score_date for r in rows] == [date(2026, 12, 9), date(2026, 12, 10)]
    again = epss_import.import_epss(db, CSV, "dup.csv", today=TODAY)
    assert again.status == SyncStatus.SUCCEEDED and again.created == 0
    changed = CSV.replace(b"CVE-2021-41773,0.99992,", b"CVE-2021-41773,0.10000,")
    conflict = epss_import.import_epss(db, changed, "changed.csv", today=TODAY)
    assert conflict.cursor["history_conflicts"] == 1
    old = variant(meta=b"#model_version:v2025.03.14,score_date:2026-11-01T12:00:00Z")
    assert epss_import.import_epss(db, old, "old.csv", today=TODAY).created == 2
    with pytest.raises(FileImportError):
        epss_import.import_epss(db, b"cve,epss\n", "bad.csv", today=TODAY)

    def boom(offset: int) -> None:
        raise RuntimeError("worker killed")

    monkeypatch.setattr(epss_import, "_checkpoint", boom)
    newer = variant(meta=b"#model_version:v2026.06.15,score_date:2026-12-11T00:00:00Z")
    with pytest.raises(RuntimeError):
        epss_import.import_epss(db, newer, "newer.csv", today=date(2026, 12, 11))
    db.expire_all()
    v = vuln(db, "CVE-2021-41773")
    got = [(h.score_date, h.epss) for h in history(db, v)]
    assert got == [
        (date(2026, 11, 1), Decimal("0.99992")),
        (date(2026, 12, 9), rows[0].epss),
        (date(2026, 12, 10), Decimal("0.99992")),
    ]
    statuses = [r.status for r in db.scalars(select(FeedSyncRun).order_by(FeedSyncRun.started_at))]
    assert statuses[-2:] == [SyncStatus.FAILED, SyncStatus.FAILED]


def _trigger_names() -> set[str]:
    with get_engine().connect() as conn:
        return set(
            conn.scalars(
                text(
                    "SELECT tgname FROM pg_trigger WHERE tgrelid = "
                    "'vulnerability_epss_scores'::regclass AND NOT tgisinternal"
                )
            )
        )


def test_migration_downgrade_and_upgrade() -> None:
    """0007 down removes exactly its triggers (table and data model unchanged); up
    restores them. Runs on the shared test schema, outside the test transaction."""
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    assert _trigger_names() >= TRIGGERS
    command.downgrade(cfg, "0006")
    try:
        assert not (_trigger_names() & TRIGGERS)
    finally:
        command.upgrade(cfg, "head")
        _reapply_grants()
    assert _trigger_names() >= TRIGGERS


def _reapply_grants() -> None:
    """Tables re-created by the upgrade carry no grants until ``db-grants`` runs (the
    deployment order: migrate, then grant). Done here as the test administrator so the
    tests that follow see the same privileges as after ``prepare_database``."""
    from app.db.roles import apply_grants
    from tests.conftest import test_role_names

    roles = test_role_names()
    with get_engine().connect() as conn:
        conn.execute(text("RESET ROLE"))
        apply_grants(conn, roles)
        conn.commit()
        # Back to the runtime role before the connection returns to the pool.
        conn.execute(text(f'SET ROLE "{roles.runtime}"'))
        conn.commit()
