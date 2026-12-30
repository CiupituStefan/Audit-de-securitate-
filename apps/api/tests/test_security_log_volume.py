"""Sprint 20 — reading the security log with a million events. A measurement:

    CA_RUN_VOLUME=1 pytest tests/test_security_log_volume.py -s --no-cov

The quiet organisation is the hard case: its few events are far apart among everybody
else's, some recorded before migration 0025 and some after it.
"""

from __future__ import annotations

import os
import time
import tracemalloc
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import AuditEvent
from app.schemas.security_log import FileFormat
from app.services.audit import record_event
from app.services.security_log import files, reading
from tests.conftest import owner_role
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_VOLUME") != "1", reason="measurement: run with CA_RUN_VOLUME=1"
)

EVENTS = 1_000_000

FILL = text("""
INSERT INTO audit_events (occurred_at, action, outcome, organization_id, actor_user_id,
                          actor_email, target_type, target_id, details, by_platform_admin)
SELECT now() - make_interval(secs => (:n - i) * 30), a.action,
       CASE WHEN i % 20 = 0 THEN 'failure' ELSE 'success' END,
       CASE WHEN a.action LIKE 'auth.%' THEN NULL
            WHEN i % 2000 = 1 THEN CAST(:quiet AS uuid)
            ELSE CAST(:busy AS uuid) END,
       CASE WHEN i % 2000 = 0 THEN CAST(:quiet_user AS uuid) ELSE CAST(:busy_user AS uuid) END,
       'somebody@example.com', 'operation_file', gen_random_uuid()::text,
       CASE WHEN a.action LIKE 'auth.%' THEN '{}'::jsonb
            WHEN i % 1000 = 3 THEN jsonb_build_object('audit_id', CAST(:audit AS text))
            ELSE jsonb_build_object('audit_id', md5((i % 300)::text)::uuid::text) END,
       false
FROM generate_series(1, :n) AS i
CROSS JOIN LATERAL (
  SELECT (ARRAY['auth.login', 'request.download', 'scope.update', 'request.download',
                'auth.mfa_verify', 'task.create', 'request.upload', 'report.download'])
         [1 + i % 8] AS action) AS a
""")
ABOUT = text("""
INSERT INTO audit_event_organizations (organization_id, event_id)
SELECT CASE WHEN actor_user_id = CAST(:quiet_user AS uuid) THEN CAST(:quiet AS uuid)
            WHEN details->>'audit_id' = CAST(:audit AS text) THEN CAST(:quiet AS uuid)
            ELSE CAST(:other AS uuid) END, id
FROM audit_events WHERE id > :half AND action NOT IN ('scope.update', 'task.create')
""")


def test_a_million_events(eng: Engagement, db: Session, make_org: Any) -> None:  # noqa: F811
    aid = create_audit(eng)["id"]
    ids = {
        "quiet": str(eng.client.id),
        "busy": str(eng.provider.id),
        "quiet_user": str(eng.client_user.user.id),
        "busy_user": str(eng.auditor.user.id),
        "audit": aid,
    }
    with owner_role(db):
        db.execute(text("UPDATE memberships SET created_at = now() - interval '3 years'"))
        db.execute(FILL, {**ids, "n": EVENTS})
        half = (db.scalar(select(func.max(AuditEvent.id))) or 0) - EVENTS // 2
        db.execute(text("UPDATE security_log_state SET last_event_id = :h"), {"h": half})
        db.execute(
            ABOUT,
            {k: ids[k] for k in ("quiet", "quiet_user", "audit")}
            | {"half": half, "other": str(make_org().id)},
        )
        db.execute(text("ANALYZE audit_events, audit_event_organizations, memberships"))
    db.expire_all()
    now = utcnow()
    month = {"since": now - timedelta(days=30), "until": now + timedelta(days=1)}
    year = {"since": now - timedelta(days=364), "until": now + timedelta(days=1)}
    ten = {"since": now - timedelta(days=9), "until": now + timedelta(days=1)}
    F = reading.Filters  # noqa: N806
    print()
    for name, org in (("quiet client", eng.client), ("busy firm", eng.provider)):
        person = eng.client_user if org is eng.client else eng.auditor
        for what, f in (
            ("newest 50", F()),
            ("page in the middle", F(before_id=half)),
            ("oldest page", F(before_id=half // 100 + half - EVENTS // 2 + 5000)),
            ("one month", F(**month)),
            ("failures", F(outcome="failure")),
            ("one person", F(person_id=person.user.id)),
            ("one audit", F(audit_id=aid)),  # type: ignore[arg-type]
            ("nothing found", F(outcome="denied")),
        ):
            took = []
            for _ in range(3):
                began = time.perf_counter()
                found = reading.page(db, org, f, 51)
                took.append(time.perf_counter() - began)
            print(f"{name:13} {what:20} {len(found):3} events {sorted(took)[1] * 1000:8.0f} ms")
            assert sorted(took)[1] < 5
        began = time.perf_counter()
        n = reading.count(db, reading.of_organization(db, org, F(since=now - timedelta(days=1))))
        print(
            f"{name:13} dashboard count {n:6}       {(time.perf_counter() - began) * 1000:8.0f} ms"
        )
    began = time.perf_counter()
    record_event(
        db,
        action="request.download",
        outcome="success",
        actor_user_id=eng.auditor.user.id,
        organization_id=eng.provider.id,
    )
    db.flush()
    print(
        f"recording a download by a very busy person {(time.perf_counter() - began) * 1000:.0f} ms"
    )
    for name, org, span in (
        ("quiet client, a year", eng.client, year),
        ("busy firm, ten days", eng.provider, ten),
    ):
        began = time.perf_counter()
        files.make(db, org, F(**span), FileFormat.JSONL).content.close()
        seconds = time.perf_counter() - began
        tracemalloc.start()  # measuring the memory makes it several times slower
        made = files.make(db, org, F(**span), FileFormat.JSONL)
        peak = tracemalloc.get_traced_memory()[1] / 1e6
        tracemalloc.stop()
        print(
            f"file, {name}: {made.events} events, {made.size / 1e6:.1f} MB in "
            f"{seconds:.1f} s, at most {peak:.0f} MB of memory"
        )
        assert peak < 100
        made.content.close()
