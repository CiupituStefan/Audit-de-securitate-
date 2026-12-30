"""Sprint 20 — the security log while events are being written.

Same method as tests/test_report_concurrency.py: committed data, one connection each.

    CA_RUN_CONCURRENCY=1 pytest tests/test_security_log_concurrency.py
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.session import get_engine
from app.models import AuditEvent
from app.services.audit import record_event
from app.services.audit_export import StillWritingError, export, settled_id, verify
from tests.test_report_concurrency import app, connection, db  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)


def own() -> Session:
    return Session(get_engine(), expire_on_commit=False)


def last(db: Session) -> int:  # noqa: F811
    return db.scalar(select(func.max(AuditEvent.id))) or 0


def test_an_event_saved_later_than_a_higher_one_is_exported(db: Session) -> None:  # noqa: F811
    """R117: the number is given first and saved second."""
    start = last(db)
    with own() as slow, own() as fast, own() as reader:
        early = record_event(slow, action="demo.slow", outcome="success")
        slow.flush()
        late = record_event(fast, action="demo.fast", outcome="success")
        fast.commit()
        assert early.id < late.id
        # Whoever would not wait is told so, and gets nothing that looks complete.
        with pytest.raises(StillWritingError):
            list(export(reader, after_id=start, wait_seconds=0.3))
        timer = threading.Timer(0.5, slow.commit)
        timer.start()
        first = list(export(reader, after_id=start))
        timer.join()
        tail = json.loads(first[-1])
        second = list(export(reader, after_id=tail["event"]["id"], prev_hash=tail["hash"]))
    ids = [json.loads(line)["event"]["id"] for line in first + second]
    assert ids == [early.id, late.id]


def test_waiting_for_writers_blocks_nobody_and_ends(db: Session) -> None:  # noqa: F811
    """New events keep coming all the time: only those already begun are waited for."""
    stop = threading.Event()
    slowest: list[float] = []

    def write() -> None:
        with own() as s:
            while not stop.is_set():
                before = time.monotonic()
                record_event(s, action="demo.busy", outcome="success")
                s.flush()
                time.sleep(0.02)
                s.commit()
                slowest.append(time.monotonic() - before)

    threads = [threading.Thread(target=write) for _ in range(4)]
    for t in threads:
        t.start()
    try:
        with own() as reader:
            began = time.monotonic()
            for _ in range(10):
                settled_id(reader)
                reader.rollback()
            assert time.monotonic() - began < 10
    finally:
        stop.set()
        for t in threads:
            t.join()
    assert max(slowest) < 2


def test_chained_exports_during_writing_have_every_event_once(db: Session) -> None:  # noqa: F811
    start, written = last(db), []
    lock = threading.Lock()

    def write(n: int) -> None:
        with own() as s:
            for i in range(25):
                e = record_event(s, action="demo.many", outcome="success", details={"n": n})
                s.flush()
                time.sleep(0.001 * ((i + n) % 7))
                if i % 9 == 8:
                    s.rollback()  # a number that never comes
                    continue
                s.commit()
                with lock:
                    written.append(e.id)

    threads = [threading.Thread(target=write, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    lines: list[str] = []
    state: dict[str, Any] = {"after_id": start}
    running = True
    with own() as reader:
        while running:
            running = any(t.is_alive() for t in threads)
            new = list(export(reader, **state))
            reader.rollback()
            if new:
                tail = json.loads(new[-1])
                state = {"after_id": tail["event"]["id"], "prev_hash": tail["hash"]}
            lines += new
    assert [json.loads(x)["event"]["id"] for x in lines] == sorted(written)
    assert verify(lines)[:2] == (True, len(written))
