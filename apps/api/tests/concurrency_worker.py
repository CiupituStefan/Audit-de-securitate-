"""Entry points run in separate operating-system processes (``spawn``) by
``tests/test_report_concurrency.py``: real render workers with their own database
connections, working with the worker role's privileges.

Not a test module (no ``test_`` prefix). The environment (database URL, storage
directory, ...) is inherited from the test process.
"""

from __future__ import annotations

import os
import time
import uuid
from typing import Any


def _use_role(role: str) -> None:
    from sqlalchemy import event

    from app.db.session import get_engine

    def set_role(dbapi_conn: Any, _record: Any) -> None:
        with dbapi_conn.cursor() as cur:
            cur.execute(f'SET ROLE "{role}"')
        dbapi_conn.commit()

    event.listen(get_engine(), "connect", set_role)


def run(job_id: str, role: str, slow: float = 0.0, worker: str = "worker") -> str:
    """Claim and run one render job, as a Celery worker would. ``slow`` stretches the
    rendering (checking for cancellation, like the real subprocess wait loop) so that a
    test can cancel it or kill this process while the job is RUNNING."""
    os.environ["CA_REPORT_RENDER_ISOLATION"] = "subprocess"  # the real child process
    _use_role(role)
    from app.services.reports import jobs

    if slow:
        original = jobs.render_isolated

        def slow_render(plan: Any, *, timeout: int, cancelled: Any = lambda: False) -> Any:
            end = time.monotonic() + slow
            while time.monotonic() < end:
                if cancelled():
                    raise jobs.RenderCancelledError
                time.sleep(0.2)
            return original(plan, timeout=timeout, cancelled=cancelled)

        jobs.render_isolated = slow_render  # type: ignore[assignment]
    return jobs.run_job(uuid.UUID(job_id), worker_ref=f"{worker}:{os.getpid()}")
