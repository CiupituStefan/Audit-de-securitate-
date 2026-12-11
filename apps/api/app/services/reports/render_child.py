"""Child process that renders one report document (Sprint 06.1, R29).

Run by ``jobs.render_isolated`` as ``python -m app.services.reports.render_child
<workdir> <memory_mb> <cpu_seconds>``. It applies its own resource limits before doing
anything else: address space (``RLIMIT_AS``), CPU time (``RLIMIT_CPU``), size of the
files it may write (``RLIMIT_FSIZE``) and no core dumps. It reads ``document.json``
(the document model, already built from the snapshot by the worker: the child has no
database access and no credentials) and writes ``report.html`` and ``report.pdf``.
The parent enforces a wall-clock timeout and kills the child when it expires or when
the job is cancelled.
"""

from __future__ import annotations

import json
import resource
import sys
from datetime import datetime
from pathlib import Path


def _limit(kind: int, value: int) -> None:
    _soft, hard = resource.getrlimit(kind)
    if hard != resource.RLIM_INFINITY:
        value = min(value, hard)
    resource.setrlimit(kind, (value, value if hard == resource.RLIM_INFINITY else hard))


def main(argv: list[str]) -> int:
    workdir, memory_mb, cpu_seconds = Path(argv[1]), int(argv[2]), int(argv[3])
    _limit(resource.RLIMIT_AS, memory_mb * 1024 * 1024)
    _limit(resource.RLIMIT_CPU, cpu_seconds)
    _limit(resource.RLIMIT_FSIZE, 512 * 1024 * 1024)
    _limit(resource.RLIMIT_CORE, 0)

    from app.services.reports import templates as tpl
    from app.services.reports.workflow import render_document

    data = json.loads((workdir / "document.json").read_text(encoding="utf-8"))
    doc = tpl.Document(**data["document"])
    created = datetime.fromisoformat(data["created"]) if data.get("created") else None
    art = render_document(doc, data.get("profile"), created)
    (workdir / "report.html").write_bytes(art.html)
    (workdir / "report.pdf").write_bytes(art.pdf)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
