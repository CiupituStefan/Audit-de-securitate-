"""Every module can be the first one imported.

The command line and the worker import services when a command needs them, in an order the
API never uses: a circular import there breaks only them (found in Sprint 17, when the
offline import of vulnerability feeds could no longer start).
"""

from __future__ import annotations

import subprocess
import sys

CHECK = """
import importlib, pkgutil, sys
import app, app.models
broken = []
for package in ("app.services", "app.api"):
    for m in pkgutil.walk_packages(importlib.import_module(package).__path__, package + "."):
        for name in [n for n in sys.modules if n.startswith(("app.services", "app.api"))]:
            del sys.modules[name]
        try:
            importlib.import_module(m.name)
        except ImportError as e:
            broken.append(f"{m.name}: {e}")
print("\\n".join(broken))
sys.exit(bool(broken))
"""


def test_every_module_can_be_imported_first() -> None:
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", CHECK], capture_output=True, text=True
    )
    assert done.returncode == 0, done.stdout + done.stderr[-2000:]
