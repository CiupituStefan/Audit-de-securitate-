"""The pilot demo script must do nothing when it is imported (Sprint 06.4).

In Sprint 06.3 a helper imported ``demo_audit`` and thereby ran a whole demo audit
against the pilot. The script now only runs from ``main()``."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import urllib.request
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parents[3] / "infra" / "pilot" / "demo" / "demo_audit.py"


def test_importing_the_demo_has_no_side_effects(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert DEMO.is_file(), DEMO
    calls: list[str] = []

    def forbidden(name: str):  # type: ignore[no-untyped-def]
        def _f(*a, **k):  # type: ignore[no-untyped-def]
            calls.append(name)
            raise AssertionError(f"{name} called at import")

        return _f

    monkeypatch.setattr(subprocess, "run", forbidden("subprocess.run"))
    monkeypatch.setattr(urllib.request, "urlopen", forbidden("urlopen"))
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", forbidden("opener.open"))
    monkeypatch.setattr(os, "makedirs", forbidden("os.makedirs"))
    monkeypatch.chdir(tmp_path)

    spec = importlib.util.spec_from_file_location("demo_audit_under_test", DEMO)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert calls == []
    assert module.results == []
    assert module.RUN == "" and module.OUT == ""
    assert list(tmp_path.iterdir()) == []
    assert callable(module.main)


def test_demo_refuses_an_invalid_run_id(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("demo_audit_args", DEMO)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with pytest.raises(SystemExit):
        module.main(["--run-id", "Not Valid!", "--out", str(tmp_path)])
    assert list(tmp_path.iterdir()) == []
