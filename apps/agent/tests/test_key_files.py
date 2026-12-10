"""Sprint 04.2 — the agent refuses to use an identity whose private files are exposed."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from cyberaudit_agent.cli import ConfigError, require_private_files
from cyberaudit_agent.config import Paths


def _identity(tmp_path: Path) -> Paths:
    paths = Paths(tmp_path / "state")
    paths.state_dir.mkdir(mode=0o700)
    for p in (paths.key, paths.cert, paths.nonces):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
    return paths


def test_private_identity_files_are_accepted(tmp_path: Path) -> None:
    require_private_files(_identity(tmp_path))


@pytest.mark.parametrize("name", ["key", "cert", "nonces"])
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644])
def test_exposed_identity_files_are_refused(tmp_path: Path, name: str, mode: int) -> None:
    paths = _identity(tmp_path)
    os.chmod(getattr(paths, name), mode)
    with pytest.raises(ConfigError, match="readable by others"):
        require_private_files(paths)


def test_loose_state_directory_is_refused(tmp_path: Path) -> None:
    paths = _identity(tmp_path)
    os.chmod(paths.state_dir, 0o755)  # noqa: S103 - the insecure mode is under test
    with pytest.raises(ConfigError, match="chmod 700"):
        require_private_files(paths)


def test_run_and_renew_check_permissions_before_anything_else(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from cyberaudit_agent import cli

    paths = _identity(tmp_path)
    os.chmod(paths.key, 0o644)
    for command in ("run", "renew"):
        # Exit 2 (configuration error) before any state is loaded or network used.
        assert cli.main(["--state-dir", str(paths.state_dir), command]) == 2
        assert "readable by others" in capsys.readouterr().err
