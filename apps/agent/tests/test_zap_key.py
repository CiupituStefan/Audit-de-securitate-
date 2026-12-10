"""Sprint 05.1 (risk R4): the ZAP API key comes from a secret file, is never required in
the environment, and ZAP is never called without it."""

from __future__ import annotations

from pathlib import Path

import pytest

from cyberaudit_agent.config import ConfigError, RuntimeOptions
from cyberaudit_agent.operations import zap_ops
from cyberaudit_agent.operations.base import OpContext


def test_key_read_from_secret_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = tmp_path / "zap_api_key"
    secret.write_text("s3cr3t-marker\n")
    monkeypatch.delenv("CA_AGENT_ZAP_API_KEY", raising=False)
    monkeypatch.setenv("CA_AGENT_ZAP_API_KEY_FILE", str(secret))
    assert RuntimeOptions.from_env().zap_api_key == "s3cr3t-marker"


def test_key_file_and_variable_together_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = tmp_path / "zap_api_key"
    secret.write_text("a\n")
    monkeypatch.setenv("CA_AGENT_ZAP_API_KEY", "b")
    monkeypatch.setenv("CA_AGENT_ZAP_API_KEY_FILE", str(secret))
    with pytest.raises(ConfigError) as exc:
        RuntimeOptions.from_env()
    assert "a" not in str(exc.value).split() and "b" not in str(exc.value).split()


def test_unreadable_key_file_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CA_AGENT_ZAP_API_KEY", raising=False)
    monkeypatch.setenv("CA_AGENT_ZAP_API_KEY_FILE", str(tmp_path / "missing"))
    with pytest.raises(ConfigError):
        RuntimeOptions.from_env()


def test_empty_key_file_means_not_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = tmp_path / "zap_api_key"
    secret.write_text("")
    monkeypatch.delenv("CA_AGENT_ZAP_API_KEY", raising=False)
    monkeypatch.setenv("CA_AGENT_ZAP_API_KEY_FILE", str(secret))
    assert RuntimeOptions.from_env().zap_api_key is None


def test_zap_never_called_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(zap_ops.ZapClient, "call", lambda self, e, **kw: calls.append(e) or {})
    options = RuntimeOptions(zap_url="http://127.0.0.1:8090", zap_api_key=None)
    ctx = OpContext.__new__(OpContext)
    ctx.options = options  # only the options are read before the refusal
    r = zap_ops.passive_scan(ctx, "portal.acme.example")
    assert r.outcome == "unavailable" and r.error_code == "zap_not_configured"
    assert calls == []
