"""Sprint 06.4 (R10): the agent's log spool and forwarding (unit level; the path
through the mTLS gateway to the API is tested in apps/api/tests/test_agent_e2e.py)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest

from cyberaudit_agent.client import ApiError
from cyberaudit_agent.config import ConfigError, RuntimeOptions
from cyberaudit_agent.logship import LogSpool, SpoolHandler, event_id, mask, ship

AGENT = "6f1c2b9e-0000-4000-8000-000000000001"


class FakeApi:
    def __init__(self, fail: Exception | None = None) -> None:
        self.fail = fail
        self.calls: list[dict[str, Any]] = []

    def post(self, endpoint: str, payload: Any = None) -> Any:
        assert endpoint == "/logs"
        if self.fail is not None:
            raise self.fail
        self.calls.append(payload)
        return {"accepted": len(payload["events"]), "duplicates": 0, "last_seq": None}


def _spool(tmp_path: Path, **kw: Any) -> LogSpool:
    s = LogSpool(tmp_path / "logspool.sqlite", AGENT, **kw)
    s.set_active(True)
    return s


def test_event_id_matches_the_platform_definition() -> None:
    # Same vector as the platform (app.services.technical.agent_logs.event_id).
    import hashlib

    material = "\x1f".join(
        [AGENT, "7", "2026-12-13T10:00:07.000Z", "INFO", "cyberaudit.agent", "m"]
    )
    assert event_id(AGENT, 7, "2026-12-13T10:00:07.000Z", "INFO", "cyberaudit.agent", "m") == (
        hashlib.sha256(material.encode()).hexdigest()
    )


def test_spool_is_private_and_sequence_survives_restart(tmp_path: Path) -> None:
    s = _spool(tmp_path)
    assert s.add("INFO", "cyberaudit.agent", "one") == 1
    assert s.add("INFO", "cyberaudit.agent", "two") == 2
    assert oct((tmp_path / "logspool.sqlite").stat().st_mode & 0o777) == "0o600"
    again = LogSpool(tmp_path / "logspool.sqlite", AGENT)
    assert again.active and again.add("INFO", "cyberaudit.agent", "three") == 3
    events, dropped = again.pending()
    assert [e["seq"] for e in events] == [1, 2, 3] and dropped == 0
    e = events[0]
    assert e["event_id"] == event_id(AGENT, 1, e["ts"], "INFO", "cyberaudit.agent", "one")


def test_bounded_spool_counts_dropped_events(tmp_path: Path) -> None:
    s = _spool(tmp_path, max_events=5)
    for i in range(8):
        s.add("INFO", "cyberaudit.agent", f"m{i}")
    events, dropped = s.pending()
    assert [e["seq"] for e in events] == [4, 5, 6, 7, 8] and dropped == 3
    api = FakeApi()
    assert ship(api, s) == "sent"  # type: ignore[arg-type]
    assert api.calls[0]["dropped"] == 3 and s.pending() == ([], 0)


def test_ack_only_after_success_and_retry_keeps_events(tmp_path: Path) -> None:
    s = _spool(tmp_path)
    for i in range(450):
        s.add("INFO", "cyberaudit.agent", f"m{i}")
    assert ship(FakeApi(fail=OSError("down")), s) == "retry"  # type: ignore[arg-type]
    assert ship(FakeApi(fail=ApiError(503, "busy")), s) == "retry"  # type: ignore[arg-type]
    assert s.size() == 450
    api = FakeApi()
    assert ship(api, s) == "sent"  # type: ignore[arg-type]
    assert [len(c["events"]) for c in api.calls] == [200, 200, 50] and s.size() == 0
    assert ship(api, s) == "empty"  # type: ignore[arg-type]


def test_platform_refusal_turns_forwarding_off_and_discards(tmp_path: Path) -> None:
    s = _spool(tmp_path)
    s.add("WARNING", "cyberaudit.agent", "x")
    assert ship(FakeApi(fail=ApiError(403, "disabled")), s) == "disabled"  # type: ignore[arg-type]
    assert s.active is False and s.size() == 0


def test_handler_records_only_own_loggers_while_active(tmp_path: Path) -> None:
    s = LogSpool(tmp_path / "logspool.sqlite", AGENT)
    h = SpoolHandler(s)
    lg = logging.getLogger("cyberaudit.agent.test")
    other = logging.getLogger("urllib3.test")
    for logger in (lg, other):
        logger.addHandler(h)
        logger.setLevel(logging.DEBUG)
    try:
        lg.info("inactive: not recorded")
        s.set_active(True)
        lg.debug("debug: not recorded")
        lg.info("recorded")
        other.warning("third-party library: not recorded")
        logging.getLogger("cyberaudit.logship").addHandler(h)
        logging.getLogger("cyberaudit.logship").warning("own forwarding log: not recorded")
        events, _ = s.pending()
        assert [e["message"] for e in events] == ["recorded"]
    finally:
        for logger in (lg, other, logging.getLogger("cyberaudit.logship")):
            logger.removeHandler(h)


def test_secrets_masked_and_message_capped() -> None:
    pem = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"
    out = mask(f"key {pem} password=hunter2 Authorization: Bearer abcdefghijkl " + "x" * 3000)
    assert "MIIB" not in out and "hunter2" not in out and "abcdefghijkl" not in out
    assert len(out) == 2000


def test_forwarding_is_off_by_default_and_validated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CA_AGENT_LOG_FORWARDING", raising=False)
    assert RuntimeOptions.from_env().log_forwarding is False
    monkeypatch.setenv("CA_AGENT_LOG_FORWARDING", "on")
    assert RuntimeOptions.from_env().log_forwarding is True
    monkeypatch.setenv("CA_AGENT_LOG_FORWARDING", "yes please")
    with pytest.raises(ConfigError):
        RuntimeOptions.from_env()
