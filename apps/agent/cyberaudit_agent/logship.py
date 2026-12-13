"""Forwarding of the agent's own operational log to the platform (Sprint 06.4, R10).

Off unless BOTH:

* the operator of this machine enabled it (``CA_AGENT_LOG_FORWARDING=on``; default
  off: the organisation's policy decides, on its own machines);
* the platform accepts it (heartbeat ``log_forwarding``: the client organisation opted
  in; a cloud executor of the platform needs no opt-in).

What is sent: the agent's own log records (``cyberaudit.*`` loggers, INFO and above):
start/stop, heartbeat failures, task received/finished, refusals, certificate renewal.
Scan results never go through the log (they are uploaded as task results, as before).
Messages are capped at 2,000 characters and obvious secrets (private keys, key=value
credentials, bearer tokens) are masked before they are stored.

How: records are written to a local spool (SQLite, 0600, bounded: the oldest are
dropped beyond ``MAX_EVENTS`` and the count is reported to the platform), each with a
sequence number that survives restarts and an ``event_id`` (SHA-256 of agent id,
sequence and content). After each heartbeat the pending events are sent in batches
over the existing outbound channel (mutual TLS + signed request); an event leaves the
spool only once the platform acknowledged it, so a lost connection means a retry, and
the platform ignores what it already has. No port is opened. When the platform stops
accepting (organisation opted out), the spool is emptied and recording stops.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cyberaudit_agent.client import AgentApi, ApiError

MAX_EVENTS = 20_000
MAX_MESSAGE = 2000
BATCH = 200
MAX_BATCHES_PER_ROUND = 10

_MASKS = [
    # Before key=value, so that "Authorization: Bearer <token>" loses the token.
    (re.compile(r"(?i)\b(bearer|basic) [A-Za-z0-9._~+/=-]{8,}"), r"\1 ***"),
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
        "[MASKED PRIVATE KEY]",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)(\s*[:=]\s*)(\S+)"
        ),
        r"\1\2***",
    ),
]


def mask(text: str) -> str:
    for pattern, repl in _MASKS:
        text = pattern.sub(repl, text)
    return text[:MAX_MESSAGE]


def event_id(agent_id: str, seq: int, ts: str, level: str, name: str, message: str) -> str:
    """Same definition as the platform (``app.services.technical.agent_logs``)."""
    material = "\x1f".join([agent_id, str(seq), ts, level, name, message])
    return hashlib.sha256(material.encode()).hexdigest()


class LogSpool:
    def __init__(self, path: Path, agent_id: str, max_events: int = MAX_EVENTS) -> None:
        self.path = path
        self.agent_id = agent_id
        self.max_events = max_events
        self._lock = threading.Lock()
        if not path.exists():
            fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd)
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, ts TEXT, level TEXT,"
            " logger TEXT, message TEXT, event_id TEXT)"
        )
        self._db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER)")

    def _meta(self, key: str, default: int = 0) -> int:
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return int(row[0]) if row else default

    def _set(self, key: str, value: int) -> None:
        self._db.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value ="
            " excluded.value",
            (key, value),
        )

    @property
    def active(self) -> bool:
        with self._lock:
            return bool(self._meta("active"))

    def set_active(self, active: bool) -> None:
        """Turned on/off by the heartbeat. Off: pending events are discarded (they
        were not authorised to leave the machine); the sequence keeps counting."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            self._set("active", int(active))
            if not active:
                self._db.execute("DELETE FROM events")
                self._set("dropped", 0)
            self._db.execute("COMMIT")

    def add(self, level: str, name: str, message: str, ts: str | None = None) -> int:
        ts = ts or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        message = mask(message)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            seq = self._meta("next_seq", 1)
            self._set("next_seq", seq + 1)
            eid = event_id(self.agent_id, seq, ts, level, name, message)
            self._db.execute(
                "INSERT INTO events(seq, ts, level, logger, message, event_id) VALUES(?,?,?,?,?,?)",
                (seq, ts, level, name, message, eid),
            )
            count = self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if count > self.max_events:
                excess = count - self.max_events
                self._db.execute(
                    "DELETE FROM events WHERE seq IN (SELECT seq FROM events ORDER BY seq LIMIT ?)",
                    (excess,),
                )
                self._set("dropped", self._meta("dropped") + excess)
            self._db.execute("COMMIT")
            return seq

    def pending(self, limit: int = BATCH) -> tuple[list[dict[str, Any]], int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, ts, level, logger, message, event_id FROM events ORDER BY seq LIMIT ?",
                (limit,),
            ).fetchall()
            dropped = self._meta("dropped")
        keys = ("seq", "ts", "level", "logger", "message", "event_id")
        return [dict(zip(keys, r, strict=True)) for r in rows], dropped

    def ack(self, upto_seq: int, dropped_reported: int) -> None:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute("DELETE FROM events WHERE seq <= ?", (upto_seq,))
            self._set("dropped", max(0, self._meta("dropped") - dropped_reported))
            self._db.execute("COMMIT")

    def size(self) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0])


class SpoolHandler(logging.Handler):
    """Writes the agent's own records into the spool while forwarding is active."""

    def __init__(self, spool: LogSpool) -> None:
        super().__init__(level=logging.INFO)
        self.spool = spool
        self._local = threading.local()

    def emit(self, record: logging.LogRecord) -> None:
        if not record.name.startswith("cyberaudit") or record.name.startswith("cyberaudit.logship"):
            return
        if getattr(self._local, "busy", False):  # never recurse through our own logging
            return
        self._local.busy = True
        try:
            if self.spool.active:
                self.spool.add(record.levelname, record.name, record.getMessage())
        except Exception:  # the log path must never break the agent
            self.handleError(record)
        finally:
            self._local.busy = False


log = logging.getLogger("cyberaudit.logship")


def ship(api: AgentApi, spool: LogSpool) -> str:
    """Send pending events. Returns "sent", "empty", "disabled" or "retry"."""
    sent_any = False
    for _ in range(MAX_BATCHES_PER_ROUND):
        events, dropped = spool.pending()
        if not events and not dropped:
            return "sent" if sent_any else "empty"
        try:
            api.post("/logs", {"events": events, "dropped": dropped})
        except ApiError as exc:
            if exc.status == 403:
                spool.set_active(False)
                log.info("platform does not accept this agent's logs: forwarding off")
                return "disabled"
            log.warning("log forwarding refused (HTTP %s); will retry", exc.status)
            return "retry"
        except OSError as exc:
            log.warning("log forwarding failed (%s); will retry", type(exc).__name__)
            return "retry"
        spool.ack(events[-1]["seq"] if events else 0, dropped)
        sent_any = True
    return "sent"
