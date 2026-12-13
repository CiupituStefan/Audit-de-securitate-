"""Operational logs of executors (Sprint 06.4, R10).

A local agent runs on the client's infrastructure; its own operational log (start,
heartbeat failures, task received/finished, certificate renewal, refusals of the
network guard) may be centralised with the platform's logs, but only when BOTH
sides agree:

* the client organisation opted in (``Organization.agent_log_centralization``,
  changed by a client administrator, audited); off by default;
* the agent's operator enabled forwarding locally (``CA_AGENT_LOG_FORWARDING=on``):
  the client can always keep its logs on its own machines.

Cloud executors belong to the platform and need only the local switch.

Transport: the agent's existing outbound, mutually-authenticated and signed channel
(``POST /api/v1/agent/logs`` through the agent gateway). The agent opens no port.

Integrity: every event carries ``seq`` (per agent, strictly increasing, persisted on
the agent) and ``event_id`` = SHA-256 of agent id, seq, timestamp, level, logger and
message; the platform recomputes it (a corrupted or altered event is refused), keeps a
receipt per event (a batch resent after a lost answer is not ingested twice) and
reports gaps in the sequence (events lost on the agent, e.g. spool overflow, are
declared by the agent and logged too). Accepted events are written to the platform's
log stream with the agent and organisation ids, so they reach Loki and the WORM
archive like every other platform log (retention and tamper-proofing of those).
Receipts are purged after 30 days (the archive keeps the events themselves).
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import Organization
from app.models.technical import Agent, AgentLogReceipt

logger = logging.getLogger("cyberaudit.agentlog")

RECEIPT_DAYS = 30
LEVELS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40, "CRITICAL": 50}


def event_id(agent_id: object, seq: int, ts: str, level: str, name: str, message: str) -> str:
    """Same definition as the agent (``cyberaudit_agent.logship.event_id``)."""
    material = "\x1f".join([str(agent_id), str(seq), ts, level, name, message])
    return hashlib.sha256(material.encode()).hexdigest()


def centralization_allowed(db: Session, agent: Agent) -> bool:
    if agent.organization_id is None:
        return True
    org = db.get(Organization, agent.organization_id)
    return bool(org is not None and org.agent_log_centralization)


@dataclass
class IngestResult:
    accepted: int
    duplicates: int
    last_seq: int | None


class InvalidEventError(ValueError):
    pass


def ingest(db: Session, agent: Agent, events: list[Any], dropped: int = 0) -> IngestResult:
    """``events``: objects with seq, ts, level, logger, message, event_id (validated by
    the schema). The whole batch is refused if one event id does not match its content."""
    for ev in events:
        if event_id(agent.id, ev.seq, ev.ts, ev.level, ev.logger, ev.message) != ev.event_id:
            raise InvalidEventError(f"event {ev.seq}: id does not match content")
    ordered = sorted(events, key=lambda e: e.seq)
    fresh: set[str] = set()
    if ordered:
        rows = [
            {"event_id": e.event_id, "agent_id": agent.id, "seq": e.seq, "received_at": utcnow()}
            for e in ordered
        ]
        inserted = db.execute(
            insert(AgentLogReceipt)
            .values(rows)
            .on_conflict_do_nothing(index_elements=["event_id"])
            .returning(AgentLogReceipt.event_id)
        )
        fresh = set(inserted.scalars())
    base = {
        "agent_id": str(agent.id),
        "organization_id": str(agent.organization_id) if agent.organization_id else None,
        "agent_kind": agent.kind.value,
    }
    if dropped > 0:
        logger.warning(
            "agent dropped log events before sending (spool full)",
            extra={"agent_log": {**base, "dropped": dropped}},
        )
    last = agent.log_last_seq or 0
    for ev in ordered:
        if ev.event_id not in fresh:
            continue
        if ev.seq > last + 1:
            logger.warning(
                "gap in agent log sequence",
                extra={"agent_log": {**base, "missing_from": last + 1, "missing_to": ev.seq - 1}},
            )
        # An agent's CRITICAL is recorded as ERROR (platform CRITICAL alerts are for the
        # platform's own components); the original level is kept in the event.
        level = min(LEVELS.get(ev.level, 20), 40)
        logger.log(
            level,
            ev.message,
            extra={
                "agent_log": {
                    **base,
                    "seq": ev.seq,
                    "event_id": ev.event_id,
                    "agent_ts": ev.ts,
                    "agent_level": ev.level,
                    "agent_logger": ev.logger,
                    "late": ev.seq <= last,
                }
            },
        )
        last = max(last, ev.seq)
    if fresh:
        agent.log_last_seq = last
    db.flush()
    return IngestResult(len(fresh), len(ordered) - len(fresh), agent.log_last_seq)


def purge_receipts(db: Session, *, days: int = RECEIPT_DAYS) -> int:
    result = db.execute(
        delete(AgentLogReceipt).where(AgentLogReceipt.received_at < utcnow() - timedelta(days=days))
    )
    return int(getattr(result, "rowcount", 0) or 0)
