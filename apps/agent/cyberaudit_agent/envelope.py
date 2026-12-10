"""Verification of signed task envelopes before anything is executed.

Checks: format version and algorithm, pinned signing key, Ed25519 signature over the
canonical payload, issuer, destination executor and kind, organisation (local mode),
validity window, unique nonce (persisted), profile key / version / exact operations
against the executor's own registry, executor-side profile allowlist, limits not above
the registry, number of targets.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberaudit_agent.config import AgentState
from cyberaudit_agent.profiles import REGISTRY, LocalProfile

MAX_TASK_LIFETIME = 3 * 3600
CLOCK_SKEW = 120


class TaskRejected(Exception):
    """The envelope is refused (message = reason code)."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class NonceStore:
    """Persistent single-use nonces (SQLite in the agent state directory)."""

    def __init__(self, path: Path | str) -> None:
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, exp INTEGER)")
        if str(path) != ":memory:":
            os.chmod(path, 0o600)  # owner-only, whatever the process umask

    def use(self, nonce: str, expires_at: int) -> bool:
        with self._lock:
            self._db.execute("DELETE FROM nonces WHERE exp < ?", (int(time.time()) - 86400,))
            try:
                self._db.execute("INSERT INTO nonces VALUES (?, ?)", (nonce, expires_at))
            except sqlite3.IntegrityError:
                return False
            return True


@dataclass(frozen=True)
class Task:
    payload: dict[str, Any]
    profile: LocalProfile

    @property
    def task_id(self) -> str:
        return str(self.payload["task_id"])

    @property
    def execution_id(self) -> str:
        return str(self.payload["execution_id"])

    @property
    def limits(self) -> dict[str, Any]:
        return dict(self.payload["limits"])

    @property
    def deadline(self) -> int:
        return int(self.payload["not_after"])


def _verify_signature(envelope: dict[str, Any], keys: dict[str, str]) -> None:
    if envelope.get("version") != 1 or envelope.get("alg") != "Ed25519":
        raise TaskRejected("envelope_format")
    key_b64 = keys.get(str(envelope.get("key_id")))
    if key_b64 is None:
        raise TaskRejected("unknown_signing_key")
    try:
        public = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(key_b64))
        public.verify(
            base64.urlsafe_b64decode(str(envelope["signature"])),
            canonical_json(envelope["payload"]),
        )
    except (KeyError, ValueError, TypeError, InvalidSignature):
        raise TaskRejected("signature_invalid") from None


def verify(
    envelope: dict[str, Any], state: AgentState, nonces: NonceStore, now: int | None = None
) -> Task:
    if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
        raise TaskRejected("envelope_format")
    _verify_signature(envelope, state.task_signing_keys)
    p: dict[str, Any] = envelope["payload"]
    now = now if now is not None else int(time.time())

    if p.get("iss") != state.task_issuer:
        raise TaskRejected("issuer_invalid")
    if p.get("executor_id") != state.agent_id or p.get("executor_kind") != state.kind:
        raise TaskRejected("wrong_executor")
    expected_location = "cloud" if state.mode == "cloud" else "agent"
    if p.get("location") != expected_location:
        raise TaskRejected("wrong_location")
    if state.mode == "local" and p.get("organization_id") != state.organization_id:
        raise TaskRejected("wrong_organization")
    issued, not_after = p.get("issued_at"), p.get("not_after")
    if not isinstance(issued, int) or not isinstance(not_after, int):
        raise TaskRejected("validity_invalid")
    if issued > now + CLOCK_SKEW or not_after <= now or not_after - issued > MAX_TASK_LIFETIME:
        raise TaskRejected("expired_or_not_yet_valid")

    prof = p.get("profile") or {}
    local = REGISTRY.get((str(prof.get("key")), int(prof.get("version") or 0)))
    if local is None:
        raise TaskRejected("profile_unknown")
    if tuple(prof.get("operations") or ()) != local.operations:
        raise TaskRejected("operations_mismatch")
    if state.mode not in local.modes:
        raise TaskRejected("profile_not_for_mode")
    if local.key not in state.allowed_profiles:
        raise TaskRejected("profile_not_allowed")

    limits = p.get("limits") or {}
    try:
        if (
            int(limits["timeout_seconds"]) > local.max_timeout_seconds
            or int(limits["max_targets"]) > local.max_targets
            or int(limits["max_hosts"]) > local.max_hosts
            or int(limits["max_connections_per_second"]) > local.max_rate
            or not set(int(x) for x in limits.get("ports") or []) <= set(local.ports)
            or int(limits.get("max_items") or 0) > local.max_items
        ):
            raise TaskRejected("limits_exceeded")
    except (KeyError, TypeError, ValueError):
        raise TaskRejected("limits_invalid") from None
    targets = p.get("targets") or []
    if not isinstance(targets, list) or len(targets) > local.max_targets:
        raise TaskRejected("targets_invalid")
    if not targets and not p.get("network"):
        raise TaskRejected("targets_invalid")

    nonce = p.get("nonce")
    if not isinstance(nonce, str) or not 16 <= len(nonce) <= 64:
        raise TaskRejected("nonce_invalid")
    if not nonces.use(nonce, not_after):
        raise TaskRejected("nonce_reused")
    return Task(payload=p, profile=local)
