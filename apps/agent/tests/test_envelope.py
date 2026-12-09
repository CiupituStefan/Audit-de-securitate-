"""C. Task envelope verification on the executor side."""

from __future__ import annotations

import base64
import copy
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cyberaudit_agent.config import AgentState
from cyberaudit_agent.envelope import NonceStore, TaskRejected, canonical_json, verify

KEY = Ed25519PrivateKey.generate()
PUB = base64.urlsafe_b64encode(
    KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
).decode()
ORG = "11111111-1111-1111-1111-111111111111"
AGENT = "22222222-2222-2222-2222-222222222222"


def state(mode: str = "local") -> AgentState:
    return AgentState(
        server_url="https://x/api/v1/agent",
        mode=mode,
        agent_id=AGENT,
        kind="agent" if mode == "local" else "cloud",
        organization_id=ORG if mode == "local" else None,
        task_issuer="cyberaudit-pro",
        task_signing_keys={"t1": PUB},
        allowed_profiles=["PASSIVE_RECON", "INTERNAL_ASSET_DISCOVERY"],
    )


def payload(**over: Any) -> dict[str, Any]:
    now = int(time.time())
    p = {
        "iss": "cyberaudit-pro",
        "task_id": "t-1",
        "execution_id": "e-1",
        "nonce": "a" * 32,
        "organization_id": ORG,
        "audit_id": "au",
        "executor_id": AGENT,
        "executor_kind": "agent",
        "location": "agent",
        "profile": {
            "key": "PASSIVE_RECON",
            "version": 1,
            "operations": ["dns.records", "tls.certificate"],
        },
        "limits": {
            "timeout_seconds": 120,
            "per_check_timeout_seconds": 20,
            "max_targets": 10,
            "max_hosts": 1,
            "max_connections_per_second": 5,
            "ports": [],
        },
        "targets": [{"hostname": "portal.acme.example", "ip": "10.0.0.10"}],
        "issued_at": now,
        "not_after": now + 600,
    }
    p.update(over)
    return p


def sign(p: dict[str, Any], key: Ed25519PrivateKey = KEY, key_id: str = "t1") -> dict[str, Any]:
    return {
        "version": 1,
        "alg": "Ed25519",
        "key_id": key_id,
        "payload": p,
        "signature": base64.urlsafe_b64encode(key.sign(canonical_json(p))).decode(),
    }


@pytest.fixture
def nonces(tmp_path: Path) -> NonceStore:
    return NonceStore(tmp_path / "n.sqlite")


def test_valid_task_is_accepted_once(nonces: NonceStore, tmp_path: Path) -> None:
    env = sign(payload())
    task = verify(env, state(), nonces)
    assert task.profile.key == "PASSIVE_RECON"
    with pytest.raises(TaskRejected, match="nonce_reused"):
        verify(env, state(), nonces)
    # Replay protection survives a restart (persistent store).
    with pytest.raises(TaskRejected, match="nonce_reused"):
        verify(env, state(), NonceStore(tmp_path / "n.sqlite"))


@pytest.mark.parametrize(
    "mutate, reason",
    [
        (
            lambda e: e.update(
                signature=sign(payload(), Ed25519PrivateKey.generate())["signature"]
            ),
            "signature_invalid",
        ),
        (lambda e: e["payload"].update(targets=[{"ip": "10.0.0.11"}]), "signature_invalid"),
        (lambda e: e.update(key_id="other"), "unknown_signing_key"),
        (lambda e: e.update(alg="HS256"), "envelope_format"),
    ],
)
def test_tampered_or_badly_signed(nonces: NonceStore, mutate: Any, reason: str) -> None:
    env = copy.deepcopy(sign(payload()))
    mutate(env)
    with pytest.raises(TaskRejected, match=reason):
        verify(env, state(), nonces)


@pytest.mark.parametrize(
    "over, reason",
    [
        ({"iss": "someone-else"}, "issuer_invalid"),
        ({"executor_id": "33333333-3333-3333-3333-333333333333"}, "wrong_executor"),
        ({"organization_id": "44444444-4444-4444-4444-444444444444"}, "wrong_organization"),
        ({"location": "cloud"}, "wrong_location"),
        ({"not_after": int(time.time()) - 1}, "expired_or_not_yet_valid"),
        ({"issued_at": int(time.time()) + 3600}, "expired_or_not_yet_valid"),
        (
            {"profile": {"key": "ROOT_SHELL", "version": 1, "operations": ["shell"]}},
            "profile_unknown",
        ),
        (
            {
                "profile": {
                    "key": "PASSIVE_RECON",
                    "version": 1,
                    "operations": ["dns.records", "tcp.connect"],
                }
            },
            "operations_mismatch",
        ),
        (
            {
                "profile": {
                    "key": "PASSIVE_RECON",
                    "version": 2,
                    "operations": ["dns.records", "tls.certificate"],
                }
            },
            "profile_unknown",
        ),
        (
            {
                "profile": {
                    "key": "HTTP_SECURITY",
                    "version": 1,
                    "operations": ["http.headers", "http.redirects"],
                }
            },
            "profile_not_allowed",
        ),
        (
            {
                "profile": {
                    "key": "WEB_PASSIVE_ANALYSIS",
                    "version": 1,
                    "operations": ["web.passive"],
                }
            },
            "profile_not_for_mode",
        ),
        (
            {
                "limits": {
                    "timeout_seconds": 99999,
                    "per_check_timeout_seconds": 20,
                    "max_targets": 10,
                    "max_hosts": 1,
                    "max_connections_per_second": 5,
                    "ports": [],
                }
            },
            "limits_exceeded",
        ),
        (
            {
                "limits": {
                    "timeout_seconds": 120,
                    "per_check_timeout_seconds": 20,
                    "max_targets": 10,
                    "max_hosts": 1,
                    "max_connections_per_second": 5,
                    "ports": [31337],
                }
            },
            "limits_exceeded",
        ),
        ({"targets": [{"ip": f"10.0.0.{i}"} for i in range(11)]}, "targets_invalid"),
        ({"nonce": "short"}, "nonce_invalid"),
    ],
)
def test_task_rejections(nonces: NonceStore, over: dict[str, Any], reason: str) -> None:
    with pytest.raises(TaskRejected, match=reason):
        verify(sign(payload(**over)), state(), nonces)
