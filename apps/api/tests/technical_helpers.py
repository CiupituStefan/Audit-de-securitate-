"""Helpers for Sprint 04 tests: a ready-to-test engagement and a signing agent client.

The agent client mimics what the mTLS gateway forwards (escaped client certificate +
gateway secret) and what the real agent signs, so the API's own checks are exercised.
No network traffic leaves the test process.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app.core.config import _DEV_PLACEHOLDER, get_settings
from tests.conftest import API, LoggedIn
from tests.test_audits import (
    Engagement,
    approve_scope,
    approved_authorization,
    create_audit,
    make_asset,
    prove_asset_control,
    transition,
)

GATEWAY = {"X-Agent-Gateway-Secret": _DEV_PLACEHOLDER}


def make_csr(
    key: ec.EllipticCurvePrivateKey | None = None,
) -> tuple[ec.EllipticCurvePrivateKey, str]:
    key = key or ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent-request")]))
        .sign(key, hashes.SHA256())
    )
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()


@dataclass
class AgentClient:
    client: TestClient
    key: ec.EllipticCurvePrivateKey
    cert_pem: str
    enrollment: dict[str, Any] = field(default_factory=dict)

    @property
    def agent_id(self) -> str:
        return str(self.enrollment["agent_id"])

    def headers(
        self,
        method: str,
        path: str,
        body: bytes,
        *,
        nonce: str | None = None,
        ts: int | None = None,
        key: ec.EllipticCurvePrivateKey | None = None,
        cert_pem: str | None = None,
    ) -> dict[str, str]:
        nonce = nonce or secrets.token_hex(16)
        ts_s = str(ts if ts is not None else int(time.time()))
        message = f"{method}\n{path}\n{ts_s}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
        sig = (key or self.key).sign(message, ec.ECDSA(hashes.SHA256()))
        return {
            **GATEWAY,
            "X-Client-Cert": quote(cert_pem or self.cert_pem, safe=""),
            "X-Agent-Timestamp": ts_s,
            "X-Agent-Nonce": nonce,
            "X-Agent-Signature": base64.urlsafe_b64encode(sig).decode(),
            "Content-Type": "application/json",
        }

    def post(self, path: str, payload: Any = None, **kw: Any):  # type: ignore[no-untyped-def]
        full = f"{API}/agent{path}"
        body = json.dumps(payload if payload is not None else {}).encode()
        headers = kw.pop("headers", None) or self.headers("POST", full, body, **kw)
        return self.client.post(full, content=body, headers=headers)


def enroll(client: TestClient, token: str) -> AgentClient:
    key, csr = make_csr()
    r = client.post(
        f"{API}/agent/enroll",
        json={"token": token, "csr_pem": csr, "version": "0.4.0"},
        headers=GATEWAY,
    )
    assert r.status_code == 201, r.text
    data = r.json()
    return AgentClient(client, key, data["certificate_pem"], data)


def registration_token(admin: LoggedIn, org_id: Any, profiles: list[str], **kw: Any) -> str:
    r = admin.post(
        f"/organizations/{org_id}/agent-tokens",
        json={"name": "Datacenter agent", "allowed_profiles": profiles, **kw},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["token"])


def cloud_token(platform_admin: LoggedIn, profiles: list[str]) -> str:
    r = platform_admin.post(
        "/admin/technical/cloud-executors/tokens",
        json={"name": "cloud-scanner-1", "allowed_profiles": profiles},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["token"])


@dataclass
class Ready:
    audit_id: str
    asset: dict[str, Any]
    other_asset: dict[str, Any]  # in scope but NOT listed in the authorization
    authorization: dict[str, Any]


def ready_engagement(
    eng: Engagement,
    privileged: Any,
    monkeypatch: Any,
    *,
    public_test_cidr: str | None = "10.0.0.0/24",
    network: str = "10.0.0.0/24",
    asset_ip: str = "10.0.0.10",
    asset_type: str = "web_application",
) -> Ready:
    """Audit IN_PROGRESS, scope approved, authorization approved, control proven."""
    if public_test_cidr:
        monkeypatch.setattr(get_settings(), "technical_test_public_cidrs", [public_test_cidr])
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid, networks=[network])
    asset = make_asset(eng.client_admin, eng.client, ip_address=asset_ip, asset_type=asset_type)
    other_ip = str(ipaddress.ip_network(network)[20])
    other = make_asset(
        eng.client_admin, eng.client, name="Unlisted", hostname=None, ip_address=other_ip
    )
    authorization = approved_authorization(eng, aid, [asset["id"]])
    for target in ("PENDING_APPROVAL", "APPROVED", "IN_PROGRESS"):
        r = transition(eng.lead, aid, target)
        assert r.status_code == 200, r.text
    prove_asset_control(eng, privileged, monkeypatch, aid, "acme.example", [network])
    return Ready(aid, asset, other, authorization)


def raw_result(
    operation: str, target: str, raw: dict[str, Any], outcome: str = "success"
) -> dict[str, Any]:
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {
        "operation": operation,
        "target": target,
        "outcome": outcome,
        "collected_at": "2026-12-09T10:00:00Z",
        "scanner_name": "cyberaudit-agent",
        "scanner_version": "0.4.0",
        "raw": raw,
        "raw_sha256": hashlib.sha256(canonical).hexdigest(),
    }
