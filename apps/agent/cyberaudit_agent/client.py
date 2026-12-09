"""Outbound HTTPS client for the agent API: mutual TLS + signed requests.

* TLS 1.2+ with server certificate verification against the configured CA bundle
  (``server_ca_file``) or the system store; the client certificate is the agent's own.
* Each request is signed with the agent key over method, path, timestamp, nonce and
  body hash (the platform rejects replays and stale requests).
* Network errors are retried a bounded number of times with backoff; HTTP errors are
  never retried blindly.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import secrets
import ssl
import time
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cyberaudit_agent import __version__


class ApiError(Exception):
    def __init__(self, status: int, body: str) -> None:
        super().__init__(f"HTTP {status}")
        self.status = status
        self.body = body[:500]


def generate_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def make_csr(key: ec.EllipticCurvePrivateKey) -> str:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cyberaudit-agent")]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def load_key(path: str) -> ec.EllipticCurvePrivateKey:
    with open(path, "rb") as fh:
        key = serialization.load_pem_private_key(fh.read(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("agent key must be an EC key")
    return key


class AgentApi:
    def __init__(
        self,
        server_url: str,
        *,
        cert_file: str | None = None,
        key_file: str | None = None,
        server_ca_file: str | None = None,
        timeout: float = 30.0,
        retries: int = 3,
    ) -> None:
        parts = urlsplit(server_url)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("server_url must be https")
        self.host = parts.hostname
        self.port = parts.port or 443
        self.base_path = parts.path.rstrip("/")
        self.timeout = timeout
        self.retries = retries
        ctx = ssl.create_default_context(cafile=server_ca_file)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._key: ec.EllipticCurvePrivateKey | None = None
        if cert_file and key_file:
            ctx.load_cert_chain(cert_file, key_file)
            self._key = load_key(key_file)
        self.ssl = ctx

    def _headers(self, method: str, path: str, body: bytes) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"cyberaudit-agent/{__version__}",
        }
        if self._key is not None:
            ts = str(int(time.time()))
            nonce = secrets.token_hex(16)
            digest = hashlib.sha256(body).hexdigest()
            message = f"{method}\n{path}\n{ts}\n{nonce}\n{digest}".encode()
            sig = self._key.sign(message, ec.ECDSA(hashes.SHA256()))
            headers.update(
                {
                    "X-Agent-Timestamp": ts,
                    "X-Agent-Nonce": nonce,
                    "X-Agent-Signature": base64.urlsafe_b64encode(sig).decode(),
                }
            )
        return headers

    def post(self, endpoint: str, payload: Any = None) -> Any:
        path = f"{self.base_path}{endpoint}"
        body = json.dumps(payload if payload is not None else {}).encode()
        delay = 1.0
        for attempt in range(self.retries + 1):
            conn = http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout, context=self.ssl
            )
            try:
                # Fresh signature (timestamp + nonce) for every attempt.
                conn.request("POST", path, body=body, headers=self._headers("POST", path, body))
                resp = conn.getresponse()
                data = resp.read(10_000_000).decode("utf-8", "replace")
            except (OSError, http.client.HTTPException):
                if attempt >= self.retries:
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 30)
                continue
            finally:
                conn.close()
            if resp.status >= 400:
                raise ApiError(resp.status, data)
            return json.loads(data) if data else None
        raise RuntimeError("unreachable")
