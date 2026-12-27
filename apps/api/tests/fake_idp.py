"""An OpenID Connect provider for tests, which also misbehaves on demand (Sprint 13).

In tests it runs in this process: ``idp.authorize(url, email)`` stands for the person
signing in at the provider and returns the address the browser is sent back to. What it
answers can be bent through ``tamper`` (claims, header, key) and ``discovery``.

For the browser tests it runs on its own, with a sign-in page::

    python -m tests.fake_idp 9400 client-id client-secret

Nothing here is a real provider, account or credential.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import secrets
import ssl
import sys
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote_plus, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

CLIENT_ID = "cyberaudit-test"
CLIENT_SECRET = "test-client-secret-value"  # noqa: S105 (test provider only)

_KEYS: dict[str, rsa.RSAPrivateKey] = {}


def rsa_key(name: str = "main", bits: int = 2048) -> rsa.RSAPrivateKey:
    """Generated once per process: key generation is the slow part."""
    if name not in _KEYS:
        _KEYS[name] = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return _KEYS[name]


def jwk(key: Any, kid: str, **extra: Any) -> dict[str, Any]:
    algorithm = jwt.algorithms.RSAAlgorithm
    data = json.loads(algorithm.to_jwk(key.public_key()))
    data.pop("key_ops", None)
    return {**data, "kid": kid, "use": "sig", **extra}


class FakeIdp:
    def __init__(
        self,
        client_id: str = CLIENT_ID,
        client_secret: str = CLIENT_SECRET,
        port: int = 0,
        tls: ssl.SSLContext | None = None,
        host: str = "127.0.0.1",
    ) -> None:
        self.client_id, self.client_secret = client_id, client_secret
        self.codes: dict[str, dict[str, Any]] = {}
        self.requests: list[str] = []
        self.kid = "key-1"
        self.keys: list[dict[str, Any]] = [jwk(rsa_key(), "key-1")]
        # Changes to what is published or signed.
        self.discovery: dict[str, Any] = {}
        self.tamper: dict[str, Any] = {}
        self.sign: Callable[[dict[str, Any], dict[str, Any]], str] | None = None
        self.answers: dict[str, tuple[int, dict[str, str], bytes]] = {}
        self.delay = 0.0
        owner = self

        class Handler(_Handler):
            idp = owner

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        if tls is not None:
            self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        scheme = "https" if tls else "http"
        self.issuer = f"{scheme}://{host}:{self.server.server_port}"

    def start(self) -> FakeIdp:
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # -- what a person does in the browser --------------------------------------------

    def authorize(self, url: str, email: str | None, sub: str | None = None, **claims: Any) -> str:
        """Path and query of the callback, as the browser would request it."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert url.startswith(self.issuer + "/authorize?"), url
        assert q["response_type"] == "code" and q["client_id"] == self.client_id
        assert q["code_challenge_method"] == "S256"
        back = urlsplit(self._grant(q, email, sub, claims))
        return f"{back.path}?{back.query}"

    def _grant(
        self, q: dict[str, str], email: str | None, sub: str | None, claims: dict[str, Any]
    ) -> str:
        code = secrets.token_urlsafe(16)
        body: dict[str, Any] = {"sub": sub or f"sub-{email}", "nonce": q["nonce"]}
        if email is not None:
            body |= {"email": email, "email_verified": True}
        self.codes[code] = {
            "claims": {**body, **claims},
            "challenge": q["code_challenge"],
            "redirect_uri": q["redirect_uri"],
        }
        return f"{q['redirect_uri']}?{urlencode({'code': code, 'state': q['state']})}"

    # -- protocol ----------------------------------------------------------------------

    def metadata(self) -> dict[str, Any]:
        data = {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/keys",
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
            **self.discovery,
        }
        return {k: v for k, v in data.items() if v is not ...}

    def id_token(self, claims: dict[str, Any]) -> str:
        now = int(time.time())
        body = {
            "iss": self.issuer,
            "aud": self.client_id,
            "iat": now,
            "exp": now + 300,
            **claims,
            **self.tamper,
        }
        body = {k: v for k, v in body.items() if v is not ...}
        header = {"kid": self.kid}
        if self.sign is not None:
            return self.sign(body, header)
        return jwt.encode(body, rsa_key(), algorithm="RS256", headers=header)

    def token(self, headers: Any, form: dict[str, str]) -> tuple[int, dict[str, Any]]:
        raw = headers.get("Authorization", "")
        if raw.startswith("Basic "):
            pair = base64.b64decode(raw[6:]).decode().split(":", 1)
            who = tuple(unquote_plus(p) for p in pair)
        else:
            who = (form.get("client_id", ""), form.get("client_secret", ""))
        if who != (self.client_id, self.client_secret):
            return 401, {"error": "invalid_client"}
        grant = self.codes.pop(form.get("code", ""), None)
        digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
        proof = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        if (
            grant is None
            or proof != grant["challenge"]
            or form.get("redirect_uri") != grant["redirect_uri"]
        ):
            return 400, {"error": "invalid_grant"}
        return 200, {
            "access_token": secrets.token_urlsafe(8),
            "token_type": "Bearer",
            "id_token": self.id_token(grant["claims"]),
        }


class _Handler(BaseHTTPRequestHandler):
    idp: FakeIdp

    def log_message(self, *args: Any) -> None:
        pass

    def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in {"Content-Type": "application/json", **(headers or {})}.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data: Any) -> None:
        self._send(status, json.dumps(data).encode())

    def _bent(self, path: str) -> bool:
        idp = self.idp
        idp.requests.append(path)
        if idp.delay:
            time.sleep(idp.delay)
        if path in idp.answers:
            status, headers, body = idp.answers[path]
            self._send(status, body, headers)
            return True
        return False

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        if self._bent(parts.path):
            return
        if parts.path == "/.well-known/openid-configuration":
            self._json(200, self.idp.metadata())
        elif parts.path == "/keys":
            self._json(200, {"keys": self.idp.keys})
        elif parts.path == "/authorize":
            q = {k: v[0] for k, v in parse_qs(parts.query).items()}
            hint = html.escape(q.get("login_hint", ""), quote=True)
            page = (
                "<!doctype html><title>Test identity provider</title>"
                f"<form method=post action='/authorize?{html.escape(parts.query, quote=True)}'>"
                f"<label>Email <input name=email value='{hint}'></label>"
                "<button name=go value=1>Continue</button>"
                "<button name=cancel value=1>Cancel</button></form>"
            )
            self._send(200, page.encode(), {"Content-Type": "text/html; charset=utf-8"})
        else:
            self._json(404, {})

    def do_POST(self) -> None:
        parts = urlsplit(self.path)
        size = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(size).decode()).items()}
        if self._bent(parts.path):
            return
        if parts.path == "/token":
            self._json(*self.idp.token(self.headers, form))
        elif parts.path == "/authorize":
            q = {k: v[0] for k, v in parse_qs(parts.query).items()}
            if "cancel" in form:
                back = urlencode({"error": "access_denied", "state": q["state"]})
                target = f"{q['redirect_uri']}?{back}"
            else:
                target = self.idp._grant(q, form.get("email"), None, {})
            self._send(303, b"", {"Location": target})
        else:
            self._json(404, {})


if __name__ == "__main__":
    provider = FakeIdp(port=int(sys.argv[1]), client_id=sys.argv[2], client_secret=sys.argv[3])
    print(f"test identity provider at {provider.issuer}", flush=True)
    provider.server.serve_forever()
