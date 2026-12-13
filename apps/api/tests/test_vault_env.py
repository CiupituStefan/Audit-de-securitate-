"""Runtime secret injection from Vault (Sprint 06.3, app.core.vault_env).

Two layers:
- error paths and template rendering against a local HTTP endpoint that answers like
  Vault (sealed, permission denied, missing field...): the module must exit with 78
  and never print a value;
- an integration test against a real Vault server (``CA_TEST_VAULT_ADDR`` and
  ``CA_TEST_VAULT_TOKEN``; in CI a Vault dev-mode server): AppRole login, a policy
  that allows one path and denies another, a wrong secret ID.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import threading
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from app.core import vault_env

SECRET = "s3cr3t-Value_with/special+chars"


class FakeVault(BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, Any]] = {}
    seen: list[str] = []

    def _answer(self) -> None:
        FakeVault.seen.append(f"{self.command} {self.path}")
        status, body = FakeVault.routes.get(self.path, (404, {"errors": []}))
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = _answer  # noqa: N815 (http.server handler names)
    do_POST = _answer  # noqa: N815

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def fake_vault(tmp_path: Path):
    server = HTTPServer(("127.0.0.1", 0), FakeVault)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    FakeVault.seen = []
    FakeVault.routes = {
        "/v1/auth/approle/login": (200, {"auth": {"client_token": "hvs.test"}}),
        "/v1/cyberaudit/data/app": (200, {"data": {"data": {"key": SECRET, "empty": ""}}}),
        "/v1/database/static-creds/runtime": (
            200,
            {"data": {"username": "cyberaudit_runtime", "password": SECRET}},
        ),
    }
    (tmp_path / "role").write_text("role-1\n")
    (tmp_path / "sid").write_text("secret-1\n")
    env = {
        "PATH": os.environ["PATH"],
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        "VAULT_ADDR": f"http://127.0.0.1:{server.server_port}",
        "VAULT_ALLOW_HTTP": "1",
        "VAULT_ROLE_ID_FILE": str(tmp_path / "role"),
        "VAULT_SECRET_ID_FILE": str(tmp_path / "sid"),
    }
    yield env
    server.shutdown()


def run(env: dict[str, str], spec: dict[str, Any], *cmd: str) -> subprocess.CompletedProcess[str]:
    env = {**env, "VAULT_SPEC": json.dumps(spec)}
    return subprocess.run(  # noqa: S603 (fixed interpreter and module)
        [sys.executable, "-m", "app.core.vault_env", "--", *cmd],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


PRINT_ENV = (
    "import json, os; print(json.dumps({k: v for k, v in os.environ.items() "
    "if k.startswith(('APP_', 'VAULT_'))}))"
)


def test_injects_secrets_into_the_child_only_and_strips_vault_variables(fake_vault):
    spec = {
        "env": {
            "APP_KEY": "{{kv:app#key}}",
            "APP_URL": "postgresql://u:{{db:static-creds/runtime#password|url}}@db/x",
            "APP_HASH": "{{kv:app#key|sha256}}",
            "APP_HTPASSWD": "u:{{kv:app#key|htpasswd}}",
        }
    }
    out = run(fake_vault, spec, sys.executable, "-c", PRINT_ENV)
    assert out.returncode == 0, out.stderr
    env = json.loads(out.stdout)
    assert env["APP_KEY"] == SECRET
    assert env["APP_URL"] == "postgresql://u:s3cr3t-Value_with%2Fspecial%2Bchars@db/x"
    assert env["APP_HASH"] == hashlib.sha256(SECRET.encode()).hexdigest()
    sha1 = base64.b64encode(hashlib.sha1(SECRET.encode()).digest()).decode()  # noqa: S324
    assert env["APP_HTPASSWD"] == "u:{SHA}" + sha1
    # Vault address, credential files and the token never reach the command.
    assert not [k for k in env if k.startswith("VAULT_")]
    assert SECRET not in out.stderr
    # One login, each path read once.
    assert FakeVault.seen.count("GET /v1/cyberaudit/data/app") == 1


def test_writes_secret_files_with_the_requested_mode(fake_vault, tmp_path):
    target = tmp_path / "out" / "secret.txt"
    target.parent.mkdir()
    spec = {"files": {str(target): {"value": "k={{kv:app#key}}\n", "mode": "0400"}}}
    out = run(fake_vault, spec, "true")
    assert out.returncode == 0, out.stderr
    assert target.read_text() == f"k={SECRET}\n"
    assert oct(target.stat().st_mode & 0o777) == "0o400"
    assert not [p for p in target.parent.iterdir() if p.name.startswith(".vault-env-")]


@pytest.mark.parametrize(
    ("route", "answer", "expected"),
    [
        ("/v1/auth/approle/login", (403, {"errors": ["invalid secret id"]}), "permission denied"),
        ("/v1/auth/approle/login", (503, {"errors": ["Vault is sealed"]}), "sealed"),
        ("/v1/cyberaudit/data/app", (403, {"errors": ["permission denied"]}), "HTTP 403"),
        ("/v1/cyberaudit/data/app", (404, {"errors": []}), "HTTP 404"),
    ],
)
def test_fails_closed_without_running_the_command(fake_vault, tmp_path, route, answer, expected):
    FakeVault.routes[route] = answer
    marker = tmp_path / "ran"
    out = run(fake_vault, {"env": {"APP_KEY": "{{kv:app#key}}"}}, "touch", str(marker))
    assert out.returncode == vault_env.EX_CONFIG
    assert not marker.exists()
    line = json.loads(out.stderr.strip().splitlines()[-1])
    assert line["level"] == "CRITICAL"
    assert expected in line["message"]
    assert SECRET not in out.stderr


def test_missing_or_empty_field_is_refused_and_named_without_values(fake_vault):
    for field in ("absent", "empty"):
        out = run(fake_vault, {"env": {"APP_X": f"{{{{kv:app#{field}}}}}"}}, "true")
        assert out.returncode == vault_env.EX_CONFIG
        assert f"kv:app#{field}" in out.stderr
        assert SECRET not in out.stderr


def test_unreachable_vault_fails_closed(fake_vault):
    env = {**fake_vault, "VAULT_ADDR": "http://127.0.0.1:9"}
    out = run(env, {"env": {"APP_KEY": "{{kv:app#key}}"}}, "true")
    assert out.returncode == vault_env.EX_CONFIG
    assert "unreachable" in out.stderr


def test_plain_http_is_refused_outside_the_test_switch(fake_vault):
    env = {k: v for k, v in fake_vault.items() if k != "VAULT_ALLOW_HTTP"}
    out = run(env, {"env": {"APP_KEY": "{{kv:app#key}}"}}, "true")
    assert out.returncode == vault_env.EX_CONFIG
    assert "https" in out.stderr


def test_malformed_reference_and_bad_paths_are_refused(fake_vault):
    for template in ("{{kv:app#key", "{{kv:app#ke y}}", "{{db:../sys/raw#x}}", "{{db:roles/x#y}}"):
        out = run(fake_vault, {"env": {"APP_X": template}}, "true")
        assert out.returncode == vault_env.EX_CONFIG, template


def test_missing_credentials_file_is_refused(fake_vault, tmp_path):
    env = {**fake_vault, "VAULT_SECRET_ID_FILE": str(tmp_path / "missing")}
    out = run(env, {"env": {}}, "true")
    assert out.returncode == vault_env.EX_CONFIG
    assert "VAULT_SECRET_ID_FILE" in out.stderr


# --- real Vault -------------------------------------------------------------------
VAULT_ADDR = os.environ.get("CA_TEST_VAULT_ADDR")
VAULT_TOKEN = os.environ.get("CA_TEST_VAULT_TOKEN")
real_vault = pytest.mark.skipif(
    not (VAULT_ADDR and VAULT_TOKEN), reason="CA_TEST_VAULT_ADDR/CA_TEST_VAULT_TOKEN not set"
)


def _vault(method: str, path: str, body: Any = None) -> Any:
    req = urllib.request.Request(  # noqa: S310 (test server address)
        f"{VAULT_ADDR}/v1/{path}",
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
    )
    req.add_header("X-Vault-Token", str(VAULT_TOKEN))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 400 and b"path is already in use" in exc.read():
            return None
        raise
    return json.loads(raw) if raw.strip() else None


@real_vault
def test_real_vault_approle_policy_and_fail_closed(tmp_path):
    mount = f"t{uuid.uuid4().hex[:8]}"
    _vault("POST", f"sys/mounts/{mount}", {"type": "kv", "options": {"version": "2"}})
    _vault("POST", "sys/auth/approle", {"type": "approle"})
    _vault("POST", f"{mount}/data/app", {"data": {"key": SECRET}})
    _vault("POST", f"{mount}/data/other", {"data": {"key": "not-for-this-service"}})
    policy = f'path "{mount}/data/app" {{ capabilities = ["read"] }}'
    _vault("PUT", f"sys/policies/acl/{mount}", {"policy": policy})
    _vault("POST", f"auth/approle/role/{mount}", {"token_policies": [mount], "token_ttl": "5m"})
    role_id = _vault("GET", f"auth/approle/role/{mount}/role-id")["data"]["role_id"]
    secret_id = _vault("POST", f"auth/approle/role/{mount}/secret-id", {})["data"]["secret_id"]
    (tmp_path / "role").write_text(role_id)
    (tmp_path / "sid").write_text(secret_id)
    env = {
        "PATH": os.environ["PATH"],
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        "VAULT_ADDR": str(VAULT_ADDR),
        "VAULT_ALLOW_HTTP": "1",  # dev-mode server in CI listens on plain HTTP
        "VAULT_KV_MOUNT": mount,
        "VAULT_ROLE_ID_FILE": str(tmp_path / "role"),
        "VAULT_SECRET_ID_FILE": str(tmp_path / "sid"),
    }
    ok = run(env, {"env": {"APP_KEY": "{{kv:app#key}}"}}, sys.executable, "-c", PRINT_ENV)
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["APP_KEY"] == SECRET

    denied = run(env, {"env": {"APP_KEY": "{{kv:other#key}}"}}, "true")
    assert denied.returncode == vault_env.EX_CONFIG
    assert "HTTP 403" in denied.stderr
    assert "not-for-this-service" not in denied.stderr

    (tmp_path / "sid").write_text(str(uuid.uuid4()))
    wrong = run(env, {"env": {"APP_KEY": "{{kv:app#key}}"}}, "true")
    assert wrong.returncode == vault_env.EX_CONFIG
    assert "auth/approle/login" in wrong.stderr
    _vault("DELETE", f"sys/mounts/{mount}")


# --- R30 (Sprint 06.4): several raft nodes in VAULT_ADDR ----------------------------
class SealedVault(BaseHTTPRequestHandler):
    def _answer(self) -> None:
        body = json.dumps({"errors": ["Vault is sealed"]}).encode()
        self.send_response(503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = _answer  # noqa: N815 (http.server handler names)

    def log_message(self, *args: Any) -> None:
        pass


def _closed_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])  # closed again on exit: nothing listens there


def test_failover_skips_a_lost_node_and_a_sealed_node(fake_vault):
    sealed = HTTPServer(("127.0.0.1", 0), SealedVault)
    threading.Thread(target=sealed.serve_forever, daemon=True).start()
    try:
        nodes = ",".join(
            [
                f"http://127.0.0.1:{_closed_port()}",  # node lost
                f"http://127.0.0.1:{sealed.server_port}",  # node restarted, still sealed
                fake_vault["VAULT_ADDR"],  # healthy node
            ]
        )
        env = {**fake_vault, "VAULT_ADDR": nodes}
        out = run(env, {"env": {"APP_KEY": "{{kv:app#key}}"}}, sys.executable, "-c", PRINT_ENV)
        assert out.returncode == 0, out.stderr
        assert json.loads(out.stdout) == {"APP_KEY": SECRET}
        assert SECRET not in out.stderr
    finally:
        sealed.shutdown()


def test_failover_fails_closed_when_no_node_answers(fake_vault):
    sealed = HTTPServer(("127.0.0.1", 0), SealedVault)
    threading.Thread(target=sealed.serve_forever, daemon=True).start()
    try:
        nodes = f"http://127.0.0.1:{_closed_port()},http://127.0.0.1:{sealed.server_port}"
        out = run(
            {**fake_vault, "VAULT_ADDR": nodes}, {"env": {"APP_KEY": "{{kv:app#key}}"}}, "true"
        )
        assert out.returncode == vault_env.EX_CONFIG
        assert "no Vault node answered (2 tried)" in out.stderr
    finally:
        sealed.shutdown()


def test_failover_does_not_hide_a_permission_error(fake_vault):
    # A 403 from a healthy node is an answer, not a node failure: no other node is tried.
    FakeVault.routes["/v1/cyberaudit/data/app"] = (403, {"errors": ["permission denied"]})
    nodes = f"{fake_vault['VAULT_ADDR']},http://127.0.0.1:{_closed_port()}"
    out = run({**fake_vault, "VAULT_ADDR": nodes}, {"env": {"APP_KEY": "{{kv:app#key}}"}}, "true")
    assert out.returncode == vault_env.EX_CONFIG
    assert "HTTP 403" in out.stderr and "no Vault node answered" not in out.stderr


def test_mixed_schemes_are_refused():
    with pytest.raises(vault_env.VaultEnvError):
        vault_env.VaultClient("https://a:8200,http://b:8200", None)
