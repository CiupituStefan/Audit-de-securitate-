"""Sprint 04 end-to-end: real executor process logic -> nginx mTLS gateway -> API.

* the API runs in a uvicorn thread (same test transaction, rolled back afterwards);
* nginx terminates mutual TLS with ``ssl_verify_client`` against the agent CA, using
  the production template ``infra/agent-gateway/nginx.conf``;
* the agent package (``apps/agent``) enrols through the CLI (local key + CSR), then its
  runner claims, verifies, executes and reports real checks;
* targets are local listeners on a dedicated address (10.99.0.10) and a local DNS
  server: no third-party infrastructure is contacted.

Skipped (with the reason) when nginx or the test address is not available.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import _DEV_PLACEHOLDER
from app.models import AuditEvent, TechnicalTask
from app.services.technical import pki
from tests.technical_helpers import cloud_token, ready_engagement, registration_token
from tests.test_audits import Engagement, eng, privileged  # noqa: F401

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "apps" / "agent"))

from cyberaudit_agent import cli as agent_cli  # noqa: E402
from cyberaudit_agent.client import AgentApi  # noqa: E402
from cyberaudit_agent.config import AgentState, Paths, RuntimeOptions  # noqa: E402
from cyberaudit_agent.runner import Runner  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "cyberaudit_agent_test_targets", REPO / "apps" / "agent" / "tests" / "targets.py"
)
assert _spec is not None and _spec.loader is not None
_targets = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _targets
_spec.loader.exec_module(_targets)
TARGET_IP: str = _targets.TARGET_IP
LocalDns = _targets.LocalDns
WebTarget = _targets.WebTarget
ensure_target_ip = _targets.ensure_target_ip
self_signed = _targets.self_signed

HOST = "portal.acme.example"
NGINX = shutil.which("nginx") or ("/usr/sbin/nginx" if os.path.exists("/usr/sbin/nginx") else None)
_reason = "nginx not installed" if NGINX is None else ensure_target_ip()
pytestmark = pytest.mark.skipif(_reason is not None, reason=_reason or "")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


@pytest.fixture
def gateway(app) -> Iterator[str]:  # type: ignore[no-untyped-def]
    api_port, gw_port = free_port(), free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)

    work = Path(tempfile.mkdtemp(prefix="ca-gw-"))
    (work / "tls").mkdir()
    (work / "secrets").mkdir()
    cert, key = self_signed(["localhost"], days=2)
    shutil.copy(cert, work / "tls" / "server.crt")
    shutil.copy(key, work / "tls" / "server.key")
    (work / "tls" / "agent-ca.crt").write_text(pki.ca_certificate_pem())
    (work / "secrets" / "gateway.conf").write_text(
        f'set $agent_gateway_secret "{_DEV_PLACEHOLDER}";\n'
    )
    conf = (REPO / "infra" / "agent-gateway" / "nginx.conf").read_text()
    conf = (
        conf.replace("/etc/nginx/tls/", f"{work}/tls/")
        .replace("/etc/nginx/secrets/", f"{work}/secrets/")
        .replace("server api:8000 resolve;", f"server 127.0.0.1:{api_port};")
        .replace("listen 8443 ssl;", f"listen 127.0.0.1:{gw_port} ssl;")
        .replace("/tmp/nginx-agent-gateway.pid", f"{work}/nginx.pid")  # noqa: S108
        .replace("access_log /dev/stdout;", f"access_log {work}/access.log;")
        .replace("error_log /dev/stderr warn;", f"error_log {work}/error.log warn;")
        .replace(
            "http {",
            "http {\n"
            + "".join(
                f"    {d}_temp_path {work}/{d};\n"
                for d in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
            ),
        )
    )
    (work / "nginx.conf").write_text(conf)
    assert NGINX is not None
    proc = subprocess.Popen(  # noqa: S603
        [
            NGINX,
            "-p",
            str(work),
            "-e",
            str(work / "startup.log"),
            "-c",
            str(work / "nginx.conf"),
            "-g",
            "daemon off;",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", gw_port), 0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"
    yield f"https://localhost:{gw_port}/api/v1/agent|{work}/tls/server.crt"
    proc.terminate()
    proc.wait(5)
    server.should_exit = True
    thread.join(5)


@pytest.fixture
def targets() -> Iterator[tuple[Any, Any]]:
    cert = self_signed([HOST], days=5)
    web = WebTarget(
        http_routes={"/": lambda h: (200, {"Server": "Apache/2.4.1"})},  # no HTTPS redirect
        https_routes={"/": lambda h: (200, {"Set-Cookie": "sid=VALUE-NOT-RECORDED; Path=/"})},
        cert=cert,
    ).start()
    dns = LocalDns({HOST: {"A": [TARGET_IP]}}).start()
    yield web, dns
    web.stop()
    dns.stop()


def enroll_agent(gw: str, token: str, mode: str) -> Runner:
    url, server_ca = gw.split("|")
    state_dir = tempfile.mkdtemp(prefix="ca-agent-")
    token_file = Path(state_dir) / "token"
    token_file.write_text(token)
    args = [
        "--state-dir",
        f"{state_dir}/s",
        "enroll",
        "--server",
        url,
        "--mode",
        mode,
        "--token-file",
        str(token_file),
        "--server-ca",
        server_ca,
    ]
    assert agent_cli.main(args) == 0
    token_file.unlink()
    paths = Paths(Path(f"{state_dir}/s"))
    assert oct(paths.key.stat().st_mode & 0o777) == "0o600"
    state = AgentState.load(paths.state_dir)
    # The gateway CA is copied into the state dir (the original may be a temporary mount).
    assert state.server_ca_file == str(paths.server_ca)
    assert paths.server_ca.read_bytes() == Path(server_ca).read_bytes()
    assert oct(paths.server_ca.stat().st_mode & 0o777) == "0o600"
    api = AgentApi(
        state.server_url,
        cert_file=str(paths.cert),
        key_file=str(paths.key),
        server_ca_file=state.server_ca_file,
    )
    return Runner(paths, state, api, RuntimeOptions())


def options_for(web: Any, dns: Any, cloud: bool) -> RuntimeOptions:
    return RuntimeOptions(
        environment="test",
        dns_servers=("127.0.0.1",),
        dns_port=dns.port,
        test_allow_cidrs=("10.99.0.0/24",) if cloud else (),
        test_port_map={80: web.http_port, 443: web.https_port},
    )


def test_cloud_scanner_end_to_end_through_mtls_gateway(
    eng: Engagement,
    privileged,
    monkeypatch,
    gateway: str,
    targets,
    db: Session,  # noqa: F811
) -> None:
    web, dns = targets
    ready = ready_engagement(
        eng,
        privileged,
        monkeypatch,
        public_test_cidr="10.99.0.0/24",
        network="10.99.0.0/24",
        asset_ip=TARGET_IP,
    )
    admin = privileged(None, None, platform_admin=True)
    runner = enroll_agent(gateway, cloud_token(admin, ["HTTP_SECURITY", "TLS_SECURITY"]), "cloud")
    runner.options = options_for(web, dns, cloud=True)
    assert runner.heartbeat()["status"] == "active"

    # Without a client certificate the gateway refuses everything but enrolment.
    url, server_ca = gateway.split("|")
    anonymous = AgentApi(url, server_ca_file=server_ca, retries=0)
    from cyberaudit_agent.client import ApiError

    with pytest.raises(ApiError) as exc:
        anonymous.post("/heartbeat", {})
    assert exc.value.status == 403

    for profile in ("HTTP_SECURITY", "TLS_SECURITY"):
        r = eng.lead.post(
            f"/audits/{ready.audit_id}/technical/tasks",
            json={
                "profile_key": profile,
                "location": "cloud",
                "asset_id": ready.asset["id"],
                "confirm": True,
            },
        )
        assert r.status_code == 201, r.text
    assert runner.run_once() == "completed"
    assert runner.run_once() == "completed"
    assert runner.run_once() == "idle"

    tasks = eng.lead.get(f"/audits/{ready.audit_id}/technical/tasks").json()
    assert {t["status"] for t in tasks} == {"COMPLETED"}
    evidence = eng.lead.get(f"/audits/{ready.audit_id}/technical/evidence").json()
    assert {e["check_type"] for e in evidence} == {
        "http.headers",
        "http.redirects",
        "tls.certificate",
        "tls.protocols",
    }
    assert all(e["outcome"] == "success" and e["source"] == "cloud" for e in evidence)
    for e in evidence:
        assert eng.lead.post(
            f"/audits/{ready.audit_id}/technical/evidence/{e['id']}/verify"
        ).json()["intact"]
    raw = eng.lead.get(
        f"/audits/{ready.audit_id}/technical/evidence/"
        f"{next(e['id'] for e in evidence if e['check_type'] == 'http.headers')}/raw"
    ).text
    assert "VALUE-NOT-RECORDED" not in raw
    rules = {
        f["rule_id"] for f in eng.lead.get(f"/audits/{ready.audit_id}/technical/findings").json()
    }
    assert {
        "tls.self_signed",
        "tls.cert_expiring",
        "http.missing_hsts",
        "http.missing_csp",
        "http.cookie_without_secure",
        "http.no_https_redirect",
    } <= rules
    # The target really was contacted at the validated address with the right Host.
    assert ("https", HOST, "/") in web.requests

    # Certificate renewal through the gateway: new local key, old certificate refused.
    old_api = runner.api
    old_serial = runner.paths.cert.read_bytes()
    runner.renew_certificate()
    assert runner.paths.cert.read_bytes() != old_serial
    assert oct(runner.paths.key.stat().st_mode & 0o777) == "0o600"
    assert not list(runner.paths.state_dir.glob("*.new"))
    assert runner.heartbeat()["status"] == "active"
    with pytest.raises(ApiError) as exc:
        old_api.post("/heartbeat", {})
    assert exc.value.status == 401

    # `cyberaudit-agent renew` run by an operator while the service runs: the running
    # process must reload the new identity instead of treating the 401 as a revocation.
    other = Runner(
        runner.paths, AgentState.load(runner.paths.state_dir), runner.api, RuntimeOptions()
    )
    other.renew_certificate()
    assert runner.loop(max_iterations=1) == "done"
    assert runner.heartbeat()["status"] == "active"


def test_local_agent_end_to_end_guard_and_stop(
    eng: Engagement,
    privileged,
    monkeypatch,
    gateway: str,
    targets,
    db: Session,  # noqa: F811
) -> None:
    web, dns = targets
    ready = ready_engagement(
        eng,
        privileged,
        monkeypatch,
        public_test_cidr=None,
        network="10.99.0.0/24",
        asset_ip=TARGET_IP,
    )
    token = registration_token(eng.client_admin, eng.client.id, ["HTTP_SECURITY", "TLS_SECURITY"])
    runner = enroll_agent(gateway, token, "local")
    runner.options = options_for(web, dns, cloud=False)
    runner.heartbeat()
    body: dict[str, Any] = {
        "location": "agent",
        "asset_id": ready.asset["id"],
        "agent_id": runner.state.agent_id,
        "confirm": True,
    }

    r = eng.lead.post(
        f"/audits/{ready.audit_id}/technical/tasks", json={**body, "profile_key": "TLS_SECURITY"}
    )
    assert r.status_code == 201, r.text
    assert runner.run_once() == "completed"
    ev = eng.lead.get(f"/audits/{ready.audit_id}/technical/evidence").json()
    assert {e["outcome"] for e in ev} == {"success"} and {e["source"] for e in ev} == {"agent"}

    # Stop between claim and start: the go/no-go refuses, nothing touches the target.
    r = eng.lead.post(
        f"/audits/{ready.audit_id}/technical/tasks", json={**body, "profile_key": "HTTP_SECURITY"}
    )
    task_id = r.json()["id"]
    before = len(web.requests)
    original_post = runner.api.post

    def post_and_stop(endpoint: str, payload: Any = None) -> Any:
        if endpoint.endswith("/start"):
            stop = eng.client_admin.post(
                f"/audits/{ready.audit_id}/technical/tasks/{task_id}/stop",
                json={"reason": "Client request"},
            )
            assert stop.status_code == 200, stop.text
        return original_post(endpoint, payload)

    runner.api.post = post_and_stop  # type: ignore[method-assign]
    assert runner.run_once() == "not_started"
    runner.api.post = original_post  # type: ignore[method-assign]
    assert len(web.requests) == before
    assert db.get(TechnicalTask, task_id).status == "STOPPED"  # type: ignore[union-attr]

    # Revocation: the gateway still accepts the (valid) certificate, the API refuses it.
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/agents/{runner.state.agent_id}/revoke",
        json={"reason": "Lost host"},
    )
    assert r.status_code == 200
    assert runner.loop(max_iterations=1) == "revoked"  # exits on 401, no retry loop
    reasons = {
        e.details.get("reason")
        for e in db.scalars(select(AuditEvent).where(AuditEvent.action == "agent.auth"))
    }
    assert "agent_revoked" in reasons


def test_local_agent_log_forwarding_through_mtls_gateway(
    eng: Engagement,  # noqa: F811
    gateway: str,
    db: Session,
) -> None:
    """Sprint 06.4 (R10): the real agent code forwards its own log through the mTLS
    gateway only after the organisation opted in, survives a lost connection without
    loss or duplicates, and stops (spool emptied) when the organisation opts out."""
    import logging

    from cyberaudit_agent.logship import LogSpool, SpoolHandler
    from sqlalchemy import func

    from app.models.technical import AgentLogReceipt

    token = registration_token(eng.client_admin, eng.client.id, ["HTTP_SECURITY"])
    runner = enroll_agent(gateway, token, "local")
    spool = LogSpool(runner.paths.log_spool, runner.state.agent_id)
    assert oct(runner.paths.log_spool.stat().st_mode & 0o777) == "0o600"
    runner.options = RuntimeOptions(log_forwarding=True)
    runner.spool = spool
    handler = SpoolHandler(spool)
    lg = logging.getLogger("cyberaudit.agent")
    lg.disabled = False  # disabled by alembic's fileConfig at session start (tests only)
    lg.addHandler(handler)
    agent_id = runner.state.agent_id

    def receipts() -> int:
        return int(
            db.scalar(
                select(func.count())
                .select_from(AgentLogReceipt)
                .where(AgentLogReceipt.agent_id == agent_id)
            )
            or 0
        )

    def consent(enabled: bool) -> None:
        r = eng.client_admin.client.put(
            f"/api/v1/organizations/{eng.client.id}/agent-log-centralization",
            json={"enabled": enabled, "reason": "client policy decision for the pilot"},
            headers=eng.client_admin.headers(),
        )
        assert r.status_code == 200, r.text

    try:
        runner.heartbeat()
        assert spool.active is False
        lg.warning("before consent: stays on this machine")
        assert spool.size() == 0 and runner.forward_logs() is None

        consent(True)
        runner.heartbeat()  # logs "log forwarding accepted by the platform"
        assert spool.active is True
        lg.info("task received")
        lg.error("platform unreachable: ConnectionError")
        assert spool.size() == 3
        assert runner.forward_logs() == "sent"
        assert spool.size() == 0 and receipts() == 3

        # Connection lost: events stay in the spool, then go once, without duplicates.
        good = runner.api
        dead = f"https://127.0.0.1:{free_port()}/api/v1/agent"
        runner.api = AgentApi(
            dead,
            cert_file=str(runner.paths.cert),
            key_file=str(runner.paths.key),
            server_ca_file=runner.state.server_ca_file,
            retries=0,
        )
        lg.info("event while offline")
        assert runner.forward_logs() == "retry"
        assert spool.size() == 1 and receipts() == 3
        runner.api = good
        assert runner.forward_logs() == "sent"
        assert spool.size() == 0 and receipts() == 4

        consent(False)
        runner.heartbeat()
        assert spool.active is False
        lg.info("after opt-out")
        assert spool.size() == 0
    finally:
        lg.removeHandler(handler)
