"""Sprint 05.2 — the local agent on a separate Linux virtual machine (opt-in).

Runs only when ``CA_TEST_VM_SSH`` is set. The platform side is real: the API (uvicorn,
in a thread, inside the test transaction) behind the production nginx mTLS gateway
template; the agent side is a separate VM reached over SSH, with its own kernel and
systemd as PID 1. The agent is installed with ``apps/agent/packaging/install.sh`` from a
wheel and talks to the gateway over the VM's network only.

Environment:

* ``CA_TEST_VM_SSH``        ``user@host:port`` of the VM (user with passwordless sudo)
* ``CA_TEST_VM_KEY``        SSH private key file
* ``CA_TEST_VM_PLATFORM``   address of this host as seen from the VM (QEMU user
                            networking: ``10.0.2.2``)
* ``CA_TEST_VM_GATEWAY_PORT`` local port of the gateway (default 18443)
* ``CA_TEST_VM_ASSET_IP``   the VM's own address (QEMU user networking: ``10.0.2.15``)
* ``CA_TEST_VM_WHEEL``      agent wheel to install
* ``CA_TEST_VM_MONITOR``    optional QEMU monitor socket (network cut test)
* ``CA_TEST_VM_PROXY`` / ``CA_TEST_VM_PROXY_CA``  optional HTTP proxy + CA for pip/apt
                            on the VM (package installation only; the agent never uses it)
* ``CA_TEST_VM_EVIDENCE``   JSON file the observations are written to

Nothing on the VM is scanned; the only operation run is ``inventory.packages`` on the
VM itself. The VM is a disposable test machine: the test installs python3-venv if
missing, plants a canary secret, temporarily makes the package database unreadable, and
uninstalls the agent at the end.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import _DEV_PLACEHOLDER
from app.db.session import get_db
from app.models import AuditEvent
from app.services.technical import agents as agent_svc
from app.services.technical import pki
from tests.technical_helpers import ready_engagement, registration_token
from tests.test_agent_e2e import NGINX, free_port
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_technical import create_task

REPO = Path(__file__).resolve().parents[3]
SSH = os.environ.get("CA_TEST_VM_SSH", "")
PROFILE = "SOFTWARE_INVENTORY_READONLY"
pytestmark = pytest.mark.skipif(
    not SSH or NGINX is None, reason="CA_TEST_VM_SSH not set (no VM) or nginx missing"
)

EVIDENCE: dict[str, Any] = {}
LOCK = threading.Lock()
# Staging directory inside the guest VM (not on the test host).
VM_PKG_DIR = "/var/tmp/ca-pkg"  # noqa: S108 (survives reboot; /tmp is tmpfs on Debian 13)


def note(key: str, value: Any) -> None:
    EVIDENCE[key] = value
    out = os.environ.get("CA_TEST_VM_EVIDENCE")
    if out:
        Path(out).write_text(json.dumps(EVIDENCE, indent=2, sort_keys=True, default=str))


# ---------------------------------------------------------------------------
# VM access
# ---------------------------------------------------------------------------


def _ssh_base() -> list[str]:
    user_host, _, port = SSH.rpartition(":")
    return [
        "-i",
        os.environ["CA_TEST_VM_KEY"],
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-p" if port else "",
        port,
        user_host,
    ]


def vm(cmd: str, *, check: bool = True, timeout: int = 900) -> str:
    base = [a for a in _ssh_base() if a]
    proc = subprocess.run(  # noqa: S603
        # ssh from PATH: the harness targets a developer machine, not production.
        ["ssh", *base, cmd],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise AssertionError(f"VM command failed ({proc.returncode}): {cmd}\n{proc.stderr}")
    return proc.stdout.strip()


def vm_put(local: Path, remote: str) -> None:
    user_host, _, port = SSH.rpartition(":")
    args = [
        "scp",
        "-q",
        "-i",
        os.environ["CA_TEST_VM_KEY"],
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-P",
        port or "22",
        str(local),
        f"{user_host}:{remote}",
    ]
    subprocess.run(args, check=True, timeout=300)  # noqa: S603


def wait_ssh(timeout: int = 900) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if vm("echo up", check=False, timeout=30) == "up":
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(5)
    raise AssertionError("VM did not come back")


def monitor(command: str) -> None:
    path = os.environ.get("CA_TEST_VM_MONITOR")
    assert path, "CA_TEST_VM_MONITOR not set"
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)
        s.settimeout(5)
        time.sleep(0.3)
        s.recv(4096)
        s.sendall(command.encode() + b"\n")
        time.sleep(0.5)
        s.recv(4096)


def unit_state() -> dict[str, str]:
    out = vm(
        "systemctl show cyberaudit-agent -p ActiveState,SubState,ExecMainStatus,NRestarts,"
        "MainPID --no-pager",
        check=False,
    )
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def wait_for(what: str, fn: Callable[[], Any], timeout: float, every: float = 3) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(every)
    raise AssertionError(f"timed out waiting for {what}; last={last!r}")


# ---------------------------------------------------------------------------
# Platform: API thread + nginx mTLS gateway reachable from the VM
# ---------------------------------------------------------------------------


def _server_cert(work: Path, ip: str) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vm-validation-gateway")])
    now = datetime.now(UTC)
    from ipaddress import ip_address

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ip_address(ip)), x509.DNSName("localhost")]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    (work / "tls" / "server.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (work / "tls" / "server.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return work / "tls" / "server.crt"


@pytest.fixture
def platform(app, db: Session) -> Iterator[tuple[str, Path]]:  # type: ignore[no-untyped-def]
    # The agent on the VM and the test itself both reach the API; they share the test
    # transaction's session, so requests are serialised.
    def locked_db() -> Iterator[Session]:
        with LOCK:
            yield db

    app.dependency_overrides[get_db] = locked_db
    api_port = free_port()
    gw_port = int(os.environ.get("CA_TEST_VM_GATEWAY_PORT", "18443"))
    # Unhandled API errors (500) are written next to the evidence file, with the trace.
    err_log = Path(os.environ.get("CA_TEST_VM_EVIDENCE", "vm-evidence.json")).with_suffix(
        ".api-errors.log"
    )
    handler = logging.FileHandler(err_log, mode="w")
    handler.setLevel(logging.ERROR)
    handler.setFormatter(logging.Formatter("%(asctime)s %(name)s %(levelname)s %(message)s"))
    for name in ("cyberaudit", "uvicorn.error"):
        logging.getLogger(name).addHandler(handler)
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="error", log_config=None)
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    work = Path(tempfile.mkdtemp(prefix="ca-vm-gw-"))
    # nginx workers do not run as root: they must traverse the prefix to buffer large
    # request bodies (an inventory result) in client_body/ (tls/ and secrets/ stay 0700).
    work.chmod(0o711)
    (work / "tls").mkdir(mode=0o700)
    (work / "secrets").mkdir(mode=0o700)
    platform_ip = os.environ.get("CA_TEST_VM_PLATFORM", "10.0.2.2")
    server_crt = _server_cert(work, platform_ip)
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
        [NGINX, "-p", str(work), "-c", str(work / "nginx.conf"), "-g", "daemon off;"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", gw_port), 0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    note("gateway_access_log", str(work / "access.log"))
    yield f"https://{platform_ip}:{gw_port}/api/v1/agent", server_crt
    proc.terminate()
    proc.wait(5)
    server.should_exit = True
    thread.join(5)


# ---------------------------------------------------------------------------
# The validation
# ---------------------------------------------------------------------------


def locked(fn: Callable[[], Any]) -> Any:
    """Direct use of the shared session from the test thread, while the agent may be calling
    the API. Never wrap API calls (TestClient) in it: the get_db override takes the same
    lock in the request thread."""
    with LOCK:
        return fn()


def installed_packages_on_vm(manager: str) -> set[tuple[str, str, str]]:
    if manager == "dpkg":
        out = vm(
            "dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${Architecture}\\n'"
        )
        rows = [line.split("\t") for line in out.splitlines()]
        return {(r[1], r[2], r[3]) for r in rows if r[0].startswith("ii")}
    out = vm("rpm -qa --qf '%{NAME}\\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\\t%{ARCH}\\n'")
    # gpg-pubkey entries are imported signing keys, not software: the agent skips them by
    # design (inventory_ops.py). They are left out here and recorded in the evidence.
    # An explicit epoch 0 is the same version as no epoch for rpm (rpmvercmp); the agent
    # reports both as "no epoch", so "0:" is dropped on this side too.
    rows = [line.split("\t") for line in out.splitlines() if not line.startswith("gpg-pubkey\t")]
    return {(r[0], r[1].removeprefix("0:"), r[2]) for r in rows}


def rpm_signing_keys_on_vm(manager: str) -> list[str]:
    if manager != "rpm":
        return []
    return vm("rpm -qa gpg-pubkey || true").split()


def full_version(s: dict[str, Any]) -> str:
    # The platform keeps the rpm epoch in the evidence, not in the version column; the
    # comparison uses the full epoch:version-release, as rpm prints it.
    epoch = (s.get("evidence") or {}).get("package", {}).get("epoch")
    return f"{epoch}:{s['version']}" if epoch else s["version"]


def test_agent_on_independent_vm(
    eng: Engagement,
    privileged: Any,
    monkeypatch: pytest.MonkeyPatch,
    platform: tuple[str, Path],
    db: Session,  # noqa: F811
    request: pytest.FixtureRequest,
) -> None:
    server_url, server_crt = platform
    started = time.monotonic()
    # The asset must lie inside the approved scope: the engagement proves control of
    # acme.example, so the VM is named <short name>.acme.example for the test (restored at
    # the end). The agent refuses inventory unless the asset is its own host name.
    # Leftovers of an interrupted earlier run would distort the checks: remove them first.
    vm(
        "if [ -f /var/tmp/ca-pkg/packaging/uninstall.sh ]; "
        "then sudo bash /var/tmp/ca-pkg/packaging/uninstall.sh >/dev/null 2>&1; fi; "
        "sudo rm -f /etc/cyberaudit-canary.conf; sudo sed -i '/^CANARY_TOKEN=/d' /etc/environment; "
        "sudo rm -rf /var/tmp/ca-pkg"
    )
    original_hostname = vm("hostname")
    hostname = f"{original_hostname.split('.')[0]}.acme.example"
    vm(
        f"sudo hostnamectl set-hostname {hostname} && "
        f"(grep -q ' {hostname}$' /etc/hosts || "
        f"echo '127.0.1.1 {hostname}' | sudo tee -a /etc/hosts >/dev/null)"
    )

    def restore_vm() -> None:
        # Runs even when an assertion fails: the VM must not keep the test host name or
        # the canary secret.
        vm(
            "sudo rm -f /etc/cyberaudit-canary.conf; "
            "sudo sed -i '/^CANARY_TOKEN=/d' /etc/environment; "
            f"sudo sed -i '/ {hostname}$/d' /etc/hosts; "
            f"sudo hostnamectl set-hostname {original_hostname}",
            check=False,
        )

    request.addfinalizer(restore_vm)
    os_release = vm("cat /etc/os-release")
    manager = "dpkg" if vm("command -v dpkg-query || true") else "rpm"
    note(
        "vm",
        {
            "hostname": hostname,
            "original_hostname": original_hostname,
            "os_release": dict(
                line.split("=", 1) for line in os_release.splitlines() if "=" in line
            ),
            "kernel": vm("uname -r"),
            "systemd": vm("systemctl --version | head -1"),
            "python": vm("python3 --version"),
            "virtualization": vm("systemd-detect-virt || true"),
            "pid1": vm("ps -o comm= -p 1"),
            "package_manager": manager,
        },
    )

    # --- engagement, consent, registration token (client administrator) --------------
    asset_ip = os.environ.get("CA_TEST_VM_ASSET_IP", "10.0.2.15")
    network = asset_ip.rsplit(".", 1)[0] + ".0/24"
    ready = ready_engagement(
        eng,
        privileged,
        monkeypatch,
        public_test_cidr=None,
        network=network,
        asset_ip=asset_ip,
        asset_type="server",
    )
    r = eng.client_admin.patch(
        f"/organizations/{eng.client.id}/assets/{ready.asset['id']}",
        json={"hostname": hostname},
    )
    assert r.status_code == 200, r.text
    r = eng.client_admin.post(
        f"/audits/{ready.audit_id}/technical/consents", json={"profile_key": PROFILE}
    )
    assert r.status_code == 201, r.text
    token = registration_token(eng.client_admin, eng.client.id, [PROFILE])

    # --- installation with the packaged installer ------------------------------------
    proxy = os.environ.get("CA_TEST_VM_PROXY", "")
    proxy_env = ""
    if proxy:
        ca = os.environ.get("CA_TEST_VM_PROXY_CA")
        if ca:
            vm_put(Path(ca), "/tmp/proxy-ca.crt")  # noqa: S108
        platform_ip = os.environ.get("CA_TEST_VM_PLATFORM", "10.0.2.2")
        proxy_env = (
            f"HTTPS_PROXY={proxy} HTTP_PROXY={proxy} NO_PROXY={platform_ip} "
            "PIP_CERT=/tmp/proxy-ca.crt REQUESTS_CA_BUNDLE=/tmp/proxy-ca.crt "
        )
    if manager == "dpkg" and not vm(
        "dpkg -l python3-venv 2>/dev/null | grep -q '^ii' && echo y || true"
    ):
        apt_proxy = (
            f"-o Acquire::https::Proxy={proxy} -o Acquire::http::Proxy={proxy} " if proxy else ""
        )
        cert = "-o Acquire::https::CaInfo=/tmp/proxy-ca.crt " if proxy else ""
        vm(
            f"sudo apt-get {apt_proxy}{cert}-qq update && "
            f"sudo apt-get {apt_proxy}{cert}-y -qq install python3-venv"
        )
    wheel = Path(os.environ["CA_TEST_VM_WHEEL"])
    pkg = VM_PKG_DIR
    vm("rm -rf /var/tmp/ca-pkg && mkdir -p /var/tmp/ca-pkg/packaging/systemd")
    for rel in ("install.sh", "uninstall.sh", "systemd/cyberaudit-agent.service"):
        vm_put(REPO / "apps" / "agent" / "packaging" / rel, f"{pkg}/packaging/{rel}")
    vm_put(wheel, f"{pkg}/{wheel.name}")
    vm_put(server_crt, f"{pkg}/gateway-ca.pem")
    tok = Path(tempfile.mkdtemp()) / "token"
    tok.write_text(token)
    vm_put(tok, f"{pkg}/token")
    vm("chmod 600 /var/tmp/ca-pkg/token")
    # Canary: secrets that must never reach the platform.
    canary = f"CANARY-{secrets.token_hex(8)}"
    vm(
        f"echo 'password={canary}' | sudo tee /etc/cyberaudit-canary.conf >/dev/null && "
        f"echo 'CANARY_TOKEN={canary}' | sudo tee -a /etc/environment >/dev/null"
    )
    t0 = time.monotonic()
    install_out = vm(
        f"sudo {proxy_env}bash /var/tmp/ca-pkg/packaging/install.sh --server {server_url} "
        f"--token-file /var/tmp/ca-pkg/token --server-ca /var/tmp/ca-pkg/gateway-ca.pem "
        f"--wheel /var/tmp/ca-pkg/{wheel.name} 2>&1; sudo rm -f /var/tmp/ca-pkg/token",
        timeout=1800,
    )
    note("install", {"seconds": round(time.monotonic() - t0), "output_tail": install_out[-600:]})
    assert "Agent installed and running" in install_out
    state = unit_state()
    assert state["ActiveState"] == "active", state
    perms = vm(
        "sudo stat -c '%a %U:%G %n' /var/lib/cyberaudit-agent /var/lib/cyberaudit-agent/agent.key "
        "/var/lib/cyberaudit-agent/agent.crt /var/lib/cyberaudit-agent/gateway-ca.pem "
        "/etc/cyberaudit-agent /etc/cyberaudit-agent/agent.env"
    )
    note("file_permissions", perms.splitlines())
    lines = {p.split()[2]: p.split()[:2] for p in perms.splitlines()}
    assert lines["/var/lib/cyberaudit-agent"] == ["700", "cyberaudit-agent:cyberaudit-agent"]
    assert lines["/var/lib/cyberaudit-agent/agent.key"][0] == "600"
    assert lines["/etc/cyberaudit-agent"] == ["750", "root:cyberaudit-agent"]
    user = vm("getent passwd cyberaudit-agent")
    assert user.endswith("/usr/sbin/nologin")
    # ps truncates long user names ("cyberau+"): read the owner of the main process.
    main_pid = vm("systemctl show -p MainPID --value cyberaudit-agent")
    proc_user = vm(f"stat -c '%U %u' /proc/{main_pid} && tr '\\0' ' ' < /proc/{main_pid}/cmdline")
    note("process", proc_user)
    assert proc_user.split()[0] == "cyberaudit-agent" and proc_user.split()[1] != "0"
    note("systemd_security", vm("systemd-analyze security cyberaudit-agent --no-pager | tail -1"))
    # A non-root user other than the agent cannot read the key.
    assert "Permission denied" in vm("cat /var/lib/cyberaudit-agent/agent.key 2>&1 || true")

    # --- heartbeat over mTLS ----------------------------------------------------------
    def agent_row() -> dict[str, Any]:
        rows = eng.client_admin.get(f"/organizations/{eng.client.id}/agents").json()
        return rows[0] if rows else {}

    first = wait_for("first heartbeat", lambda: agent_row().get("last_heartbeat_at"), 240)
    agent = agent_row()
    note(
        "heartbeat",
        {
            "agent_id": agent["id"],
            "hostname": agent["hostname"],
            "os_info": agent["os_info"],
            "first": first,
            "last_seen_ip": agent["last_seen_ip"],
            "cert_not_after": agent["cert_not_after"],
        },
    )
    assert agent["online"] and agent["status"] == "active"

    # --- inventory.packages vs the VM's own package database --------------------------
    def run_inventory(label: str) -> dict[str, Any]:
        t = create_task(
            eng.lead,
            ready.audit_id,
            profile_key=PROFILE,
            location="agent",
            asset_id=ready.asset["id"],
            agent_id=agent["id"],
        )
        assert t.status_code == 201, t.text
        tid = t.json()["id"]
        t1 = time.monotonic()

        def done() -> dict[str, Any] | None:
            row: dict[str, Any] = eng.lead.get(
                f"/audits/{ready.audit_id}/technical/tasks/{tid}"
            ).json()
            return row if row["status"] in ("COMPLETED", "FAILED", "STOPPED", "CANCELLED") else None

        row: dict[str, Any] = wait_for(f"inventory task {label}", done, 600)
        row["seconds_to_finish"] = round(time.monotonic() - t1)
        return row

    task = run_inventory("complete")
    assert task["status"] == "COMPLETED", task
    colls = eng.lead.get(f"/audits/{ready.audit_id}/technical/inventory-collections").json()
    c = colls[0]
    sw = eng.client_admin.get(
        f"/organizations/{eng.client.id}/assets/{ready.asset['id']}/software"
    ).json()
    collected = {
        (s["product"], full_version(s), s["architecture"])
        for s in sw
        if s["source"] == "agent_collected" and s["retired_at"] is None
    }
    local = installed_packages_on_vm(manager)
    note(
        "inventory_complete",
        {
            "task_seconds": task["seconds_to_finish"],
            "collection_status": c["status"],
            "sources": c["sources"],
            "total_packages": c["total_packages"],
            "batches": [c["batches_received"], c["batches_expected"]],
            "sha256": c["sha256"],
            "os_release": c["os_release"],
            "local_package_count": len(local),
            "local_excluded_signing_keys": rpm_signing_keys_on_vm(manager),
            "collected_rows": len(collected),
            "missing_from_agent": sorted(local - collected)[:20],
            "extra_in_agent": sorted(collected - local)[:20],
        },
    )
    assert c["status"] == "complete"
    assert collected == local
    assert c["total_packages"] == len(local)
    # Raw evidence: whitelisted fields only, no canary, no secrets.
    ev = eng.lead.get(f"/audits/{ready.audit_id}/technical/evidence").json()
    inv_ev = [e for e in ev if e["check_type"] == "inventory.packages"]

    def raw_text(evidence_id: str) -> str:
        url = f"/audits/{ready.audit_id}/technical/evidence/{evidence_id}/raw"
        return str(eng.lead.get(url).text)

    raws = [raw_text(e["id"]) for e in inv_ev]
    blob = "\n".join(raws)
    assert canary not in blob
    for marker in ("PRIVATE KEY", "password=", "CANARY_TOKEN", "/etc/shadow", "BEGIN CERTIFICATE"):
        assert marker not in blob, marker
    keys: set[str] = set()
    for raw in raws:
        data = json.loads(raw)
        payload = data.get("raw", data)
        for p in payload.get("packages", []):
            keys |= set(p)
    note("raw_package_fields", sorted(keys))
    assert keys <= {
        "manager",
        "name",
        "version",
        "epoch",
        "upstream_version",
        "release",
        "arch",
        "source_package",
        "distributor",
    }

    # --- unreadable source -> partial/unknown, nothing retired ------------------------
    db_path = "/var/lib/dpkg/status" if manager == "dpkg" else "/var/lib/rpm"
    vm(f"sudo chmod 0700 {db_path}" if manager == "rpm" else f"sudo chmod 0600 {db_path}")
    try:
        task2 = run_inventory("unreadable")
    finally:
        vm(f"sudo chmod 0755 {db_path}" if manager == "rpm" else f"sudo chmod 0644 {db_path}")
    colls = eng.lead.get(f"/audits/{ready.audit_id}/technical/inventory-collections").json()
    c2 = colls[0]
    note(
        "inventory_unreadable",
        {
            "task_status": task2["status"],
            "collection_status": c2["status"],
            "sources": c2["sources"],
            "errors": c2["error_codes"],
            "retired": c2["retired_count"],
        },
    )
    assert c2["status"] in ("partial", "unknown")
    assert c2["retired_count"] == 0
    assert any(s.get("status") in ("unreadable", "unavailable") for s in c2["sources"])

    # --- stop / start / restart -------------------------------------------------------
    vm("sudo systemctl stop cyberaudit-agent")
    assert unit_state()["ActiveState"] == "inactive"
    vm("sudo systemctl start cyberaudit-agent")
    assert unit_state()["ActiveState"] == "active"
    vm("sudo systemctl restart cyberaudit-agent")
    st = unit_state()
    note("restart", st)
    assert st["ActiveState"] == "active"

    # --- network interruption ---------------------------------------------------------
    if os.environ.get("CA_TEST_VM_MONITOR"):
        before = agent_row()["last_heartbeat_at"]
        restarts = unit_state()["NRestarts"]
        monitor("set_link n0 off")
        cut_at = datetime.now(UTC)
        time.sleep(150)
        offline_rows = locked(
            lambda: agent_svc.report_offline(db, now=datetime.now(UTC) + timedelta(seconds=1))
        )
        offline_view = agent_row()
        # Reference = the last heartbeat seen while the link is down (a heartbeat may still
        # get through in the instant the link goes down).
        before = offline_view["last_heartbeat_at"]
        monitor("set_link n0 on")
        back = wait_for(
            "heartbeat after reconnection",
            lambda: (agent_row().get("last_heartbeat_at") or "") > (before or ""),
            300,
        )
        agent_events = locked(
            lambda: [
                {"action": e.action, "at": e.occurred_at.isoformat(), "details": e.details}
                for e in db.scalars(
                    select(AuditEvent)
                    .where(AuditEvent.target_id == agent["id"])
                    .order_by(AuditEvent.id)
                )
                if e.action.startswith("agent.")
            ]
        )
        events = [e["action"] for e in agent_events if e["at"] >= cut_at.isoformat()]
        heartbeat_after = agent_row().get("last_heartbeat_at")
        st = unit_state()
        journal = vm(
            "sudo journalctl -u cyberaudit-agent --since '-10min' --no-pager -o cat | tail -n 15"
        )
        note(
            "network_cut",
            {
                "cut_seconds": 150,
                "online_during_cut": offline_view["online"],
                "offline_reported": offline_rows,
                "reconnected": bool(back),
                "events": events,
                "agent_events": agent_events,
                "heartbeat_before_cut": before,
                "heartbeat_after_reconnect": heartbeat_after,
                "unit_after": st,
                "restarts_before": restarts,
                "journal_tail": journal.splitlines(),
            },
        )
        assert offline_view["online"] is False
        assert st["ActiveState"] == "active" and st["NRestarts"] == restarts
        assert "agent.offline" in events and "agent.online" in events

    # --- reboot -----------------------------------------------------------------------
    hb = agent_row()["last_heartbeat_at"]
    vm("sudo systemctl reboot", check=False, timeout=30)
    time.sleep(20)
    wait_ssh()
    st = unit_state()
    resumed = wait_for(
        "heartbeat after reboot", lambda: (agent_row().get("last_heartbeat_at") or "") > hb, 400
    )
    note("reboot", {"unit_after_boot": st, "heartbeat_resumed": bool(resumed)})
    assert st["ActiveState"] == "active"

    # --- revocation -------------------------------------------------------------------
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/agents/{agent['id']}/revoke",
        json={"reason": "VM validation: revocation test"},
    )
    assert r.status_code == 200, r.text
    st = wait_for(
        "agent exit after revocation",
        lambda: (s := unit_state())["ActiveState"] in ("failed", "inactive") and s,
        180,
    )
    time.sleep(45)  # longer than RestartSec: it must not have been restarted
    st_later = unit_state()
    journal = vm("sudo journalctl -u cyberaudit-agent -n 8 --no-pager -o cat")
    note("revocation", {"unit": st, "unit_45s_later": st_later, "journal": journal.splitlines()})
    assert st["ExecMainStatus"] == "3"
    assert st_later["ActiveState"] in ("failed", "inactive")
    assert st_later["NRestarts"] == st["NRestarts"]

    # --- uninstall --------------------------------------------------------------------
    out = vm("sudo bash /var/tmp/ca-pkg/packaging/uninstall.sh 2>&1")
    left = vm(
        "ls -d /opt/cyberaudit-agent /var/lib/cyberaudit-agent /etc/cyberaudit-agent "
        "/etc/systemd/system/cyberaudit-agent.service 2>/dev/null || true; "
        "getent passwd cyberaudit-agent || true"
    )
    vm(
        "sudo rm -f /etc/cyberaudit-canary.conf && "
        "sudo sed -i '/^CANARY_TOKEN=/d' /etc/environment && rm -rf /var/tmp/ca-pkg && "
        f"sudo sed -i '/ {hostname}$/d' /etc/hosts && "
        f"sudo hostnamectl set-hostname {original_hostname}"
    )
    note("uninstall", {"output": out.splitlines()[-1:], "left_behind": left.splitlines()})
    assert left == ""
    note("total_seconds", round(time.monotonic() - started))
