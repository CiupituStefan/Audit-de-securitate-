"""Sprint 05.1 — read-only software inventory (``inventory.packages``).

Real sources where the environment has them: the host's own dpkg database (the CI
runner and the dev container are Debian/Ubuntu) and a real rpm database built in a
temporary root with ``rpmbuild``/``rpm`` (skipped when rpm is not installed; CI installs
it). dpkg/apk fixture files are hand-written in the documented formats to exercise the
edge cases (removed packages, maintainer e-mails, truncation). The only stand-in is a
fake ``rpm`` script that never answers, used to test the timeout / stop path: a real
rpm cannot be made to hang deterministically.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from cyberaudit_agent import runner as runner_mod
from cyberaudit_agent.config import AgentState, ConfigError, Paths, RuntimeOptions
from cyberaudit_agent.envelope import NonceStore, TaskRejected, verify
from cyberaudit_agent.netguard import Guard, NetworkPolicy, Resolver
from cyberaudit_agent.operations import REGISTRY, inventory_ops
from cyberaudit_agent.operations.base import (
    FAILED,
    INCOMPLETE,
    SUCCESS,
    UNAVAILABLE,
    Cancelled,
    CancelToken,
    OpContext,
    Watchdog,
)
from tests.test_cancellation import Platform
from tests.test_envelope import payload, sign, state

HOST = "srv01.acme.example"
REAL_LOCAL_ADDRESSES = inventory_ops.local_addresses  # before the autouse patch

DPKG_STATUS = """\
Package: apache2
Status: install ok installed
Priority: optional
Section: httpd
Installed-Size: 465
Maintainer: Debian Apache Maintainers <debian-apache@lists.debian.org>
Architecture: amd64
Version: 2.4.62-1~deb12u2
Description: Apache HTTP Server
 The Apache HTTP Server Project's goal is to build a secure, efficient and
 extensible HTTP server as standards-compliant open source software.

Package: libssl3
Status: install ok installed
Maintainer: Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>
Architecture: amd64
Source: openssl
Version: 3.0.15-1~deb12u1
Description: Secure Sockets Layer toolkit - shared libraries

Package: oldtool
Status: deinstall ok config-files
Maintainer: Someone <someone@example.org>
Architecture: amd64
Version: 1.0-1
Description: removed, only its configuration files remain

Package: halfway
Status: install reinstreq half-installed
Architecture: all
Version: 0.1-1
Description: not fully installed

Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.15-1~deb12u1
Conffiles:
 /etc/ssl/openssl.cnf 1234567890abcdef
Description: Secure Sockets Layer toolkit - cryptographic utility
"""

APK_INSTALLED = """\
C:Q1abc=
P:musl
V:1.2.5-r0
A:x86_64
m:Natanael Copa <ncopa@alpinelinux.org>
o:musl

C:Q1def=
P:openssl
V:3.3.2-r1
A:x86_64
o:openssl
m:Ariadne Conill <ariadne@dereferenced.org>

"""

OS_RELEASE = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\nHOME_URL="https://www.debian.org/"\n'


def make_root(tmp_path: Path, *, dpkg: str | None = None, apk: str | None = None) -> Path:
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/os-release").write_text(OS_RELEASE)
    if dpkg is not None:
        (root / "var/lib/dpkg").mkdir(parents=True)
        (root / "var/lib/dpkg/status").write_text(dpkg)
    if apk is not None:
        (root / "lib/apk/db").mkdir(parents=True)
        (root / "lib/apk/db/installed").write_text(apk)
    return root


def ctx_for(root: Path | None, **limits: Any) -> OpContext:
    options = RuntimeOptions(environment="test", inventory_root=str(root) if root else None)
    lim = {"timeout_seconds": 300, "per_check_timeout_seconds": 60, "max_items": 20000}
    lim.update(limits)
    policy = NetworkPolicy.build("local", allowed=[], excluded=[])
    resolver = Resolver((), 53)
    return OpContext(
        guard=Guard(policy, resolver),
        resolver=resolver,
        limits=lim,
        options=options,
        deadline=time.monotonic() + int(lim["timeout_seconds"]),
    )


@pytest.fixture(autouse=True)
def this_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fixture target is "this host" (name check tested separately below)."""
    monkeypatch.setattr(inventory_ops, "local_names", lambda: {HOST})
    monkeypatch.setattr(inventory_ops, "local_addresses", lambda: {"10.20.0.5"})


def all_packages(results: list[Any]) -> list[dict[str, Any]]:
    return [p for r in results for p in r.raw["packages"]]


# --------------------------------------------------------------------------- dpkg


def test_dpkg_reports_only_installed_packages_without_personal_data(tmp_path: Path) -> None:
    results = inventory_ops.packages(ctx_for(make_root(tmp_path, dpkg=DPKG_STATUS)), HOST)
    assert len(results) == 1 and results[0].outcome == SUCCESS
    pkgs = {p["name"]: p for p in all_packages(results)}
    assert set(pkgs) == {"apache2", "libssl3", "openssl"}  # removed / half-installed absent
    assert pkgs["apache2"] == {
        "manager": "dpkg",
        "name": "apache2",
        "version": "2.4.62-1~deb12u2",
        "arch": "amd64",
        "source_package": None,
        "distributor": "debian",
    }
    assert pkgs["libssl3"]["source_package"] == "openssl"
    blob = json.dumps(results[0].raw)
    for secret in ("@", "Maintainer", "openssl.cnf", "Description", "Apache HTTP Server"):
        assert secret not in blob
    col = results[0].raw["collection"]
    assert col["status"] == "complete" and col["total_packages"] == 3
    assert col["host"]["os_release"] == {
        "PRETTY_NAME": "Debian GNU/Linux 12 (bookworm)",
        "ID": "debian",
        "VERSION_ID": "12",
    }
    assert col["sources"] == [
        {"manager": "dpkg", "status": "ok", "count": 3, "error": None, "tool_version": None}
    ]


@pytest.mark.skipif(not Path("/var/lib/dpkg/status").exists(), reason="host has no dpkg")
def test_real_host_dpkg_database_matches_dpkg_query() -> None:
    """The real database of the machine running the tests, compared with dpkg itself."""
    results = inventory_ops.packages(ctx_for(None), HOST)
    names = {(p["name"], p["arch"]) for p in all_packages(results)}
    out = subprocess.run(
        ["dpkg-query", "-W", "-f", "${db:Status-Abbrev}|${Package}|${Architecture}\n"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    expected = {
        (line.split("|")[1], line.split("|")[2])
        for line in out.splitlines()
        if line.startswith("ii")
    }
    assert names == expected and len(names) > 10
    assert all(r.outcome in (SUCCESS, INCOMPLETE) for r in results)


def test_empty_inventory_is_complete_not_unknown(tmp_path: Path) -> None:
    results = inventory_ops.packages(ctx_for(make_root(tmp_path, dpkg="")), HOST)
    assert len(results) == 1 and results[0].outcome == SUCCESS
    assert results[0].raw["packages"] == []
    assert results[0].raw["collection"]["status"] == "complete"


def test_no_package_manager_is_unknown(tmp_path: Path) -> None:
    results = inventory_ops.packages(ctx_for(make_root(tmp_path)), HOST)
    assert len(results) == 1 and results[0].outcome == UNAVAILABLE
    assert results[0].error_code == "no_package_manager"
    assert results[0].raw["collection"]["status"] == "unknown"


def test_unreadable_source_is_partial(tmp_path: Path) -> None:
    root = make_root(tmp_path, dpkg=DPKG_STATUS)
    status = root / "var/lib/dpkg/status"
    status.unlink()
    status.mkdir()  # exists but cannot be read as a file
    results = inventory_ops.packages(ctx_for(root), HOST)
    assert results[0].outcome == INCOMPLETE
    assert results[0].raw["collection"]["sources"][0]["status"] == "unreadable"


def test_package_limit_and_batches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stanzas = "".join(
        f"Package: p{i}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.{i}\n\n"
        for i in range(12)
    )
    monkeypatch.setattr(inventory_ops, "BATCH_SIZE", 4)
    full = inventory_ops.packages(ctx_for(make_root(tmp_path, dpkg=stanzas)), HOST)
    assert [len(r.raw["packages"]) for r in full] == [4, 4, 4]
    assert [r.raw["collection"]["batch"] for r in full] == [1, 2, 3]
    assert len({r.raw["collection"]["collection_id"] for r in full}) == 1
    assert all(r.outcome == SUCCESS for r in full)
    capped = inventory_ops.packages(
        ctx_for(make_root(tmp_path / "b", dpkg=stanzas), max_items=5), HOST
    )
    assert len(all_packages(capped)) == 5
    assert all(r.outcome == INCOMPLETE for r in capped)
    assert capped[0].raw["collection"]["truncated"] is True
    assert capped[0].raw["collection"]["sources"][0]["error"] == "package_limit"


def test_source_size_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(inventory_ops, "MAX_SOURCE_BYTES", 200)
    results = inventory_ops.packages(ctx_for(make_root(tmp_path, dpkg=DPKG_STATUS)), HOST)
    assert results[0].outcome == INCOMPLETE
    assert results[0].raw["collection"]["sources"][0]["error"] == "source_too_large"


def test_signed_limit_cannot_raise_the_hard_cap() -> None:
    ctx = ctx_for(None, max_items=10_000_000)
    assert inventory_ops.ctx_limit(ctx) == inventory_ops.MAX_PACKAGES


# --------------------------------------------------------------------------- apk / rpm


def test_apk_database(tmp_path: Path) -> None:
    results = inventory_ops.packages(ctx_for(make_root(tmp_path, apk=APK_INSTALLED)), HOST)
    pkgs = all_packages(results)
    assert [(p["name"], p["version"], p["arch"], p["manager"]) for p in pkgs] == [
        ("musl", "1.2.5-r0", "x86_64", "apk"),
        ("openssl", "3.3.2-r1", "x86_64", "apk"),
    ]
    assert "@" not in json.dumps(results[0].raw)


def _run(cmd: list[str]) -> None:
    """Run a fixture-building command; on failure show its output (not only the code)."""
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"{cmd[0]} exit {proc.returncode}: {proc.stdout}{proc.stderr}"


def _real_rpm_root(tmp_path: Path) -> Path:
    top = tmp_path / "rpmbuild"
    (top / "SPECS").mkdir(parents=True)
    (top / "SPECS/fixture.spec").write_text(
        "Name: cyberaudit-fixture\nVersion: 2.4.49\nRelease: 3.el9\nEpoch: 1\n"
        "Summary: fixture\nLicense: MIT\nVendor: Example Vendor\nPackager: P <p@example.org>\n"
        "BuildArch: noarch\n%description\nfixture\n%files\n"
    )
    _run(["rpmbuild", "-bb", "--define", f"_topdir {top}", str(top / "SPECS/fixture.spec")])
    root = make_root(tmp_path)
    rpm = next((top / "RPMS/noarch").glob("*.rpm"))
    # The fixture database is written with an absolute --dbpath and no --root: with
    # --root, "rpm -i" calls chroot(), which needs root privileges (CI runs unprivileged).
    base = ["rpm", "--dbpath", str(root / "var/lib/rpm")]
    (root / "var/lib/rpm").mkdir(parents=True)
    _run([*base, "--initdb"])
    _run([*base, "-i", "--nodeps", "--justdb", "--noscripts", str(rpm)])
    return root


@pytest.mark.skipif(shutil.which("rpmbuild") is None, reason="rpm/rpmbuild not installed")
def test_real_rpm_database(tmp_path: Path) -> None:
    results = inventory_ops.packages(ctx_for(_real_rpm_root(tmp_path)), HOST)
    assert results[0].outcome == SUCCESS, results[0].raw["collection"]
    (pkg,) = all_packages(results)
    assert pkg == {
        "manager": "rpm",
        "name": "cyberaudit-fixture",
        "version": "2.4.49-3.el9",
        "epoch": "1",
        "upstream_version": "2.4.49",
        "release": "3.el9",
        "arch": "noarch",
        "source_package": "cyberaudit-fixture-2.4.49-3.el9.src.rpm",
        "distributor": "Example Vendor",
    }
    assert "p@example.org" not in json.dumps(results[0].raw)


def test_rpm_database_without_rpm_tool_is_partial(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    (root / "var/lib/rpm").mkdir(parents=True)
    ctx = ctx_for(root)
    ctx.options = RuntimeOptions(
        environment="test", inventory_root=str(root), rpm_path="/nonexistent/rpm"
    )
    results = inventory_ops.packages(ctx, HOST)
    assert results[0].outcome == INCOMPLETE
    assert results[0].raw["collection"]["sources"] == [
        {
            "manager": "rpm",
            "status": "unavailable",
            "count": 0,
            "error": "rpm_not_installed",
            "tool_version": None,
        }
    ]


def _hanging_rpm(tmp_path: Path) -> tuple[Path, Path]:
    """Stand-in for a hung rpm (declared: a real rpm cannot be made to hang on demand)."""
    root = make_root(tmp_path)
    (root / "var/lib/rpm").mkdir(parents=True)
    fake = tmp_path / "rpm"
    # A duration no other process on the host uses, so the check below cannot match an
    # unrelated "sleep" (e.g. a container's reload loop seen from the host).
    fake.write_text(f"#!/bin/sh\nexec sleep {HANG_SECONDS}\n")
    fake.chmod(0o755)
    return root, fake


HANG_SECONDS = 4177


def _sleep_running() -> bool:
    out = subprocess.run(["pgrep", "-f", f"^sleep {HANG_SECONDS}$"], capture_output=True, text=True)
    return bool(out.stdout.strip())


def test_operation_timeout_kills_the_rpm_process(tmp_path: Path) -> None:
    root, fake = _hanging_rpm(tmp_path)
    ctx = ctx_for(root, timeout_seconds=2)
    ctx.options = RuntimeOptions(environment="test", inventory_root=str(root), rpm_path=str(fake))
    start = time.monotonic()
    with Watchdog(ctx), pytest.raises(Cancelled):
        inventory_ops.packages(ctx, HOST)
    assert time.monotonic() - start < 2 + 1.5
    time.sleep(0.3)
    assert not _sleep_running()


def test_emergency_stop_kills_the_rpm_process(tmp_path: Path) -> None:
    root, fake = _hanging_rpm(tmp_path)
    ctx = ctx_for(root)
    ctx.options = RuntimeOptions(environment="test", inventory_root=str(root), rpm_path=str(fake))
    token = CancelToken()
    ctx.cancel = token
    ctx.scope = token.scope
    threading.Timer(1.0, token.cancel, args=("stopped",)).start()
    start = time.monotonic()
    with Watchdog(ctx), pytest.raises(Cancelled):
        inventory_ops.packages(ctx, HOST)
    assert time.monotonic() - start < 1.0 + 1.5
    time.sleep(0.3)
    assert not _sleep_running()


# --------------------------------------------------------------------------- local host only


def test_target_must_be_this_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def must_not_read(*a: Any) -> None:
        raise AssertionError("a source was read for a foreign target")

    monkeypatch.setattr(inventory_ops, "read_os_release", must_not_read)
    for target in ("srv02.acme.example", "10.20.0.6", "srv01.other.example", ""):
        (r,) = inventory_ops.packages(
            ctx_for(make_root(tmp_path / target.replace(".", "_"))), target
        )
        assert r.outcome == FAILED and r.error_code == "target_not_local_host"


def test_local_identity_rules() -> None:
    names = {"srv01.acme.example"}
    addrs = {"10.20.0.5", "fe80::1"}
    assert inventory_ops.is_local_target("SRV01.acme.example.", names, addrs)
    assert inventory_ops.is_local_target("srv01", names, addrs)
    assert inventory_ops.is_local_target("10.20.0.5", names, addrs)
    assert not inventory_ops.is_local_target("srv01.other.example", names, addrs)
    assert not inventory_ops.is_local_target("10.20.0.50", names, addrs)


def test_local_addresses_from_proc(tmp_path: Path) -> None:
    (tmp_path / "fib_trie").write_text(
        "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 10.20.0.5\n        /32 host LOCAL\n"
        "     |-- 10.20.0.255\n        /32 link BROADCAST\n"
    )
    (tmp_path / "if_inet6").write_text("fe800000000000000000000000000001 02 40 20 80     eth0\n")
    assert REAL_LOCAL_ADDRESSES(tmp_path) == {"10.20.0.5", "fe80::1"}


# --------------------------------------------------------------------------- task path


INVENTORY_PROFILE = {
    "key": "SOFTWARE_INVENTORY_READONLY",
    "version": 1,
    "operations": ["inventory.packages"],
}
INVENTORY_LIMITS = {
    "timeout_seconds": 300,
    "per_check_timeout_seconds": 240,
    "max_targets": 1,
    "max_hosts": 1,
    "max_connections_per_second": 1,
    "ports": [],
    "max_items": 20000,
}


def inv_payload(**over: Any) -> dict[str, Any]:
    p = payload(
        profile=INVENTORY_PROFILE,
        limits=INVENTORY_LIMITS,
        targets=[{"hostname": HOST, "ip": "10.20.0.5"}],
    )
    p.update(over)
    return p


def inv_state(mode: str = "local") -> AgentState:
    st = state(mode)
    st.allowed_profiles = ["SOFTWARE_INVENTORY_READONLY"]
    return st


def test_profile_is_registered_on_both_sides_and_local_only() -> None:
    from cyberaudit_agent.profiles import REGISTRY as PROFILES

    prof = PROFILES[("SOFTWARE_INVENTORY_READONLY", 1)]
    assert prof.operations == ("inventory.packages",) and prof.modes == {"local"}
    assert REGISTRY["inventory.packages"] is inventory_ops.packages


def test_signed_inventory_task_is_accepted(tmp_path: Path) -> None:
    task = verify(sign(inv_payload()), inv_state(), NonceStore(tmp_path / "n.db"))
    assert task.profile.key == "SOFTWARE_INVENTORY_READONLY"


@pytest.mark.parametrize(
    ("over", "st", "reason"),
    [
        ({"not_after": int(time.time()) - 10}, "local", "expired_or_not_yet_valid"),
        ({"limits": {**INVENTORY_LIMITS, "max_items": 50000}}, "local", "limits_exceeded"),
        ({"profile": {**INVENTORY_PROFILE, "operations": ["inventory.packages", "tcp.connect"]}},
         "local", "operations_mismatch"),
        ({}, "not_allowed", "profile_not_allowed"),
        ({"executor_id": "33333333-3333-3333-3333-333333333333"}, "local", "wrong_executor"),
        ({"organization_id": "44444444-4444-4444-4444-444444444444"}, "local",
         "wrong_organization"),
    ],
)  # fmt: skip
def test_inventory_task_rejections(
    tmp_path: Path, over: dict[str, Any], st: str, reason: str
) -> None:
    agent_state = inv_state()
    if st == "not_allowed":
        agent_state.allowed_profiles = ["PASSIVE_RECON"]
    with pytest.raises(TaskRejected) as exc:
        verify(sign(inv_payload(**over)), agent_state, NonceStore(tmp_path / "n.db"))
    assert str(exc.value) == reason


def test_cloud_scanner_refuses_inventory(tmp_path: Path) -> None:
    st = inv_state("cloud")
    p = inv_payload(executor_kind="cloud", location="cloud")
    with pytest.raises(TaskRejected) as exc:
        verify(sign(p), st, NonceStore(tmp_path / "n.db"))
    assert str(exc.value) == "profile_not_for_mode"


def _runner(tmp_path: Path, platform: Platform, options: RuntimeOptions) -> runner_mod.Runner:
    return runner_mod.Runner(Paths(tmp_path), inv_state(), platform, options)  # type: ignore[arg-type]


def test_runner_collects_and_reports_batches(tmp_path: Path) -> None:
    root = make_root(tmp_path, dpkg=DPKG_STATUS)
    platform = Platform(sign(inv_payload()))
    options = RuntimeOptions(environment="test", inventory_root=str(root))
    (tmp_path / "st").mkdir()
    assert _runner(tmp_path / "st", platform, options).run_once() == "completed"
    assert platform.results is not None
    (r,) = platform.results["results"]
    assert r["operation"] == "inventory.packages" and r["outcome"] == SUCCESS
    assert r["target"] == HOST and len(r["raw"]["packages"]) == 3 and r["raw_sha256"]


def test_revoked_or_stopped_task_collects_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[str] = []

    def record(*a: Any) -> list[Any]:
        called.append("x")
        return []

    monkeypatch.setitem(REGISTRY, "inventory.packages", record)
    platform = Platform(sign(inv_payload()), go=False)  # revoked / mandate gone / stop
    options = RuntimeOptions(environment="test", inventory_root=str(make_root(tmp_path)))
    (tmp_path / "st").mkdir()
    assert _runner(tmp_path / "st", platform, options).run_once() == "not_started"
    assert called == [] and platform.results is None


def test_inventory_root_refused_outside_test(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CA_AGENT_ENVIRONMENT", "production")
    monkeypatch.setenv("CA_AGENT_INVENTORY_ROOT", "/srv/fixtures")
    with pytest.raises(ConfigError):
        RuntimeOptions.from_env()
