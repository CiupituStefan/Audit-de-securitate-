"""inventory.packages — local agent only, read-only (Sprint 05.1).

Lists the software packages *installed* on the host the agent runs on. Nothing else:

* the target must be this host (its hostname or one of its local addresses); any other
  target is refused before anything is read — the operation never touches the network;
* sources, in this order, each only if present:
  - ``/etc/os-release`` (distribution identity: ID, VERSION_ID, ID_LIKE, PRETTY_NAME);
  - dpkg: ``/var/lib/dpkg/status`` read as a file (no command); only stanzas whose
    ``Status`` is ``install ok installed`` — a package that is merely known, removed with
    its configuration kept, half-installed or in a cache is *not* reported;
  - apk: ``/lib/apk/db/installed`` read as a file (no command);
  - rpm: one fixed query, ``rpm -qa --qf <format>`` — no shell, a minimal environment,
    its own process group (killed on stop/deadline), address-space and output limits;
* collected fields: name, version, architecture, package manager, source package /
  origin, distributor (rpm VENDOR, otherwise the os-release ID), and for rpm the epoch
  and release. Maintainer / packager fields (they contain people's e-mail addresses),
  descriptions, file lists, configuration contents, environment variables and any
  credential are never read into the result;
* hard limits: package count, bytes read per source, rpm output size, time; the result
  is split in batches of at most ``BATCH_SIZE`` packages (one evidence record each) and
  marked ``partial`` when anything was truncated or a source could not be read.

The package database is only read, never locked or written; nothing is installed,
updated or removed. Windows is NOT IMPLEMENTED (see ``WindowsInventory``).
"""

from __future__ import annotations

import contextlib
import os
import re
import resource
import shutil
import socket
import subprocess
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from cyberaudit_agent.operations.base import (
    FAILED,
    INCOMPLETE,
    SUCCESS,
    UNAVAILABLE,
    Cancelled,
    OpContext,
    OpResult,
)

OPERATION = "inventory.packages"
SCANNER = "cyberaudit-inventory"
# Hard caps, independent of the task (the signed limits can only lower max_items).
MAX_PACKAGES = 20_000
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_RPM_OUTPUT_BYTES = 16 * 1024 * 1024
RPM_ADDRESS_SPACE = 1024 * 1024 * 1024
BATCH_SIZE = 1_000
MAX_FIELD = 200
CHECK_EVERY = 500

_OS_RELEASE_KEYS = ("ID", "ID_LIKE", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME")
_RPM_FORMAT = (
    "%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\t%{SOURCERPM}\\n"
)
_SAFE = re.compile(r"[^\x20-\x7e]")


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    text = _SAFE.sub("", value).strip()[:MAX_FIELD]
    return text or None


# ---------------------------------------------------------------------------
# Is the target this host?
# ---------------------------------------------------------------------------


def local_names() -> set[str]:
    names = {socket.gethostname(), socket.getfqdn()}
    return {n.lower().rstrip(".") for n in names if n}


def local_addresses(proc: Path = Path("/proc/net")) -> set[str]:
    """Addresses configured on this host's interfaces (Linux /proc, read only)."""
    out: set[str] = set()
    try:
        lines = (proc / "fib_trie").read_text().splitlines()
        for i, line in enumerate(lines):
            if "/32 host LOCAL" in line and i > 0:
                out.add(lines[i - 1].strip().split()[-1])
    except OSError:
        pass
    try:
        for line in (proc / "if_inet6").read_text().splitlines():
            raw = line.split()[0]
            out.add(socket.inet_ntop(socket.AF_INET6, bytes.fromhex(raw)))
    except (OSError, ValueError, IndexError):
        pass
    return out


def is_local_target(target: str, names: set[str], addresses: set[str]) -> bool:
    t = target.strip().lower().rstrip(".")
    if not t:
        return False
    if t in addresses or t in names:
        return True
    # "web01" vs "web01.client.example": the short name only counts when one side is
    # unqualified (never two different domains).
    short = t.split(".", 1)[0]
    return any((("." not in t) or ("." not in n)) and n.split(".", 1)[0] == short for n in names)


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------


@dataclass
class SourceReport:
    manager: str
    status: str  # ok | absent | unreadable | partial | unavailable
    count: int = 0
    error: str | None = None
    tool_version: str | None = None


@dataclass
class Collected:
    packages: list[dict[str, Any]] = field(default_factory=list)
    sources: list[SourceReport] = field(default_factory=list)
    truncated: bool = False


def read_os_release(root: Path) -> dict[str, str]:
    for rel in ("etc/os-release", "usr/lib/os-release"):
        path = root / rel
        try:
            text = path.read_bytes()[:65536].decode("utf-8", "replace")
        except OSError:
            continue
        out: dict[str, str] = {}
        for line in text.splitlines():
            if "=" not in line or line.lstrip().startswith("#"):
                continue
            key, value = line.split("=", 1)
            if key in _OS_RELEASE_KEYS:
                cleaned = _clean(value.strip().strip('"').strip("'"))
                if cleaned:
                    out[key] = cleaned
        return out
    return {}


def _bounded_lines(path: Path, ctx: OpContext) -> Iterator[str]:
    """Lines of a text database, at most MAX_SOURCE_BYTES (raises ValueError beyond)."""
    read = 0
    with path.open("rb") as fh:
        for n, raw in enumerate(fh):
            read += len(raw)
            if read > MAX_SOURCE_BYTES:
                raise ValueError("source_too_large")
            if n % CHECK_EVERY == 0:
                ctx.check()
            yield raw.decode("utf-8", "replace").rstrip("\n")


def _dpkg_stanzas(path: Path, ctx: OpContext) -> Iterator[dict[str, str]]:
    current: dict[str, str] = {}
    wanted = {"Package", "Status", "Version", "Architecture", "Source"}
    for line in _bounded_lines(path, ctx):
        if not line.strip():
            if current:
                yield current
            current = {}
            continue
        if line[:1] in (" ", "\t") or ":" not in line:
            continue  # continuation lines (descriptions, conffiles): never read
        key, value = line.split(":", 1)
        if key in wanted:
            current[key] = value.strip()
    if current:
        yield current


def collect_dpkg(root: Path, ctx: OpContext, out: Collected, distributor: str | None) -> None:
    path = root / "var/lib/dpkg/status"
    if not path.exists():
        return
    report = SourceReport("dpkg", "ok")
    out.sources.append(report)
    try:
        for st in _dpkg_stanzas(path, ctx):
            if st.get("Status", "").split() != ["install", "ok", "installed"]:
                continue  # known but not installed (removed, config-files, half-installed)
            if len(out.packages) >= ctx_limit(ctx):
                out.truncated = True
                report.status = "partial"
                report.error = "package_limit"
                break
            source = st.get("Source", "").split(" ", 1)[0] or None
            out.packages.append(
                {
                    "manager": "dpkg",
                    "name": _clean(st.get("Package")),
                    "version": _clean(st.get("Version")),
                    "arch": _clean(st.get("Architecture")),
                    "source_package": _clean(source),
                    "distributor": distributor,
                }
            )
            report.count += 1
    except ValueError as exc:
        report.status, report.error, out.truncated = "partial", str(exc), True
    except OSError:
        report.status, report.error = "unreadable", "permission_or_io"


def collect_apk(root: Path, ctx: OpContext, out: Collected, distributor: str | None) -> None:
    path = root / "lib/apk/db/installed"
    if not path.exists():
        return
    report = SourceReport("apk", "ok")
    out.sources.append(report)
    current: dict[str, str] = {}

    def flush() -> bool:
        if current.get("P"):
            if len(out.packages) >= ctx_limit(ctx):
                out.truncated = True
                report.status, report.error = "partial", "package_limit"
                return False
            out.packages.append(
                {
                    "manager": "apk",
                    "name": _clean(current.get("P")),
                    "version": _clean(current.get("V")),
                    "arch": _clean(current.get("A")),
                    "source_package": _clean(current.get("o")),
                    "distributor": distributor,
                }
            )
            report.count += 1
        current.clear()
        return True

    try:
        for line in _bounded_lines(path, ctx):
            if not line.strip():
                if not flush():
                    return
                continue
            if len(line) > 2 and line[1] == ":" and line[0] in "PVAo":
                current[line[0]] = line[2:].strip()
        flush()
    except ValueError as exc:
        report.status, report.error, out.truncated = "partial", str(exc), True
    except OSError:
        report.status, report.error = "unreadable", "permission_or_io"


def _rpm_limits() -> None:  # runs in the child before exec
    resource.setrlimit(resource.RLIMIT_AS, (RPM_ADDRESS_SPACE, RPM_ADDRESS_SPACE))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


_RPM_DB_DIRS = ("usr/lib/sysimage/rpm", "var/lib/rpm")


def rpm_db_dir(root: Path) -> str | None:
    return next((p for p in _RPM_DB_DIRS if (root / p).is_dir()), None)


def rpm_present(root: Path) -> bool:
    return rpm_db_dir(root) is not None


def collect_rpm(ctx: OpContext, out: Collected, rpm_path: str, root: Path) -> None:
    if not rpm_present(root):
        return
    report = SourceReport("rpm", "ok")
    out.sources.append(report)
    rpm = shutil.which(rpm_path)
    if rpm is None:
        report.status, report.error = "unavailable", "rpm_not_installed"
        return
    cmd = [rpm, "-qa", "--qf", _RPM_FORMAT]
    if root != Path("/"):
        # Test fixtures only (RuntimeOptions.inventory_root is refused outside tests).
        cmd[1:1] = ["--root", str(root), "--dbpath", f"/{rpm_db_dir(root)}"]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
    ctx.check()
    proc = subprocess.Popen(  # noqa: S603 - fixed argument list, no shell
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        env=env,
        start_new_session=True,
        preexec_fn=_rpm_limits,  # resource limits only
        text=True,
    )
    timeout = ctx.timeout()
    started = time.monotonic()
    chunks: list[str] = []
    size = 0
    try:
        with ctx.scope.track_process(proc):
            assert proc.stdout is not None
            for line in proc.stdout:
                size += len(line)
                if size > MAX_RPM_OUTPUT_BYTES:
                    report.status, report.error, out.truncated = "partial", "output_limit", True
                    break
                chunks.append(line)
                if len(chunks) % CHECK_EVERY == 0:
                    ctx.check()
                if time.monotonic() - started > timeout:
                    report.status, report.error, out.truncated = "partial", "timeout", True
                    break
            if ctx.cancel.is_set():
                raise Cancelled(ctx.reason())
    finally:
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, 9)
        proc.wait(timeout=5)
    if report.status == "ok" and proc.returncode != 0:
        report.status, report.error = "unreadable", f"rpm_exit_{proc.returncode}"
    for line in chunks:
        parts = line.rstrip("\n").split("\t")
        if len(parts) != 7 or not parts[0] or parts[0] == "gpg-pubkey":
            continue  # imported signing keys are not software
        if len(out.packages) >= ctx_limit(ctx):
            out.truncated = True
            report.status, report.error = "partial", "package_limit"
            break
        name, epoch, version, release, arch, vendor, srpm = parts
        out.packages.append(
            {
                "manager": "rpm",
                "name": _clean(name),
                "version": _clean(f"{version}-{release}" if release != "(none)" else version),
                "epoch": _clean(epoch) if epoch not in ("", "0", "(none)") else None,
                "upstream_version": _clean(version),
                "release": _clean(release) if release != "(none)" else None,
                "arch": _clean(arch) if arch != "(none)" else None,
                "source_package": _clean(srpm) if srpm != "(none)" else None,
                "distributor": _clean(vendor) if vendor != "(none)" else None,
            }
        )
        report.count += 1


def ctx_limit(ctx: OpContext) -> int:
    try:
        signed = int(ctx.limits.get("max_items") or MAX_PACKAGES)
    except (TypeError, ValueError):
        signed = MAX_PACKAGES
    return max(0, min(signed, MAX_PACKAGES))


class PlatformInventory(Protocol):
    """Extension point for another operating system (one implementation per OS)."""

    def collect(self, ctx: OpContext, root: Path, out: Collected) -> None: ...


class WindowsInventory:
    """NOT IMPLEMENTED (Sprint 05.1). A future implementation must read the registry
    uninstall keys / package metadata through fixed read-only APIs — never PowerShell or
    any command text received from the platform."""

    def collect(self, ctx: OpContext, root: Path, out: Collected) -> None:
        del ctx, root
        out.sources.append(SourceReport("windows", "unavailable", error="not_implemented"))


# ---------------------------------------------------------------------------
# Operation
# ---------------------------------------------------------------------------


def packages(ctx: OpContext, target: str) -> list[OpResult]:
    ctx.check()
    if not is_local_target(target, local_names(), local_addresses()):
        # Refused before reading anything: inventory is only for the agent's own host.
        return [
            OpResult(
                OPERATION,
                target,
                FAILED,
                {"refused": "target_not_local_host"},
                scanner_name=SCANNER,
                error_code="target_not_local_host",
            )
        ]
    root = Path(ctx.options.inventory_root or "/")
    started = datetime.now(UTC).replace(microsecond=0).isoformat()
    os_release = read_os_release(root)
    distributor = os_release.get("ID")
    out = Collected()
    if os.name == "nt":  # pragma: no cover - not supported
        WindowsInventory().collect(ctx, root, out)
    else:
        collect_dpkg(root, ctx, out, distributor)
        collect_apk(root, ctx, out, distributor)
        collect_rpm(ctx, out, ctx.options.rpm_path, root)
    ctx.check()

    if not out.sources:
        status, outcome, error = "unknown", UNAVAILABLE, "no_package_manager"
    elif any(s.status != "ok" for s in out.sources) or out.truncated:
        status, outcome, error = "partial", INCOMPLETE, "inventory_partial"
    else:
        status, outcome, error = "complete", SUCCESS, None
    collection = {
        "collection_id": str(uuid.uuid4()),
        "status": status,
        "started_at": started,
        "host": {"target": target, "os_release": os_release},
        "sources": [s.__dict__ for s in out.sources],
        "total_packages": len(out.packages),
        "truncated": out.truncated,
        "limits": {"max_items": ctx_limit(ctx), "batch_size": BATCH_SIZE},
    }
    batches = [out.packages[i : i + BATCH_SIZE] for i in range(0, len(out.packages), BATCH_SIZE)]
    batches = batches or [[]]  # an empty (or unknown) inventory is still reported
    return [
        OpResult(
            OPERATION,
            target,
            outcome,
            {
                "collection": {**collection, "batch": i + 1, "batches": len(batches)},
                "packages": batch,
            },
            scanner_name=SCANNER,
            error_code=error,
        )
        for i, batch in enumerate(batches)
    ]
