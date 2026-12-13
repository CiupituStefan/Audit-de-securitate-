"""Command line: enroll, run, status, uninstall, version.

    cyberaudit-agent enroll --server https://agents.example.com/api/v1/agent \\
        --mode local --token-file /root/registration-token [--server-ca ca.pem]
    cyberaudit-agent run
    cyberaudit-agent status
    cyberaudit-agent uninstall --yes

The registration token is read from a file or stdin, never from the command line, and
is not stored after enrolment. There is no command that accepts scanner arguments.
"""

from __future__ import annotations

import argparse
import json
import logging
import logging.handlers
import os
import shutil
import sys
from pathlib import Path

from cyberaudit_agent import __version__
from cyberaudit_agent.client import AgentApi, ApiError, generate_key, key_pem, make_csr
from cyberaudit_agent.config import (
    DEFAULT_STATE_DIR,
    AgentState,
    ConfigError,
    Paths,
    RuntimeOptions,
)
from cyberaudit_agent.runner import Runner, write_private

STDIN = Path("-")


def _setup_logging(paths: Paths) -> None:
    paths.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(paths.log, maxBytes=5_000_000, backupCount=5)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(handler)
    root.addHandler(logging.StreamHandler(sys.stderr))
    os.chmod(paths.log, 0o600)


def require_state_owner(state_dir: Path) -> None:
    """Commands that write the agent identity must run as the owner of the state dir.

    Otherwise (typically ``sudo cyberaudit-agent renew`` as root) the key, certificate
    and state are rewritten as another user and the service can no longer read them.
    """
    if state_dir.exists() and state_dir.stat().st_uid != os.geteuid():
        raise ConfigError(
            f"run this command as the owner of {state_dir} "
            "(for the packaged agent: sudo -u cyberaudit-agent cyberaudit-agent ...)"
        )


def require_private_files(paths: Paths) -> None:
    """Refuse to use an identity whose private files others can read (Sprint 04.2).

    The agent always writes them 0600 in a 0700 directory; looser modes mean someone
    changed them, and the key must be considered exposed (re-enrol / revoke).
    """
    if paths.state_dir.exists() and paths.state_dir.stat().st_mode & 0o077:
        raise ConfigError(f"{paths.state_dir} must not be accessible to others (chmod 700)")
    for path in (paths.key, paths.cert, paths.nonces, paths.log_spool):
        if path.exists() and path.stat().st_mode & 0o077:
            raise ConfigError(
                f"{path} is readable by others: treat the agent key as exposed "
                "(revoke the agent and enrol again), then keep files at mode 600"
            )


def enroll(args: argparse.Namespace) -> int:
    paths = Paths(Path(args.state_dir))
    require_state_owner(paths.state_dir)
    paths.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (paths.state_dir / "agent.json").exists():
        print("Already enrolled; uninstall first.", file=sys.stderr)
        return 2
    source = Path(args.token_file)
    token = (sys.stdin.readline() if source == STDIN else source.read_text()).strip()
    key = generate_key()  # generated locally; never leaves this machine
    write_private(paths.key, key_pem(key))
    api = AgentApi(args.server, server_ca_file=args.server_ca)
    import platform
    import socket

    try:
        data = api.post(
            "/enroll",
            {
                "token": token,
                "csr_pem": make_csr(key),
                "hostname": socket.gethostname()[:253],
                "os_info": platform.platform()[:120],
                "version": __version__,
            },
        )
    except ApiError as exc:
        paths.key.unlink(missing_ok=True)
        print(f"Enrolment refused ({exc.status}).", file=sys.stderr)
        return 1
    expected_kind = "cloud" if args.mode == "cloud" else "agent"
    if data["kind"] != expected_kind:
        paths.key.unlink(missing_ok=True)
        print(f"Token is for a '{data['kind']}' executor, not mode '{args.mode}'.", file=sys.stderr)
        return 1
    # Keep a private copy of the gateway CA: the file given on the command line may be a
    # temporary or bind-mounted path that is gone when the service runs.
    server_ca = None
    if args.server_ca:
        write_private(paths.server_ca, Path(args.server_ca).read_bytes())
        server_ca = str(paths.server_ca)
    write_private(paths.cert, data["certificate_pem"].encode())
    write_private(paths.platform_ca, data["ca_certificate_pem"].encode())
    state = AgentState(
        server_url=args.server,
        mode=args.mode,
        agent_id=str(data["agent_id"]),
        kind=data["kind"],
        organization_id=data.get("organization_id"),
        task_issuer=data["task_issuer"],
        task_signing_keys=dict(data["task_signing_keys"]),
        allowed_profiles=list(data["allowed_profiles"]),
        heartbeat_seconds=int(data.get("heartbeat_seconds", 30)),
        server_ca_file=server_ca,
        certificate_not_after=data.get("certificate_not_after"),
    )
    state.save(paths.state_dir)
    print(f"Enrolled as {state.agent_id} ({state.kind}).")
    return 0


def _runtime(args: argparse.Namespace) -> tuple[Paths, AgentState, AgentApi, RuntimeOptions]:
    paths = Paths(Path(args.state_dir))
    state = AgentState.load(paths.state_dir)
    api = AgentApi(
        state.server_url,
        cert_file=str(paths.cert),
        key_file=str(paths.key),
        server_ca_file=state.server_ca_file,
    )
    return paths, state, api, RuntimeOptions.from_env()


def run(args: argparse.Namespace) -> int:
    require_state_owner(Path(args.state_dir))
    require_private_files(Paths(Path(args.state_dir)))
    paths, state, api, options = _runtime(args)
    _setup_logging(paths)
    if os.geteuid() == 0:
        logging.getLogger("cyberaudit.agent").warning("running as root is not recommended")
    spool = None
    if options.log_forwarding:
        from cyberaudit_agent.logship import LogSpool, SpoolHandler

        spool = LogSpool(paths.log_spool, state.agent_id)
        logging.getLogger().addHandler(SpoolHandler(spool))
    outcome = Runner(paths, state, api, options, spool).loop(max_iterations=args.iterations)
    return exit_status(outcome)


def exit_status(outcome: str) -> int:
    """3 = identity refused (revoked/expired): systemd must not restart in a loop.
    4 = a cancelled operation did not stop: exit so systemd restarts a clean process
        (Restart=on-failure); the abandoned thread dies with this process."""
    if outcome == "revoked":
        return 3
    if outcome == "worker_unresponsive":
        return 4
    return 0


def renew(args: argparse.Namespace) -> int:
    require_state_owner(Path(args.state_dir))
    require_private_files(Paths(Path(args.state_dir)))
    paths, state, api, options = _runtime(args)
    _setup_logging(paths)
    try:
        Runner(paths, state, api, options).renew_certificate()
    except ApiError as exc:
        print(f"Renewal refused ({exc.status}).", file=sys.stderr)
        return 3 if exc.status == 401 else 1
    print(f"Certificate renewed; valid until {state.certificate_not_after}.")
    return 0


def status(args: argparse.Namespace) -> int:
    _paths, state, api, _ = _runtime(args)
    info = {
        "agent_id": state.agent_id,
        "mode": state.mode,
        "kind": state.kind,
        "organization_id": state.organization_id,
        "allowed_profiles": state.allowed_profiles,
        "certificate_not_after": state.certificate_not_after,
        "version": __version__,
    }
    try:
        hb = api.post("/heartbeat", {"version": __version__})
        info["platform_status"] = hb.get("status")
        info["stop_all"] = hb.get("stop_all")
    except (ApiError, OSError) as exc:
        info["platform_status"] = f"unreachable: {exc}"
    print(json.dumps(info, indent=2))
    return 0


def uninstall(args: argparse.Namespace) -> int:
    if not args.yes:
        print(
            "Refusing without --yes (deletes the agent identity and local state).", file=sys.stderr
        )
        return 2
    path = Path(args.state_dir)
    if path.exists():
        shutil.rmtree(path)
    print("Local identity removed. Ask an administrator to revoke the agent on the platform.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cyberaudit-agent")
    parser.add_argument(
        "--state-dir", default=os.environ.get("CA_AGENT_STATE_DIR", DEFAULT_STATE_DIR)
    )
    sub = parser.add_subparsers(dest="command", required=True)
    e = sub.add_parser("enroll")
    e.add_argument("--server", required=True)
    e.add_argument("--mode", choices=("local", "cloud"), default="local")
    e.add_argument("--token-file", required=True, help="file containing the token, or - for stdin")
    e.add_argument("--server-ca", default=None, help="CA bundle for the gateway certificate")
    r = sub.add_parser("run")
    r.add_argument("--iterations", type=int, default=None)
    sub.add_parser("renew", help="renew the agent certificate now (also automatic)")
    sub.add_parser("status")
    u = sub.add_parser("uninstall")
    u.add_argument("--yes", action="store_true")
    sub.add_parser("version")
    args = parser.parse_args(argv)
    try:
        if args.command == "enroll":
            return enroll(args)
        if args.command == "run":
            return run(args)
        if args.command == "renew":
            return renew(args)
        if args.command == "status":
            return status(args)
        if args.command == "uninstall":
            return uninstall(args)
        print(__version__)
        return 0
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
