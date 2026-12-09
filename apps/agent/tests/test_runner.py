"""Certificate renewal timing."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cyberaudit_agent.runner import certificate_due


def _cert(tmp_path: Path, start: datetime, days: int) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "agent.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def test_certificate_due_after_two_thirds_of_lifetime(tmp_path: Path) -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    path = _cert(tmp_path, start, 30)
    assert not certificate_due(path, start + timedelta(days=1))
    assert not certificate_due(path, start + timedelta(days=19))
    assert certificate_due(path, start + timedelta(days=21))
    assert certificate_due(path, start + timedelta(days=31))  # expired: still try


def test_identity_commands_refuse_another_user(tmp_path: Path, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    """`sudo cyberaudit-agent renew` as root must not rewrite the agent's files."""
    import os

    from cyberaudit_agent import cli

    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(os, "geteuid", lambda: state.stat().st_uid + 1)
    for command in (["renew"], ["run", "--iterations", "1"]):
        assert cli.main(["--state-dir", str(state), *command]) == 2
        assert "owner of" in capsys.readouterr().err
    assert list(state.iterdir()) == []  # nothing written


def test_nonce_store_is_owner_only(tmp_path: Path) -> None:
    from cyberaudit_agent.envelope import NonceStore

    path = tmp_path / "nonces.sqlite"
    NonceStore(path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"


class FakePlatform:
    """Records the calls the runner makes; answers like the platform would."""

    def __init__(self, envelope: dict, progress_error: Exception | None = None) -> None:  # type: ignore[type-arg]
        self.envelope = envelope
        self.progress_error = progress_error
        self.calls: list[str] = []
        self.results: list[dict] = []  # type: ignore[type-arg]

    def post(self, endpoint: str, payload: object = None) -> dict:  # type: ignore[type-arg]
        self.calls.append(endpoint)
        if endpoint == "/tasks/claim":
            return {"task": self.envelope}
        if endpoint.endswith("/start"):
            return {"go": True, "status": "RUNNING"}
        if endpoint.endswith("/progress"):
            if self.progress_error is not None:
                raise self.progress_error
            return {"go": True}
        if endpoint.endswith("/results"):
            assert isinstance(payload, dict)
            self.results = payload["results"]
            return {}
        raise AssertionError(endpoint)


def _runner(tmp_path: Path, platform: FakePlatform):  # type: ignore[no-untyped-def]
    from cyberaudit_agent.config import Paths, RuntimeOptions
    from cyberaudit_agent.runner import Runner
    from tests.test_envelope import state

    paths = Paths(tmp_path)
    return Runner(paths, state(), platform, RuntimeOptions())  # type: ignore[arg-type]


def test_tampered_task_is_never_started_or_executed(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from cyberaudit_agent import runner as runner_mod
    from tests.test_envelope import payload, sign

    executed: list[str] = []
    monkeypatch.setattr(runner_mod, "execute", lambda *a: executed.append("x") or [])
    env = sign(payload())
    env["payload"]["targets"] = [{"ip": "10.0.0.11"}]  # changed after signing
    platform = FakePlatform(env)
    assert _runner(tmp_path, platform).run_once().startswith("rejected:signature_invalid")
    assert platform.calls == ["/tasks/claim"] and executed == []
    # A task signed for another executor is refused the same way.
    platform = FakePlatform(sign(payload(executor_id="33333333-3333-3333-3333-333333333333")))
    assert _runner(tmp_path, platform).run_once() == "rejected:wrong_executor"
    assert platform.calls == ["/tasks/claim"] and executed == []


def test_running_task_stops_when_the_platform_cannot_confirm(
    tmp_path: Path,
    monkeypatch,  # type: ignore[no-untyped-def]
) -> None:
    """Platform unreachable during execution (agent offline): stop, never continue blind."""
    import threading

    from cyberaudit_agent import runner as runner_mod
    from cyberaudit_agent.operations.base import INCOMPLETE, OpResult
    from tests.test_envelope import payload, sign

    def long_operation(task, guard, options, cancel: threading.Event):  # type: ignore[no-untyped-def]
        assert cancel.wait(10), "the runner never cancelled the operation"
        return [OpResult("dns.records", "portal.acme.example", INCOMPLETE, {"cancelled": True})]

    monkeypatch.setattr(runner_mod, "execute", long_operation)
    monkeypatch.setattr(runner_mod, "PROGRESS_INTERVAL", 0.05)
    platform = FakePlatform(sign(payload()), progress_error=OSError("network unreachable"))
    assert _runner(tmp_path, platform).run_once() == "stopped"
    assert platform.calls[-1].endswith("/results")
    assert [r["outcome"] for r in platform.results] == [INCOMPLETE]
