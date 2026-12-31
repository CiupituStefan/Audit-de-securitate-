"""The installation of a real server (infra/production). It is started for real in CI
(infra/production/smoke_test.sh); these tests hold the rules that a start cannot show."""

# ruff: noqa: S603, S607 - fixed commands of this repository
from __future__ import annotations

import http.server
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
HERE = ROOT / "infra/production"
COMPOSE: dict[str, Any] = yaml.safe_load((HERE / "compose.yml").read_text(encoding="utf-8"))
SERVICES: dict[str, Any] = COMPOSE["services"]


def _names(service: dict[str, Any]) -> set[str]:
    return {s if isinstance(s, str) else s["source"] for s in service.get("secrets", [])}


def _run(directory: Path, code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(HERE / "with_secrets.py"), "--", sys.executable, "-c", code],
        env={"CA_SECRETS_DIR": str(directory), "PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        check=False,
    )


def test_only_the_public_ports_are_open() -> None:
    ports = {name: s["ports"] for name, s in SERVICES.items() if "ports" in s}
    assert ports == {
        "edge": ["0.0.0.0:80:8080", "0.0.0.0:443:8443"],
        "agent-gateway": ["0.0.0.0:8443:8443"],
    }
    assert all(COMPOSE["networks"][n]["internal"] for n in ("app", "data"))
    # What faces the internet reaches neither the database nor the queue.
    for name in ("edge", "web", "acme", "agent-gateway", "cloud-scanner"):
        assert "data" not in SERVICES[name]["networks"], name


def test_each_container_gets_only_its_secrets() -> None:
    allowed = {
        "pg_admin_password": {"postgres", "restore"},
        "pg_admin_password_roles": {"db-roles"},
        "db_migrator_password": {"db-roles", "migrate"},
        "backup_passphrase": {"backup", "restore"},
        "archive_s3_secret_key": {"backup", "wal-shipper", "restore"},
        "ca_storage_encryption_key": {"db-roles", "migrate", "api", "worker", "beat", "cli"},
    }
    for secret, services in allowed.items():
        assert {n for n, s in SERVICES.items() if secret in _names(s)} == services, secret
    for name in ("web", "edge", "acme", "clamav", "cloud-scanner"):
        assert not _names(SERVICES[name]), name
    used = set().union(*(_names(s) for s in SERVICES.values()))
    assert used == set(COMPOSE["secrets"])


def test_every_secret_file_is_made_or_asked_for() -> None:
    script = (HERE / "init-secrets.sh").read_text(encoding="utf-8")
    for secret in COMPOSE["secrets"].values():
        name, _, copy = Path(secret["file"]).name.partition(".")
        assert re.search(rf"\b{name}\b", script), name
        if copy:
            assert re.search(rf"copy {name} {copy}\b", script), secret["file"]


def test_every_required_setting_is_in_the_example_and_none_is_secret() -> None:
    text = (HERE / "compose.yml").read_text(encoding="utf-8")
    example = (HERE / "production.env.example").read_text(encoding="utf-8")
    offered = set(re.findall(r"^([A-Z_0-9]+)=", example, re.M))
    assert set(re.findall(r"\$\{([A-Z_0-9]+):\?", text)) <= offered
    assert {n for n in re.findall(r"\$\{(OPERATOR_[A-Z_]+)", text)} == {
        n for n in offered if n.startswith("OPERATOR_")
    }
    assert not [n for n in offered if re.search("PASSWORD|SECRET|_KEY$", n)]


def test_production_settings_are_the_strict_ones() -> None:
    env = SERVICES["api"]["environment"]
    assert env["CA_ENVIRONMENT"] == "production"
    assert env["CA_SMTP_STARTTLS"] == env["CA_COOKIE_SECURE"] == "true"
    assert env["CA_S3_MANAGE_BUCKET"] == "false"
    assert env["CA_REPORT_INDEPENDENT_VALIDATOR"] == "dss"
    assert "sandbox" not in (HERE / "compose.yml").read_text(encoding="utf-8")
    pinned = [s["image"] for s in SERVICES.values() if "cyberaudit-" not in s["image"]]
    assert pinned and all("@sha256:" in i for i in pinned)


def test_the_web_application_reads_the_operator_it_is_given() -> None:
    source = (ROOT / "apps/web/src/lib/operator.ts").read_text(encoding="utf-8")
    given = {n for n in SERVICES["web"]["environment"] if n.startswith("OPERATOR_")}
    assert given == set(re.findall(r'v\("(OPERATOR_[A-Z_]+)"\)', source))


def test_secret_files_become_variables_of_one_process(tmp_path: Path) -> None:
    (tmp_path / "db_runtime_password").write_text("p@ss/word\n")
    (tmp_path / "redis_password").write_text("r:1\n")
    (tmp_path / "ca_encryption_previous_keys").write_text("\n")
    (tmp_path / "unknown").write_text("not mine\n")
    done = _run(
        tmp_path,
        "import os; print(os.environ['CA_DATABASE_URL'], os.environ['CA_REDIS_URL'],"
        " 'CA_ENCRYPTION_PREVIOUS_KEYS' in os.environ, 'not mine' in os.environ.values())",
    )
    assert done.stdout.split() == [
        "postgresql+psycopg://cyberaudit_runtime:p%40ss%2Fword@postgres:5432/cyberaudit",
        "redis://:r%3A1@redis:6379/0",
        "False",
        "False",
    ]


def test_an_empty_secret_stops_the_start(tmp_path: Path) -> None:
    (tmp_path / "smtp_password").write_text("\n")
    done = _run(tmp_path, "print('started')")
    assert done.returncode == 1 and "smtp_password is empty" in done.stderr and not done.stdout


def test_a_process_has_one_database_login(tmp_path: Path) -> None:
    for role in ("runtime", "worker", "migrator"):
        (tmp_path / f"db_{role}_password").write_text("x")
    assert _run(tmp_path, "").returncode == 1
    (tmp_path / "pg_admin_password").write_text("admin")
    done = _run(
        tmp_path,
        "import os; print(os.environ['CA_DB_ADMIN_URL'], os.environ['CA_DB_WORKER_PASSWORD_FILE'],"
        " 'CA_DATABASE_URL' in os.environ)",
    )
    admin, path, login = done.stdout.split()
    assert admin == "postgresql+psycopg://postgres:admin@postgres:5432/cyberaudit"
    assert path == str(tmp_path / "db_worker_password") and login == "False"


@pytest.mark.parametrize("good", [True, False])
def test_only_a_good_backup_is_told_outside(tmp_path: Path, good: bool) -> None:
    asked: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            asked.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_: Any) -> None: ...

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    shutil.copy(ROOT / "infra/backup/schedule.sh", tmp_path / "schedule.sh")
    (tmp_path / "backup.sh").write_text(f"echo ran >> {tmp_path}/ran; exit {0 if good else 1}\n")
    process = subprocess.Popen(
        ["bash", str(tmp_path / "schedule.sh")],
        env={
            "PATH": os.environ["PATH"],
            "VAULT_ENV_PY": str(HERE / "with_secrets.py"),
            "CA_SECRETS_DIR": str(tmp_path / "none"),
            "CA_BACKUP_RUN_AT_START": "1",
            "CA_BACKUP_PING_URL": f"http://127.0.0.1:{server.server_port}/done",
        },
        stdout=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        assert process.stdout is not None
        # The first line announces the first run; the second announces the next one, so by
        # then the first is over.
        lines = [process.stdout.readline()]
        while '"next scheduled' not in lines[-1] or len(lines) == 1:
            lines.append(process.stdout.readline())
        assert (tmp_path / "ran").read_text() == "ran\n"
        assert asked == (["/done"] if good else [])
        assert any("backup failed" in line for line in lines) is not good
    finally:
        os.killpg(process.pid, 15)
        process.wait(timeout=10)
        server.shutdown()


@pytest.mark.skipif(os.geteuid() != 0, reason="gives files to other users: needs root (CI: smoke)")
def test_the_secrets_are_made_once_with_the_right_owners(tmp_path: Path) -> None:
    shutil.copy(HERE / "init-secrets.sh", tmp_path / "init-secrets.sh")
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin/docker"  # stands for "docker run ... technical-keys-init"
    fake.write_text(
        '#!/usr/bin/env bash\nfor a in "$@"; do case $a in *:/out) out=${a%:/out};; esac; done\n'
        f"cd {ROOT}/apps/api && {sys.executable} -m app.cli technical-keys-init --out-dir $out/k\n"
    )
    fake.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}/bin:{os.environ['PATH']}"}
    command = ["bash", str(tmp_path / "init-secrets.sh"), "image"]
    done = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    made = tmp_path / "secrets"
    wanted = {Path(s["file"]).name for s in COMPOSE["secrets"].values()}
    assert {p.name for p in made.iterdir()} == wanted
    empty = {p.name for p in made.iterdir() if not p.read_text().strip()}
    assert empty == {n for n in wanted if "s3_" in n or n.startswith("smtp_")}
    for path in made.iterdir():
        assert path.stat().st_mode & 0o007 == 0, path.name
        if path.name not in empty:
            assert path.read_text().strip() not in done.stdout
    assert (made / "redis_password").stat().st_uid == 999
    assert (made / "redis_password.app").stat().st_uid == 10001
    assert (made / "redis_password").read_text() == (made / "redis_password.app").read_text()
    before = (made / "ca_encryption_key").read_text()
    again = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    assert again.returncode == 2 and (made / "ca_encryption_key").read_text() == before


def test_the_test_that_erases_refuses_a_real_server() -> None:
    env = {k: v for k, v in os.environ.items() if k != "CI"}
    done = subprocess.run(
        ["bash", str(HERE / "smoke_test.sh")], env=env, capture_output=True, text=True, check=False
    )
    assert done.returncode == 2 and "throw-away" in done.stderr
    assert (
        "/.env"
        not in subprocess.run(
            ["git", "ls-files", "infra/production"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )


def test_gateway_configuration_is_fully_replaced() -> None:
    """Every path that agent-gateway.sh replaces is still in the shared configuration."""
    conf = (ROOT / "infra/agent-gateway/nginx.conf").read_text(encoding="utf-8")
    script = (HERE / "agent-gateway.sh").read_text(encoding="utf-8")
    for path in re.findall(r"s#(/etc/nginx/\S+?)#", script):
        assert path.replace("\\.", ".") in conf
    directives = [line for line in conf.splitlines() if not line.strip().startswith("#")]
    assert sum("/etc/nginx/" in line for line in directives) == 4
    # The address of an executor is written by the gateway in every place that forwards.
    assert conf.count("X-Forwarded-For $remote_addr") == 2
