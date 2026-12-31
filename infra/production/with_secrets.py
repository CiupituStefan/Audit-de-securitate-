"""Hands the secret files of a container to one process (infra/production).

    python3 with_secrets.py -- <command> [argument ...]

Every file under /run/secrets becomes the variable it stands for, in this process only:
nothing secret is in compose.yml, in the images, in ``docker inspect`` or on a command
line. A container gets only the files that compose.yml gives it. An empty file stops the
start: a value that was forgotten must not look like a value. Standard library only (the
API image and the backup image both run it).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from urllib.parse import quote

VARIABLES = {
    "ca_encryption_key": "CA_ENCRYPTION_KEY",
    "ca_storage_encryption_key": "CA_STORAGE_ENCRYPTION_KEY",
    "task_signing_key": "CA_TASK_SIGNING_KEY",
    "agent_ca_key": "CA_AGENT_CA_KEY",
    "agent_ca_cert": "CA_AGENT_CA_CERTIFICATE",
    "agent_gateway_secret": "CA_AGENT_GATEWAY_SECRET",
    "s3_access_key": "CA_S3_ACCESS_KEY",
    "s3_secret_key": "CA_S3_SECRET_KEY",
    "smtp_username": "CA_SMTP_USERNAME",
    "smtp_password": "CA_SMTP_PASSWORD",
    "backup_s3_access_key": "CA_BACKUP_S3_ACCESS_KEY",
    "backup_s3_secret_key": "CA_BACKUP_S3_SECRET_KEY",
    "archive_s3_access_key": "CA_ARCHIVE_S3_ACCESS_KEY",
    "archive_s3_secret_key": "CA_ARCHIVE_S3_SECRET_KEY",
}
# Only while a key is being replaced (docs/OPERATIONS.md sections 35 and 43).
OPTIONAL = {
    "ca_encryption_previous_keys": "CA_ENCRYPTION_PREVIOUS_KEYS",
    "ca_storage_previous_keys": "CA_STORAGE_PREVIOUS_KEYS",
}
# The name of the variable, the login, and how each program writes the address.
DATABASES = {
    "db_runtime_password": ("CA_DATABASE_URL", "cyberaudit_runtime", "postgresql+psycopg"),
    "db_worker_password": ("CA_DATABASE_URL", "cyberaudit_worker", "postgresql+psycopg"),
    "db_migrator_password": ("CA_DATABASE_URL", "cyberaudit_migrator", "postgresql+psycopg"),
    "db_backup_password": ("CA_BACKUP_DATABASE_URL", "cyberaudit_backup", "postgresql"),
    "db_basebackup_password": (
        "CA_BACKUP_REPLICATION_URL",
        "cyberaudit_basebackup",
        "postgresql",
    ),
}


def environment(directory: Path) -> dict[str, str]:
    """The variables that the secret files stand for."""

    def read(path: Path) -> str:
        value = path.read_text(encoding="utf-8").strip()
        if not value:
            sys.exit(f"secret {path.name} is empty: fill in the file, then start again")
        return value

    out: dict[str, str] = {}
    files = {p.name: p for p in sorted(directory.iterdir())} if directory.is_dir() else {}
    for name, variable in VARIABLES.items():
        if name in files:
            out[variable] = read(files[name])
    for name, variable in OPTIONAL.items():
        if name in files and (value := files[name].read_text(encoding="utf-8").strip()):
            out[variable] = value
    if "redis_password" in files:
        out["CA_REDIS_URL"] = (
            f"redis://:{quote(read(files['redis_password']), safe='')}@redis:6379/0"
        )
    if "pg_admin_password" in files:
        # The one job that creates the roles: it sets the three passwords from the files.
        admin = quote(read(files["pg_admin_password"]), safe="")
        out["CA_DB_ADMIN_URL"] = f"postgresql+psycopg://postgres:{admin}@postgres:5432/cyberaudit"
        for role in ("migrator", "runtime", "worker"):
            path = files[f"db_{role}_password"]
            read(path)
            out[f"CA_DB_{role.upper()}_PASSWORD_FILE"] = str(path)
        return out
    logins = [
        name
        for name in ("db_runtime_password", "db_worker_password", "db_migrator_password")
        if name in files
    ]
    if len(logins) > 1:
        sys.exit(f"a process has one database login, not {len(logins)}: {', '.join(logins)}")
    for name, (variable, login, scheme) in DATABASES.items():
        if name in files:
            out[variable] = (
                f"{scheme}://{login}:{quote(read(files[name]), safe='')}@postgres:5432/cyberaudit"
            )
    return out


def main(argv: list[str]) -> None:
    if len(argv) < 2 or argv[0] != "--":
        sys.exit("usage: with_secrets.py -- <command> [argument ...]")
    os.environ.update(environment(Path(os.environ.get("CA_SECRETS_DIR", "/run/secrets"))))
    os.execvp(argv[1], argv[1:])  # noqa: S606 - the command of compose.yml, no shell


if __name__ == "__main__":
    main(sys.argv[1:])
