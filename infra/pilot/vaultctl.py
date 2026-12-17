#!/usr/bin/env python3
"""CYBERAUDIT PRO pilot — Vault bootstrap and administration (Sprint 06.3).

Runs on the pilot host (the administration bastion), standard library only. It talks
to Vault over TLS at its address on the internal "secrets" network; Vault publishes
no port.

    vaultctl.py tls                   # Vault server certificate (pilot CA, once)
    vaultctl.py init                  # initialise, unseal, mounts, audit, policies,
                                      # AppRoles, administrators; imports the existing
                                      # pilot secrets (encryption keys must not change)
    vaultctl.py unseal KEYFILE... [--node N]  # custodians, after a node restart (3 of 5),
                                      # applied to every raft node that is sealed
    vaultctl.py cluster --user USER   # raft peers, leader, autopilot, seal state per node
    vaultctl.py tls-node NODE --user USER           # node certificate from the PKI
    vaultctl.py remove-peer NODE_ID                 # drop a lost node (break-glass)
    vaultctl.py rekey KEYFILE... [--pgp PUB...]     # new key shares (quorum)
    vaultctl.py db                    # database secrets engine (PostgreSQL must be up)
    vaultctl.py finalize              # revoke the initial root token, delete the
                                      # legacy secret files
    vaultctl.py login USER [--code N] # administrator login: password + TOTP
    vaultctl.py call METHOD PATH [JSON] --user USER
    vaultctl.py secret-id SERVICE --user USER       # rotate a service secret ID
    vaultctl.py snapshot OUT --user USER
    vaultctl.py rotate-db ROLE --user USER          # controlled DB password rotation
    vaultctl.py mfa-reset TARGET --user USER        # lost MFA device of another admin
    vaultctl.py generate-root KEYFILE...            # break-glass (quorum)
    vaultctl.py escrow                              # DR kit for the custodians
    vaultctl.py dr-vault SNAPSHOT [--container C]   # restore a snapshot on a NEW Vault
    vaultctl.py dr-db --phase reconnect|static      # DB engine on a NEW PostgreSQL

Pilot limitation (docs/OPERATIONS.md §15): the five unseal key shares, the
administrators' initial passwords and their TOTP enrolment URLs are written under
secrets/custodians/ on this one host. In a real deployment each share goes to a
different custodian and each TOTP secret only to its owner's authenticator app.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SECRETS = HERE / "secrets"
CUSTODIANS = SECRETS / "custodians"
APPROLE_DIR = SECRETS / "approle"
VAULT_TLS = SECRETS / "vault-tls"
CA_CERT = SECRETS / "pilot_ca.crt"
# Sprint 06.4 (R30): the three raft nodes. Administrative calls go to the first node
# that answers (a standby forwards to the active node); unseal goes to every node.
NODES = {
    "vault": "https://172.31.250.10:8200",
    "vault-2": "https://172.31.250.11:8200",
    "vault-3": "https://172.31.250.12:8200",
}
ADDRS = [a.strip() for a in os.environ.get("VAULT_ADDR", ",".join(NODES.values())).split(",")]
ADDR = ADDRS[0]
ROOT_TOKEN_FILE = CUSTODIANS / "root_token.initial"
ADMIN_CIDR = os.environ.get("VAULT_ADMIN_CIDR", "172.31.250.1/32")  # the bastion

APP_UID = 10001  # user "app" of the application image
BACKUP_UID = 1000
VAULT_UID, VAULT_GID = 100, 1000

# service -> (policy, address or CIDR on the secrets network, uid that reads the files)
SERVICES: dict[str, tuple[str, str, int]] = {
    "api": ("svc-api", "172.31.250.21", APP_UID),
    "worker": ("svc-worker", "172.31.250.22", APP_UID),
    "beat": ("svc-worker", "172.31.250.23", APP_UID),
    "migrate": ("svc-migrate", "172.31.250.24", APP_UID),
    "db-roles": ("svc-dbroles", "172.31.250.25", APP_UID),
    "secrets-agent": ("svc-render", "172.31.250.30", 0),
    "archive-agent": ("svc-archive-render", "172.31.250.31", 0),
    "archive-init": ("svc-archive-init", "172.31.250.32", APP_UID),
    "archive-watch": ("svc-archive-watch", "172.31.250.33", APP_UID),  # Sprint 06.4 (R31)
    "backup": ("svc-backup", "172.31.250.40/31", BACKUP_UID),  # .40 one-shot, .41 scheduler
    "wal-shipper": ("svc-walship", "172.31.250.42", 70),  # Sprint 06.5 (postgres uid)
}

ADMINS = {"infra-alice": "admin-infra", "infra-dan": "admin-infra", "dba-bob": "admin-dba"}

STATIC_DB_ROLES = {
    "migrator": "cyberaudit_migrator",
    "runtime": "cyberaudit_runtime",
    "worker": "cyberaudit_worker",
    "backup": "cyberaudit_backup",
    "basebackup": "cyberaudit_basebackup",  # REPLICATION only (Sprint 06.5)
    "monitor": "cyberaudit_monitor",
}


class VaultError(Exception):
    pass


def _ctx() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(CA_CERT))


def api_at(addr: str, method: str, path: str, body: Any = None,
           token: str | None = None) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{addr}/v1/{path}", data=data, method=method)  # noqa: S310
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-Vault-Token", token)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=_ctx())
    )
    try:
        with opener.open(req, timeout=30) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        try:
            errors = json.loads(detail).get("errors", [])
        except json.JSONDecodeError:
            errors = [detail[:200]]
        raise VaultError(f"{method} {path}: HTTP {exc.code} {errors}") from None
    return json.loads(raw) if raw.strip() else None


def api(method: str, path: str, body: Any = None, token: str | None = None) -> Any:
    """First node that answers; a lost or sealed (503) node is skipped. Calls that
    concern one node (unseal, seal-status of a node) use api_at."""
    global ADDR
    last: Exception | None = None
    for addr in [ADDR, *[a for a in ADDRS if a != ADDR]]:
        try:
            out = api_at(addr, method, path, body, token)
            ADDR = addr
            return out
        except VaultError as exc:
            if "HTTP 503" not in str(exc):
                raise
            last = exc
        except (urllib.error.URLError, OSError) as exc:
            last = exc
    raise VaultError(f"no Vault node answered: {last}")


def _write_secret(path: Path, value: str, uid: int = 0, gid: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
    with os.fdopen(fd, "w") as fh:
        fh.write(value)
    os.chown(tmp, uid, uid if gid is None else gid)
    os.chmod(tmp, 0o400)
    os.replace(tmp, path)


def _legacy(name: str, pem: bool = False) -> str:
    raw = (SECRETS / name).read_text()
    return raw.rstrip("\n") + "\n" if pem else raw.replace("\n", "").strip()


def _new() -> str:
    return secrets.token_urlsafe(32)


def root_token() -> str:
    return ROOT_TOKEN_FILE.read_text().strip()


def wait_for_vault(expect_initialized: bool | None = None, timeout: int = 60) -> dict[str, Any]:
    deadline = time.time() + timeout
    while True:
        try:
            out = api("GET", "sys/seal-status")
            if expect_initialized is None or out.get("initialized") == expect_initialized:
                return out
        except (VaultError, urllib.error.URLError, OSError):
            pass
        if time.time() > deadline:
            raise VaultError("Vault did not answer")
        time.sleep(1)


# --- tls ---------------------------------------------------------------------------
def cmd_tls(_: argparse.Namespace) -> None:
    """Vault's own server certificate, signed by the pilot CA before the CA key is
    moved into the Vault PKI (renewed later from the PKI, docs/OPERATIONS.md §15)."""
    key = SECRETS / "pilot_ca.key"
    if not key.exists():
        sys.exit("pilot CA key not on disk (already imported into Vault); renew from the PKI")
    VAULT_TLS.mkdir(parents=True, exist_ok=True, mode=0o750)
    ext = VAULT_TLS / "ext.cnf"
    ext.write_text(
        "subjectAltName=DNS:vault,IP:172.31.250.10,IP:172.31.251.10,IP:127.0.0.1\n"
        "extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
    )
    run = lambda *a: subprocess.run(a, check=True, capture_output=True)  # noqa: E731
    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out",
        str(VAULT_TLS / "vault.key"))
    run("openssl", "req", "-new", "-key", str(VAULT_TLS / "vault.key"), "-subj", "/CN=vault",
        "-out", str(VAULT_TLS / "vault.csr"))
    run("openssl", "x509", "-req", "-in", str(VAULT_TLS / "vault.csr"), "-CA", str(CA_CERT),
        "-CAkey", str(key), "-CAcreateserial", "-days", "365", "-sha256", "-extfile", str(ext),
        "-out", str(VAULT_TLS / "vault.crt"))
    shutil.copy(CA_CERT, VAULT_TLS / "ca.crt")
    for f in ("vault.csr", "ext.cnf"):
        (VAULT_TLS / f).unlink()
    os.chown(VAULT_TLS, VAULT_UID, VAULT_GID)
    for f in VAULT_TLS.iterdir():
        os.chown(f, VAULT_UID, VAULT_GID)
        os.chmod(f, 0o400 if f.suffix == ".key" else 0o444)
    print("vault TLS certificate written")


# --- init --------------------------------------------------------------------------
def cmd_init(_: argparse.Namespace) -> None:
    status = wait_for_vault()
    if status.get("initialized"):
        sys.exit("Vault is already initialised")
    out = api("PUT", "sys/init", {"secret_shares": 5, "secret_threshold": 3})
    for i, share in enumerate(out["keys_base64"], 1):
        _write_secret(CUSTODIANS / f"unseal_key_{i}", share + "\n")
    _write_secret(ROOT_TOKEN_FILE, out["root_token"] + "\n")
    print("initialised: 5 key shares (threshold 3) written for the custodians")
    for i in (1, 2, 3):
        api("PUT", "sys/unseal", {"key": (CUSTODIANS / f"unseal_key_{i}").read_text().strip()})
    tok = root_token()
    configure(tok)


def configure(tok: str) -> None:
    # Audit first: from here on every request is recorded (HMAC-ed values). Two
    # devices; if all audit devices fail Vault refuses requests (fail-closed).
    api("PUT", "sys/audit/stdout", {"type": "file", "options": {"file_path": "stdout"}}, tok)
    api("PUT", "sys/audit/file", {"type": "file", "options": {
        "file_path": "/vault/logs/audit.log", "mode": "0600"}}, tok)
    api("POST", "sys/mounts/cyberaudit", {"type": "kv", "options": {"version": "2"}}, tok)
    api("POST", "cyberaudit/config", {"max_versions": 20}, tok)
    api("POST", "sys/mounts/pki", {"type": "pki", "config": {"max_lease_ttl": "87600h"}}, tok)
    api("POST", "sys/mounts/database", {"type": "database"}, tok)
    api("POST", "sys/auth/approle", {"type": "approle"}, tok)
    api("POST", "sys/auth/userpass", {"type": "userpass"}, tok)
    import_kv(tok)
    configure_pki(tok)
    for f in sorted((HERE / "vault" / "policies").glob("*.hcl")):
        api("PUT", f"sys/policies/acl/{f.stem}", {"policy": f.read_text()}, tok)
    configure_approles(tok)
    configure_admins(tok)
    print("Vault configured")


def import_kv(tok: str) -> None:
    kv = {
        "app": {
            "encryption_key": _legacy("ca_encryption_key"),
            "storage_encryption_key": _legacy("ca_storage_encryption_key"),
            "task_signing_key": _legacy("task_signing_key"),
            "agent_ca_key": _legacy("agent_ca_key", pem=True),
        },
        "app-gateway": {
            "secret": _legacy("agent_gateway_secret"),
            "ca_cert": _legacy("agent_ca_cert", pem=True),
        },
        "redis": {"app_password": _legacy("redis_password_app"), "monitor_password": _new()},
        "s3/app": {"access_key": _legacy("s3_access_key"), "secret_key": _legacy("s3_secret_key")},
        "s3/backup-reader": {"access_key": "backup-" + secrets.token_hex(8), "secret_key": _new()},
        "s3/archive-backup": {"access_key": "arch-bk-" + secrets.token_hex(8), "secret_key": _new()},
        "s3/archive-logs": {"access_key": "arch-log-" + secrets.token_hex(8), "secret_key": _new()},
        "archive/admin": {"access_key": "arch-admin-" + secrets.token_hex(8), "secret_key": _new()},
        "archive/reader": {"access_key": "arch-read-" + secrets.token_hex(8), "secret_key": _new()},
        "backup": {"passphrase": _legacy("backup_passphrase")},
        "postgres/superuser": {"password": _legacy("pg_admin_password")},
        "postgres/vault-root": {"password": _new()},
        "smtp": {"username": "cyberaudit-relay", "password": _new()},
        "logs/gateway": {
            "vector_password": _new(),
            "ops_password": _new(),
            "audit_password": _new(),
            "prometheus_password": _new(),
        },
    }
    for path, data in kv.items():
        api("POST", f"cyberaudit/data/{path}", {"data": data}, tok)
    print(f"{len(kv)} secret paths written (values not shown)")


def configure_pki(tok: str) -> None:
    key = SECRETS / "pilot_ca.key"
    bundle = key.read_text() + CA_CERT.read_text()
    api("POST", "pki/config/ca", {"pem_bundle": bundle}, tok)
    api("POST", "pki/config/urls", {"issuing_certificates": [f"{ADDR}/v1/pki/ca"]}, tok)
    common = {"key_type": "ec", "key_bits": 256, "allow_bare_domains": True,
              "allow_subdomains": False, "allow_glob_domains": False, "allow_any_name": False,
              "enforce_hostnames": True, "server_flag": True, "client_flag": False,
              "require_cn": True, "no_store": False}
    api("POST", "pki/roles/internal", {**common, "allowed_domains": [
        "postgres", "redis", "object-storage", "vault", "loki", "loki-gateway",
        "mail-relay", "agent-gateway", "archive-storage", "prometheus", "alertmanager"],
        "allow_ip_sans": True, "allow_localhost": True, "max_ttl": "2160h"}, tok)
    api("POST", "pki/roles/edge", {**common, "allowed_domains": ["localhost", "pilot.cyberaudit.test"],
        "allow_localhost": True, "allow_ip_sans": True, "max_ttl": "720h"}, tok)
    print("PKI: pilot CA imported, roles internal and edge")


def _cidr(addr: str) -> str:
    return addr if "/" in addr else f"{addr}/32"


def configure_approles(tok: str) -> None:
    for name, (policy, ip, uid) in SERVICES.items():
        api("POST", f"auth/approle/role/{name}", {
            "token_policies": [policy], "token_ttl": "15m", "token_max_ttl": "1h",
            "secret_id_ttl": "720h", "secret_id_num_uses": 0,
            "secret_id_bound_cidrs": [_cidr(ip)], "token_bound_cidrs": [_cidr(ip)],
        }, tok)
        role_id = api("GET", f"auth/approle/role/{name}/role-id", token=tok)["data"]["role_id"]
        secret_id = api("POST", f"auth/approle/role/{name}/secret-id", {}, tok)["data"]["secret_id"]
        _write_secret(APPROLE_DIR / name / "role_id", role_id + "\n", uid)
        _write_secret(APPROLE_DIR / name / "secret_id", secret_id + "\n", uid)
    print(f"{len(SERVICES)} AppRoles (one per service, bound to its address)")


def configure_admins(tok: str) -> None:
    auths = api("GET", "sys/auth", token=tok)["data"]
    accessor = auths["userpass/"]["accessor"]
    method = api("POST", "identity/mfa/method/totp", {
        "issuer": "CyberAudit-Pilot-Vault", "period": 30, "key_size": 20, "algorithm": "SHA1",
        "digits": 6, "skew": 1, "max_validation_attempts": 5}, tok)["data"]["method_id"]
    (CUSTODIANS / "totp_method_id").write_text(method + "\n")
    api("POST", "identity/mfa/login-enforcement/admins", {
        "mfa_method_ids": [method], "auth_method_accessors": [accessor]}, tok)
    for user, policy in ADMINS.items():
        password = _new()
        api("POST", f"auth/userpass/users/{user}", {
            "password": password, "token_policies": [policy], "token_ttl": "1h",
            "token_max_ttl": "4h", "token_bound_cidrs": [ADMIN_CIDR],
            "token_type": "service"}, tok)
        entity = api("POST", "identity/entity", {"name": user, "metadata": {"role": policy}},
                     tok)["data"]["id"]
        api("POST", "identity/entity-alias", {"name": user, "canonical_id": entity,
                                              "mount_accessor": accessor}, tok)
        enrol = api("POST", "identity/mfa/method/totp/admin-generate",
                    {"method_id": method, "entity_id": entity}, tok)["data"]
        _write_secret(CUSTODIANS / "admins" / f"{user}.password", password + "\n")
        _write_secret(CUSTODIANS / "admins" / f"{user}.totp", enrol["url"] + "\n")
    print(f"{len(ADMINS)} administrators (userpass + mandatory TOTP)")


# --- database engine -----------------------------------------------------------------
def cmd_db(args: argparse.Namespace) -> None:
    tok = root_token() if ROOT_TOKEN_FILE.exists() else admin_token(args.user)
    vroot = api("GET", "cyberaudit/data/postgres/vault-root", token=tok)["data"]["data"]["password"]
    if args.existing_cluster:
        # A cluster initialised before Sprint 06.3 lacks the roles that
        # postgres-init/10-roles.sh creates on a new one. Local peer login (no network
        # password); the SQL, with the initial vault_root password, goes on stdin.
        sql = f"""
DO $$BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cyberaudit_monitor') THEN
    CREATE ROLE cyberaudit_monitor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOREPLICATION CONNECTION LIMIT 3;
    GRANT pg_monitor TO cyberaudit_monitor;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cyberaudit_basebackup') THEN
    CREATE ROLE cyberaudit_basebackup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
      REPLICATION CONNECTION LIMIT 2;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_root') THEN
    CREATE ROLE vault_root LOGIN SUPERUSER CONNECTION LIMIT 5;
  END IF;
END$$;
GRANT CONNECT ON DATABASE cyberaudit TO cyberaudit_monitor;
ALTER ROLE vault_root PASSWORD '{vroot}';
"""
        subprocess.run(
            ["docker", "compose", "-f", str(HERE / "compose.yml"), "exec", "-T", "-u",
             "postgres", "postgres", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-d", "cyberaudit"],
            input=sql.encode(), check=True)
        print("existing cluster: roles cyberaudit_monitor and vault_root present")
    api("POST", "database/config/cyberaudit", {
        "plugin_name": "postgresql-database-plugin",
        "connection_url": "postgresql://{{username}}:{{password}}@postgres:5432/cyberaudit"
                          "?sslmode=verify-full&sslrootcert=/vault/tls/ca.crt",
        "username": "vault_root", "password": vroot,
        "password_authentication": "scram-sha-256",
        "allowed_roles": ["bootstrap", "dba", "breakglass", *STATIC_DB_ROLES],
        "verify_connection": True,
    }, tok)
    # From now on only Vault knows the password of vault_root.
    api("POST", "database/rotate-root/cyberaudit", {}, tok)
    for name, pg_role in STATIC_DB_ROLES.items():
        api("POST", f"database/static-roles/{name}", {
            "db_name": "cyberaudit", "username": pg_role, "rotation_period": "8760h"}, tok)
    revoke = [
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}';",
        'REASSIGN OWNED BY "{{name}}" TO cyberaudit_owner;',
        'DROP OWNED BY "{{name}}";',
        'DROP ROLE IF EXISTS "{{name}}";',
    ]
    dynamic = {
        # Role bootstrap job only (db-roles), 15 minutes.
        "bootstrap": (["CREATE ROLE \"{{name}}\" WITH LOGIN SUPERUSER PASSWORD '{{password}}' "
                       "VALID UNTIL '{{expiration}}';"], "15m", "30m"),
        # Individual DBA: read everything, monitoring, cancel sessions; no superuser.
        "dba": (["CREATE ROLE \"{{name}}\" WITH LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB "
                 "PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' CONNECTION LIMIT 3;",
                 'GRANT pg_read_all_data, pg_monitor, pg_signal_backend TO "{{name}}";',
                 'GRANT CONNECT ON DATABASE cyberaudit TO "{{name}}";'],
                "1h", "4h"),
        # Break-glass superuser, only through a quorum-generated root token.
        "breakglass": (["CREATE ROLE \"{{name}}\" WITH LOGIN SUPERUSER PASSWORD '{{password}}' "
                        "VALID UNTIL '{{expiration}}' CONNECTION LIMIT 2;"], "1h", "2h"),
    }
    for name, (creation, ttl, max_ttl) in dynamic.items():
        api("POST", f"database/roles/{name}", {
            "db_name": "cyberaudit", "creation_statements": creation,
            "revocation_statements": revoke, "default_ttl": ttl, "max_ttl": max_ttl}, tok)
    print("database engine: vault_root rotated; static roles "
          f"{', '.join(STATIC_DB_ROLES)}; dynamic roles {', '.join(dynamic)}")


def cmd_finalize(_: argparse.Namespace) -> None:
    tok = root_token()
    api("POST", "auth/token/revoke-self", {}, tok)
    ROOT_TOKEN_FILE.unlink()
    legacy = [
        "agent_ca_cert", "agent_ca_key", "agent_gateway_secret", "backup_passphrase",
        "ca_encryption_key", "ca_storage_encryption_key", "db_backup_password",
        "db_backup_password_job", "db_migrator_password", "db_runtime_password",
        "db_worker_password", "edge_tls.crt", "edge_tls.key", "pg_admin_password",
        "pg_admin_password_bootstrap", "pilot_ca.key", "pilot_ca.srl", "redis_password",
        "redis_password_app", "s3_access_key", "s3_config.json", "s3_secret_key",
        "task_signing_key",
    ]
    removed = 0
    for name in legacy:
        p = SECRETS / name
        if p.exists():
            size = p.stat().st_size
            with open(p, "r+b") as fh:  # best-effort overwrite before unlinking
                fh.write(secrets.token_bytes(size))
            p.unlink()
            removed += 1
    print(f"initial root token revoked; {removed} legacy secret files removed")


# --- administrators ------------------------------------------------------------------
def totp_now(url: str, at: float | None = None) -> str:
    """The code the administrator's authenticator shows (pilot test harness)."""
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    key = base64.b32decode(q["secret"][0] + "=" * (-len(q["secret"][0]) % 8))
    counter = int((at or time.time()) // int(q.get("period", ["30"])[0]))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def login(user: str, code: str | None = None) -> str:
    password = (CUSTODIANS / "admins" / f"{user}.password").read_text().strip()
    out = api("POST", f"auth/userpass/login/{user}", {"password": password})
    auth = out.get("auth") or {}
    req = auth.get("mfa_requirement")
    if auth.get("client_token") and not req:
        raise VaultError("login returned a token without MFA: enforcement missing")
    if not req:
        raise VaultError("no MFA requirement in the login answer")
    if code is None:
        code = totp_now((CUSTODIANS / "admins" / f"{user}.totp").read_text().strip())
    method = next(iter(req["mfa_constraints"].values()))["any"][0]["id"]
    out = api("POST", "sys/mfa/validate", {
        "mfa_request_id": req["mfa_request_id"], "mfa_payload": {method: [code]}})
    return out["auth"]["client_token"]


def admin_token(user: str | None) -> str:
    if not user:
        sys.exit("--user is required (root token revoked)")
    session = CUSTODIANS / "session" / f"{user}.token"
    if session.exists():
        tok = session.read_text().strip()
        try:
            api("GET", "auth/token/lookup-self", token=tok)
            return tok
        except VaultError:
            session.unlink()
    tok = login(user)
    _write_secret(session, tok + "\n")
    return tok


def cmd_login(args: argparse.Namespace) -> None:
    tok = login(args.user, args.code)
    _write_secret(CUSTODIANS / "session" / f"{args.user}.token", tok + "\n")
    info = api("GET", "auth/token/lookup-self", token=tok)["data"]
    print(json.dumps({"user": args.user, "policies": info["policies"], "ttl": info["ttl"]}))


def cmd_call(args: argparse.Namespace) -> None:
    if args.breakglass:
        tok = BREAKGLASS_TOKEN_FILE.read_text().strip()
    else:
        tok = root_token() if args.root else admin_token(args.user)
    body = json.loads(args.body) if args.body else None
    print(json.dumps(api(args.method, args.path, body, tok), indent=1))


def cmd_secret_id(args: argparse.Namespace) -> None:
    """New secret ID for a service; every other secret ID of that role is destroyed."""
    tok = admin_token(args.user)
    _policy, _ip, uid = SERVICES[args.service]
    base = f"auth/approle/role/{args.service}"
    new = api("POST", f"{base}/secret-id", {}, tok)["data"]
    _write_secret(APPROLE_DIR / args.service / "secret_id", new["secret_id"] + "\n", uid)
    listed = api("LIST", f"{base}/secret-id", token=tok) or {}
    destroyed = 0
    for accessor in (listed.get("data") or {}).get("keys", []):
        if accessor != new["secret_id_accessor"]:
            api("POST", f"{base}/secret-id-accessor/destroy", {"secret_id_accessor": accessor}, tok)
            destroyed += 1
    print(f"secret ID of {args.service} rotated; {destroyed} previous secret ID(s) destroyed")


# Consumers restarted after a controlled rotation (they read credentials at start).
ROTATION_CONSUMERS = {
    "runtime": ["api"],
    "worker": ["worker", "beat"],
    "migrator": [],
    "backup": [],
    "basebackup": [],
    "monitor": ["secrets-agent", "pg-exporter"],
}


def compose(*a: str) -> None:
    subprocess.run(["docker", "compose", "-f", str(HERE / "compose.yml"), *a], check=True)


def cmd_rotate_db(args: argparse.Namespace) -> None:
    """Controlled rotation of a database login: Vault sets a new password, then the
    services that use it are recreated (they read it at start)."""
    tok = admin_token(args.user)
    started = time.time()
    api("POST", f"database/rotate-role/{args.role}", {}, tok)
    for svc in ROTATION_CONSUMERS[args.role]:
        compose("up", "-d", "--no-deps", "--force-recreate", "--wait", svc)
    print(json.dumps({"rotated": args.role, "restarted": ROTATION_CONSUMERS[args.role],
                      "seconds": round(time.time() - started, 1)}))


def cmd_mfa_reset(args: argparse.Namespace) -> None:
    """Lost MFA device of another administrator: destroy the TOTP secret, enrol a new
    one (handed to its owner over a separate channel). Done by a different admin."""
    if args.user == args.target:
        sys.exit("an administrator cannot reset their own MFA")
    tok = admin_token(args.user)
    method = (CUSTODIANS / "totp_method_id").read_text().strip()
    entity = api("GET", f"identity/entity/name/{args.target}", token=tok)["data"]["id"]
    api("POST", "identity/mfa/method/totp/admin-destroy",
        {"method_id": method, "entity_id": entity}, tok)
    enrol = api("POST", "identity/mfa/method/totp/admin-generate",
                {"method_id": method, "entity_id": entity}, tok)["data"]
    _write_secret(CUSTODIANS / "admins" / f"{args.target}.totp", enrol["url"] + "\n")
    print(f"MFA of {args.target} reset by {args.user}: old secret destroyed, new enrolment issued")


def cmd_snapshot(args: argparse.Namespace) -> None:
    tok = admin_token(args.user)
    req = urllib.request.Request(f"{ADDR}/v1/sys/storage/raft/snapshot")  # noqa: S310
    req.add_header("X-Vault-Token", tok)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=_ctx()))
    with opener.open(req, timeout=120) as resp, open(args.out, "wb") as fh:
        shutil.copyfileobj(resp, fh)
    print(f"snapshot written: {args.out}")


def _share(path: str) -> str:
    """A key share file. ``unseal_key_N.pgp`` is a share encrypted to custodian N's
    OpenPGP key (after a rekey with --pgp): custodian N decrypts it with their own key.
    Pilot simulation: each custodian's keyring is secrets/custodians/pgp/custodian-N."""
    f = Path(path)
    if f.suffix != ".pgp":
        return f.read_text().strip()
    n = f.stem.rsplit("_", 1)[-1]
    home = CUSTODIANS / "pgp" / f"custodian-{n}"
    raw = base64.b64decode(f.read_text().strip())
    out = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--quiet", "-d"],
                         input=raw, capture_output=True, check=False)
    if out.returncode != 0:
        raise VaultError(f"share {f.name}: custodian {n} could not decrypt it")
    return out.stdout.decode().strip()


def cmd_unseal(args: argparse.Namespace) -> None:
    """Every node is sealed independently: each custodian's share goes to each node
    (Sprint 06.4/R30). A node that is down is reported and skipped."""
    nodes = {args.node: NODES[args.node]} if args.node else NODES
    for name, addr in nodes.items():
        try:
            st = api_at(addr, "GET", "sys/seal-status")
        except (VaultError, urllib.error.URLError, OSError) as exc:
            print(json.dumps({"node": name, "error": type(exc).__name__}))
            continue
        out = st
        for f in args.keys:
            if not out.get("sealed"):
                break
            out = api_at(addr, "PUT", "sys/unseal", {"key": _share(f)})
        print(json.dumps({"node": name, "sealed": out["sealed"], "progress": out["progress"],
                          "t": out["t"]}))


def cmd_cluster(args: argparse.Namespace) -> None:
    """Raft peers, the leader, autopilot health and each node's seal state."""
    tok = admin_token(args.user)
    nodes = {}
    for name, addr in NODES.items():
        try:
            st = api_at(addr, "GET", "sys/seal-status")
            nodes[name] = {"sealed": st.get("sealed"), "initialized": st.get("initialized")}
        except (VaultError, urllib.error.URLError, OSError) as exc:
            nodes[name] = {"error": type(exc).__name__}
    peers = api("GET", "sys/storage/raft/configuration", token=tok)["data"]["config"]["servers"]
    auto = api("GET", "sys/storage/raft/autopilot/state", token=tok)["data"]
    print(json.dumps({
        "nodes": nodes,
        "peers": [{"id": p["node_id"], "leader": p["leader"], "voter": p["voter"]} for p in peers],
        "healthy": auto.get("healthy"), "failure_tolerance": auto.get("failure_tolerance"),
        "leader": auto.get("leader"),
    }, indent=1))


def cmd_tls_node(args: argparse.Namespace) -> None:
    """Server certificate of one raft node from the Vault PKI (role internal): CN and
    DNS name "vault" (the retry_join TLS server name), IP SANs of that node only.
    Written to secrets/vault-tls[-N]/; the node reads it at start (restart it)."""
    tok = admin_token(args.user)
    n = {"vault": 0, "vault-2": 1, "vault-3": 2}[args.node]
    ips = f"172.31.250.1{n},172.31.251.1{n},127.0.0.1"
    out = api("POST", "pki/issue/internal",
              {"common_name": "vault", "ip_sans": ips, "ttl": args.ttl}, tok)["data"]
    d = SECRETS / ("vault-tls" if n == 0 else f"vault-tls-{n + 1}")
    d.mkdir(parents=True, exist_ok=True, mode=0o750)
    for name, value, mode in (("vault.crt", out["certificate"] + "\n" + out["issuing_ca"] + "\n", 0o444),
                              ("vault.key", out["private_key"] + "\n", 0o400),
                              ("ca.crt", CA_CERT.read_text(), 0o444)):
        tmp = d / (name + ".tmp")
        tmp.write_text(value)
        os.chown(tmp, VAULT_UID, VAULT_GID)
        os.chmod(tmp, mode)
        os.replace(tmp, d / name)
    os.chown(d, VAULT_UID, VAULT_GID)
    print(json.dumps({"node": args.node, "serial": out["serial_number"], "ip_sans": ips,
                      "dir": str(d.relative_to(HERE))}))


def cmd_service_add(args: argparse.Namespace) -> None:
    """Add one service to a running Vault (Sprint 06.4): its policy (from
    vault/policies/<policy>.hcl), its AppRole bound to its address, its credential
    files. Policies and role definitions need the break-glass quorum (the
    administrators cannot create them: no self-escalation)."""
    policy, ip, uid = SERVICES[args.service]
    tok = _privileged_token()
    api("PUT", f"sys/policies/acl/{policy}",
        {"policy": (HERE / "vault" / "policies" / f"{policy}.hcl").read_text()}, tok)
    api("POST", f"auth/approle/role/{args.service}", {
        "token_policies": [policy], "token_ttl": "15m", "token_max_ttl": "1h",
        "secret_id_ttl": "720h", "secret_id_num_uses": 0,
        "secret_id_bound_cidrs": [_cidr(ip)], "token_bound_cidrs": [_cidr(ip)],
    }, tok)
    role_id = api("GET", f"auth/approle/role/{args.service}/role-id", token=tok)["data"]["role_id"]
    secret_id = api("POST", f"auth/approle/role/{args.service}/secret-id", {}, tok)["data"]["secret_id"]
    _write_secret(APPROLE_DIR / args.service / "role_id", role_id + "\n", uid)
    _write_secret(APPROLE_DIR / args.service / "secret_id", secret_id + "\n", uid)
    for extra in args.policy or []:
        api("PUT", f"sys/policies/acl/{extra}",
            {"policy": (HERE / "vault" / "policies" / f"{extra}.hcl").read_text()}, tok)
    print(json.dumps({"service": args.service, "policy": policy, "bound_to": ip,
                      "policies_updated": args.policy or []}))


def cmd_remove_peer(args: argparse.Namespace) -> None:
    """Remove a lost node from the raft configuration (it is rebuilt empty and joins
    again). Needs sudo on sys/storage/raft/remove-peer: break-glass token (quorum)."""
    tok = _privileged_token()
    api("POST", "sys/storage/raft/remove-peer", {"server_id": args.node_id}, tok)
    print(json.dumps({"removed": args.node_id}))


def cmd_rekey(args: argparse.Namespace) -> None:
    """New unseal key shares (5, threshold 3) from a quorum of the current ones.
    With --pgp, each new share is encrypted to one custodian's OpenPGP public key
    (one file per custodian, in order) and only that custodian can read it; the
    plaintext share never exists on this host. Without --pgp (pilot only) the shares
    are written to secrets/custodians/ like the initial ones. The old shares stop
    working when the rekey completes; a node that was down unseals with the new ones."""
    body: dict[str, Any] = {"secret_shares": 5, "secret_threshold": 3}
    if args.pgp:
        if len(args.pgp) != 5:
            sys.exit("--pgp needs one public key file per share (5)")
        body["pgp_keys"] = [base64.b64encode(Path(f).read_bytes()).decode() for f in args.pgp]
        body["backup"] = False
    try:
        api("DELETE", "sys/rekey/init")
    except VaultError:
        pass
    nonce = api("PUT", "sys/rekey/init", body)["nonce"]
    out: dict[str, Any] = {}
    for f in args.keys:
        out = api("PUT", "sys/rekey/update", {"key": _share(f), "nonce": nonce})
        if out.get("complete"):
            break
    if not out.get("complete"):
        api("DELETE", "sys/rekey/init")
        sys.exit("quorum not reached; rekey cancelled, the old shares stay valid")
    keys = out["keys_base64"]  # with pgp_keys: base64 of each OpenPGP-encrypted share
    # The new shares are written first (they exist nowhere else), then the old ones are
    # retired to escrow: snapshots taken before the rekey still need the OLD shares
    # after a restore, so they are kept until those backups have expired, not deleted.
    # Take a new snapshot right after the rekey.
    staging = CUSTODIANS / "rekey-new"
    for i, key in enumerate(keys, 1):
        _write_secret(staging / (f"unseal_key_{i}" + (".pgp" if args.pgp else "")), key + "\n")
    retired = CUSTODIANS / "retired" / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    retired.mkdir(parents=True, exist_ok=True, mode=0o700)
    for f in sorted(CUSTODIANS.glob("unseal_key_*")):
        os.replace(f, retired / f.name)
    for f in sorted(staging.iterdir()):
        os.replace(f, CUSTODIANS / f.name)
    staging.rmdir()
    print(json.dumps({"rekeyed": True, "shares": len(keys), "threshold": 3,
                      "pgp_encrypted": bool(args.pgp),
                      "old_shares_retired_to": str(retired.relative_to(HERE))}))


def cmd_generate_root(args: argparse.Namespace) -> None:
    """Break-glass: a root token from a quorum of custodians. Alerted from the audit
    log (sys/generate-root); revoke it as soon as the emergency is over.

    Refused while a break-glass token is outstanding (Sprint 06.4 finding: a second
    generation overwrote the file and left the first token valid but unknown)."""
    if (CUSTODIANS / "breakglass_root_token").exists():
        sys.exit("a break-glass root token is outstanding: revoke it first "
                 "(vaultctl.py revoke-breakglass)")
    otp = api("PUT", "sys/generate-root/attempt", {})["otp"]
    nonce = api("GET", "sys/generate-root/attempt")["nonce"]
    out: dict[str, Any] = {}
    for f in args.keys:
        out = api("PUT", "sys/generate-root/update", {"key": _share(f), "nonce": nonce})
        if out.get("complete"):
            break
    if not out.get("complete"):
        api("DELETE", "sys/generate-root/attempt")
        sys.exit("quorum not reached; attempt cancelled")
    encoded = base64.b64decode(out["encoded_token"] + "=" * (-len(out["encoded_token"]) % 4))
    token = bytes(a ^ b for a, b in zip(encoded, otp.encode(), strict=False)).decode()
    _write_secret(CUSTODIANS / "breakglass_root_token", token + "\n")
    print("break-glass root token written to secrets/custodians/breakglass_root_token; "
          "revoke it after use: vaultctl.py revoke-breakglass")


def cmd_revoke_breakglass(args: argparse.Namespace) -> None:
    """Revoke the outstanding break-glass token. ``--all-root``: first revoke every
    other token carrying the root policy (found by accessor), e.g. a break-glass token
    whose value was lost; the list of revoked accessors is printed."""
    path = CUSTODIANS / "breakglass_root_token"
    tok = path.read_text().strip()
    if getattr(args, "all_root", False):
        me = api("GET", "auth/token/lookup-self", token=tok)["data"]["accessor"]
        revoked = []
        for acc in api("LIST", "auth/token/accessors", token=tok)["data"]["keys"]:
            if acc == me:
                continue
            info = api("POST", "auth/token/lookup-accessor", {"accessor": acc}, tok)["data"]
            if "root" in (info.get("policies") or []):
                api("POST", "auth/token/revoke-accessor", {"accessor": acc}, tok)
                revoked.append({"accessor": acc, "display_name": info.get("display_name"),
                                "creation_time": info.get("creation_time")})
        print(json.dumps({"other_root_tokens_revoked": revoked}))
    api("POST", "auth/token/revoke-self", {}, tok)
    try:
        api("GET", "auth/token/lookup-self", token=tok)
        sys.exit("break-glass token still valid after revocation")
    except VaultError:
        pass
    path.unlink()
    print("break-glass root token revoked and removed")


BREAKGLASS_TOKEN_FILE = CUSTODIANS / "breakglass_root_token"
DR_KIT = CUSTODIANS / "dr-kit"


def _privileged_token() -> str:
    """The break-glass token if one is outstanding, else the initial root token."""
    if BREAKGLASS_TOKEN_FILE.exists():
        return BREAKGLASS_TOKEN_FILE.read_text().strip()
    return root_token()


def cmd_escrow(_: argparse.Namespace) -> None:
    """Disaster-recovery kit, kept offline by the custodians (Sprint 06.3): the backup
    passphrase and the read-only archive credential. Both live in Vault, and Vault
    itself is restored from an encrypted backup: without this kit a lost Vault cannot
    be recovered. Together with 3 unseal key shares it is all a DR needs."""
    tok = _privileged_token()
    kv = {k: api("GET", f"cyberaudit/data/{k}", token=tok)["data"]["data"]
          for k in ("backup", "archive/reader")}
    _write_secret(DR_KIT / "backup_passphrase", kv["backup"]["passphrase"] + "\n")
    _write_secret(DR_KIT / "archive_reader.env",
                  f"CA_ARCHIVE_S3_ACCESS_KEY={kv['archive/reader']['access_key']}\n"
                  f"CA_ARCHIVE_S3_SECRET_KEY={kv['archive/reader']['secret_key']}\n")
    print(f"DR kit written to {DR_KIT} (backup passphrase, archive read-only credential)")


def cmd_dr_vault(args: argparse.Namespace) -> None:
    """Restore a raft snapshot on a NEW, empty Vault: a throw-away initialisation (one
    key share, discarded), then a forced restore. Vault then holds the restored data and
    keyring and is sealed: unseal it with the original key shares (3 of 5)."""
    status = wait_for_vault()
    if status.get("initialized"):
        sys.exit("Vault is already initialised: dr-vault only runs on a new, empty Vault")
    temp = api("PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
    api("PUT", "sys/unseal", {"key": temp["keys_base64"][0]})
    for _ in range(60):
        try:
            if api("GET", "sys/leader", token=temp["root_token"]).get("is_self"):
                break
        except VaultError:
            pass
        time.sleep(1)
    data = Path(args.snapshot).read_bytes()
    req = urllib.request.Request(  # noqa: S310
        f"{ADDR}/v1/sys/storage/raft/snapshot-force", data=data, method="POST")
    req.add_header("X-Vault-Token", temp["root_token"])
    req.add_header("Content-Type", "application/octet-stream")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=_ctx()))
    with opener.open(req, timeout=120) as resp:
        resp.read()
    for _ in range(60):
        st = api("GET", "sys/seal-status")
        if st.get("sealed"):
            break
        time.sleep(1)
    # The running process keeps the throw-away seal configuration (1 share) in memory and
    # refuses the original shares ("invalid key size") until it is restarted and reads
    # the restored one (found in the DR drill of Sprint 06.3).
    if args.container:
        subprocess.run(["docker", "restart", args.container], check=True, capture_output=True)
        for _ in range(60):
            try:
                st = api("GET", "sys/seal-status")
                if st.get("n") and st.get("n") != 1:
                    break
            except (VaultError, OSError):
                pass
            time.sleep(1)
    print(json.dumps({"restored_bytes": len(data), "sealed": st.get("sealed"),
                      "threshold": st.get("t"), "shares": st.get("n")}))
    if st.get("n") == 1:
        print("restart the Vault process (it still holds the temporary seal configuration), then "
              "unseal with the original key shares: vaultctl.py unseal KEY KEY KEY")
    else:
        print("unseal with the original key shares: vaultctl.py unseal KEY KEY KEY")


def cmd_dr_db(args: argparse.Namespace) -> None:
    """After a restore on a NEW PostgreSQL cluster: the restored database engine still
    holds the old cluster's vault_root password. Reconnect with the initial password that
    postgres-init set from Vault, rotate it again, then give every static role a new
    password (the roles were created by db-roles; the dump holds no passwords).
    Break-glass token required (quorum). Two phases: ``reconnect`` before the db-roles
    job (which needs dynamic bootstrap credentials), ``static`` after it."""
    tok = _privileged_token()
    if args.phase == "static":
        for name in STATIC_DB_ROLES:
            api("POST", f"database/rotate-role/{name}", {}, tok)
        print(f"static roles {', '.join(STATIC_DB_ROLES)} rotated on the new cluster")
        return
    vroot = api("GET", "cyberaudit/data/postgres/vault-root", token=tok)["data"]["data"]["password"]
    cfg = api("GET", "database/config/cyberaudit", token=tok)["data"]
    api("POST", "database/config/cyberaudit", {
        "plugin_name": cfg["plugin_name"],
        "connection_url": cfg["connection_details"]["connection_url"],
        "username": "vault_root", "password": vroot,
        "password_authentication": "scram-sha-256",
        "allowed_roles": cfg["allowed_roles"], "verify_connection": True,
    }, tok)
    api("POST", "database/rotate-root/cyberaudit", {}, tok)
    print("database engine reconnected to the new cluster; vault_root rotated")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("tls")
    sub.add_parser("init")
    cl = sub.add_parser("cluster")
    cl.add_argument("--user", required=True)
    tn = sub.add_parser("tls-node")
    tn.add_argument("node", choices=sorted(NODES))
    tn.add_argument("--user", required=True)
    tn.add_argument("--ttl", default="1440h")
    sa = sub.add_parser("service-add")
    sa.add_argument("service", choices=sorted(SERVICES))
    sa.add_argument("--policy", nargs="*", help="other policies to (re)write from vault/policies/")
    rp = sub.add_parser("remove-peer")
    rp.add_argument("node_id")
    rk = sub.add_parser("rekey")
    rk.add_argument("keys", nargs="+")
    rk.add_argument("--pgp", nargs="*", default=None)
    u = sub.add_parser("unseal")
    u.add_argument("--node", choices=sorted(NODES))
    u.add_argument("keys", nargs="+")
    d = sub.add_parser("db")
    d.add_argument("--user")
    d.add_argument("--existing-cluster", action="store_true")
    sub.add_parser("finalize")
    lg = sub.add_parser("login")
    lg.add_argument("user")
    lg.add_argument("--code")
    c = sub.add_parser("call")
    c.add_argument("method")
    c.add_argument("path")
    c.add_argument("body", nargs="?")
    c.add_argument("--user")
    c.add_argument("--root", action="store_true")
    c.add_argument("--breakglass", action="store_true")
    s = sub.add_parser("secret-id")
    s.add_argument("service", choices=sorted(SERVICES))
    s.add_argument("--user", required=True)
    sn = sub.add_parser("snapshot")
    sn.add_argument("out")
    sn.add_argument("--user", required=True)
    rd = sub.add_parser("rotate-db")
    rd.add_argument("role", choices=sorted(ROTATION_CONSUMERS))
    rd.add_argument("--user", required=True)
    mr = sub.add_parser("mfa-reset")
    mr.add_argument("target")
    mr.add_argument("--user", required=True)
    g = sub.add_parser("generate-root")
    g.add_argument("keys", nargs="+")
    rb = sub.add_parser("revoke-breakglass")
    rb.add_argument("--all-root", action="store_true",
                    help="also revoke every other root-policy token (by accessor)")
    sub.add_parser("escrow")
    dv = sub.add_parser("dr-vault")
    dv.add_argument("snapshot")
    dv.add_argument("--container", help="Docker container of the new Vault, restarted after the restore")
    dd = sub.add_parser("dr-db")
    dd.add_argument("--phase", choices=["reconnect", "static"], required=True)
    args = p.parse_args()
    handler = {
        "tls": cmd_tls, "init": cmd_init, "unseal": cmd_unseal, "db": cmd_db,
        "finalize": cmd_finalize, "login": cmd_login, "call": cmd_call,
        "secret-id": cmd_secret_id, "snapshot": cmd_snapshot,
        "generate-root": cmd_generate_root, "rotate-db": cmd_rotate_db,
        "mfa-reset": cmd_mfa_reset, "revoke-breakglass": cmd_revoke_breakglass,
        "escrow": cmd_escrow, "dr-vault": cmd_dr_vault, "dr-db": cmd_dr_db,
        "cluster": cmd_cluster, "tls-node": cmd_tls_node, "remove-peer": cmd_remove_peer,
        "rekey": cmd_rekey, "service-add": cmd_service_add,
    }[args.cmd]
    try:
        handler(args)
    except VaultError as exc:
        sys.exit(f"vaultctl: {exc}")


if __name__ == "__main__":
    main()
