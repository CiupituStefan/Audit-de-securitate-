"""Runtime secret injection from HashiCorp Vault (Sprint 06.3).

Used as a container entrypoint, before the real command::

    python vault_env.py -- uvicorn app.main:app ...

It logs in with the service's own AppRole, reads exactly the secrets named in
``VAULT_SPEC`` and then replaces itself with the command (``execvpe``). The secrets
exist only in that process's environment or in files on a tmpfs: never in the
Compose file, the image, ``docker inspect`` or a command line.

The module uses the standard library only, so the same file also runs in the backup
image (no application dependencies).

Fail-closed: if Vault cannot be reached, is sealed, refuses the login, or any
secret or field is missing, the process exits with status 78 (EX_CONFIG) and the
command never starts. Error messages name the reference that failed (path and
field), never a value.

Environment:
  VAULT_ADDR            https URL of Vault (http is refused unless VAULT_ALLOW_HTTP=1,
                        which exists for the test suite)
  VAULT_CACERT          CA bundle that signed the Vault certificate
  VAULT_ROLE_ID_FILE    default /run/secrets/vault_role_id
  VAULT_SECRET_ID_FILE  default /run/secrets/vault_secret_id
  VAULT_KV_MOUNT        default "cyberaudit" (KV version 2)
  VAULT_SPEC_FILE       or a file with that JSON (versioned: it holds no values)
  VAULT_SPEC            JSON: {"env": {NAME: template}, "files": {PATH: {"value":
                        template, "mode": "0600", "uid": 70, "gid": 70}},
                        "token_file": PATH}  (optional: the job's own short-lived
                        Vault token, for jobs that call Vault themselves)

A template is literal text with references ``{{kv:<path>#<field>}}``,
``{{db:static-creds/<role>#<field>}}`` or ``{{db:creds/<role>#<field>}}``. Adding
``|url`` (``{{db:static-creds/runtime#password|url}}``) percent-encodes the value, for
URLs; ``|sha256`` gives the hex SHA-256 (Redis ACL files hold only the hash),
``|htpasswd`` the ``{SHA}`` form of htpasswd files (nginx, Mailpit).
(Double braces: Compose would interpolate ``${...}``.)

``--inherit-pid1`` runs the command with the environment of the container's main
process instead (for health checks; no Vault call, no new login).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

EX_CONFIG = 78
_REF = re.compile(
    r"\{\{(kv|db):([A-Za-z0-9_./-]+)#([A-Za-z0-9_.-]+)(\|url|\|sha256|\|htpasswd)?\}\}"
)


class VaultEnvError(Exception):
    """A failure that must stop the start-up. The message never contains a value."""


def _fail(message: str) -> None:
    sys.stderr.write(
        json.dumps({"level": "CRITICAL", "service": "vault-env", "message": message}) + "\n"
    )
    sys.exit(EX_CONFIG)


class _NodeDownError(VaultEnvError):
    """This node cannot answer (unreachable or sealed); another node may."""


class VaultClient:
    def __init__(self, addr: str, cacert: str | None, timeout: float = 10.0) -> None:
        # Sprint 06.4 (R30): VAULT_ADDR may list every node of the raft cluster, comma
        # separated. A request goes to the current node; when that node is unreachable
        # or sealed (HTTP 503), the next one is tried. Any unsealed node answers (a
        # standby forwards to the active node), and a token is valid on every node.
        addrs = [a.strip().rstrip("/") for a in addr.split(",") if a.strip()]
        if not addrs:
            raise VaultEnvError("VAULT_ADDR is not set")
        schemes = {urllib.parse.urlsplit(a).scheme for a in addrs}
        if schemes != {"https"} and os.environ.get("VAULT_ALLOW_HTTP") != "1":
            raise VaultEnvError("VAULT_ADDR must use https")
        if len(schemes) != 1:
            raise VaultEnvError("VAULT_ADDR mixes schemes")
        parsed = urllib.parse.urlsplit(addrs[0])
        self.addrs = addrs
        self.addr = addrs[0]
        self.timeout = timeout
        try:
            self.context = (
                ssl.create_default_context(cafile=cacert) if parsed.scheme == "https" else None
            )
        except (OSError, ssl.SSLError):
            raise VaultEnvError(f"VAULT_CACERT ({cacert}) cannot be loaded") from None
        # Vault is reached directly, never through an HTTP proxy.
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=self.context)
        )
        self.token: str | None = None

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        last: VaultEnvError | None = None
        start = self.addrs.index(self.addr)
        for i in range(len(self.addrs)):
            self.addr = self.addrs[(start + i) % len(self.addrs)]
            try:
                return self._request_one(method, path, body)
            except _NodeDownError as exc:
                last = VaultEnvError(str(exc))
        assert last is not None
        if len(self.addrs) > 1:
            raise VaultEnvError(f"no Vault node answered ({len(self.addrs)} tried): {last}")
        raise last

    def _request_one(self, method: str, path: str, body: dict[str, Any] | None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(  # noqa: S310 (scheme checked: https, or http in tests)
            f"{self.addr}/v1/{path}", data=data, method=method
        )
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("X-Vault-Token", self.token)
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            reason = {
                400: "bad request",
                403: "permission denied",
                404: "not found",
                429: "standby or rate limited",
                503: "sealed or unavailable",
            }.get(exc.code, "error")
            message = f"Vault {method} {path}: HTTP {exc.code} ({reason})"
            if exc.code in (307, 503):
                # 503: sealed node; 307: standby that has no active node to forward to
                # (quorum lost). Another node may answer.
                raise _NodeDownError(message) from None
            raise VaultEnvError(message) from None
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            name = type(getattr(exc, "reason", exc)).__name__
            raise _NodeDownError(f"Vault unreachable at {self.addr}: {name}") from None
        return json.loads(raw) if raw else None

    def approle_login(self, role_id: str, secret_id: str) -> None:
        out = self.request(
            "POST", "auth/approle/login", {"role_id": role_id, "secret_id": secret_id}
        )
        token = (out or {}).get("auth", {}).get("client_token")
        if not token:
            raise VaultEnvError("Vault login returned no token")
        self.token = token

    def read(self, path: str) -> dict[str, Any]:
        out = self.request("GET", path)
        data = (out or {}).get("data")
        if not isinstance(data, dict):
            raise VaultEnvError(f"Vault GET {path}: no data")
        return data


class Resolver:
    """Reads each referenced Vault path once and substitutes the templates."""

    def __init__(self, client: VaultClient, kv_mount: str) -> None:
        self.client = client
        self.kv_mount = kv_mount
        self.cache: dict[str, dict[str, Any]] = {}

    def _value(self, kind: str, path: str, field: str) -> str:
        if ".." in path.split("/"):
            raise VaultEnvError(f"invalid reference {kind}:{path}")
        api_path = f"{self.kv_mount}/data/{path}" if kind == "kv" else f"database/{path}"
        if not (kind == "kv" or path.startswith(("static-creds/", "creds/"))):
            raise VaultEnvError(f"invalid database reference {path}")
        if api_path not in self.cache:
            data = self.client.read(api_path)
            self.cache[api_path] = data.get("data", {}) if kind == "kv" else data
        value = self.cache[api_path].get(field)
        if value is None or value == "":
            raise VaultEnvError(f"secret {kind}:{path}#{field} is missing or empty")
        return str(value)

    def render(self, template: str) -> str:
        def sub(match: re.Match[str]) -> str:
            kind, path, field, flt = match.groups()
            value = self._value(kind, path, field)
            if flt == "|url":
                return urllib.parse.quote(value, safe="")
            if flt == "|sha256":
                return hashlib.sha256(value.encode()).hexdigest()
            if flt == "|htpasswd":
                # "{SHA}" scheme read by nginx and Mailpit: the password files hold no
                # clear text. Adequate only because these passwords are 256-bit random.
                digest = hashlib.sha1(value.encode()).digest()  # noqa: S324
                return "{SHA}" + base64.b64encode(digest).decode()
            return value

        out = _REF.sub(sub, template)
        if "{{kv:" in out or "{{db:" in out:
            # A malformed reference must not reach the process as literal text.
            raise VaultEnvError("malformed secret reference in template")
        return out


def read_file(env: str, default: str) -> str:
    path = os.environ.get(env, default)
    try:
        with open(path, encoding="utf-8") as fh:
            value = fh.read().strip()
    except OSError:
        raise VaultEnvError(f"{env} ({path}) cannot be read") from None
    if not value:
        raise VaultEnvError(f"{env} ({path}) is empty")
    return value


def write_file(path: str, value: str, spec: dict[str, Any]) -> None:
    directory = os.path.dirname(path) or "."
    try:
        os.makedirs(directory, mode=0o755, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".vault-env-")
    except OSError:
        raise VaultEnvError(f"cannot write secret file {path}") from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(value)
        os.chmod(tmp, int(str(spec.get("mode", "0600")), 8))
        if "uid" in spec or "gid" in spec:
            os.chown(tmp, int(spec.get("uid", -1)), int(spec.get("gid", -1)))
        os.replace(tmp, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise VaultEnvError(f"cannot write secret file {path}") from None


def load_spec_text() -> str:
    """VAULT_SPEC, or the file named by VAULT_SPEC_FILE (templates only, no values)."""
    raw = os.environ.get("VAULT_SPEC")
    if not raw and os.environ.get("VAULT_SPEC_FILE"):
        raw = read_file("VAULT_SPEC_FILE", "")
    if not raw:
        raise VaultEnvError("VAULT_SPEC / VAULT_SPEC_FILE is not set")
    return raw


def resolve(spec: dict[str, Any], client: VaultClient, kv_mount: str) -> dict[str, str]:
    resolver = Resolver(client, kv_mount)
    env = {name: resolver.render(str(tpl)) for name, tpl in (spec.get("env") or {}).items()}
    for path, file_spec in (spec.get("files") or {}).items():
        write_file(path, resolver.render(str(file_spec["value"])), file_spec)
    return env


def main(argv: list[str]) -> None:
    if "--" in argv:
        split = argv.index("--")
        options, command = argv[:split], argv[split + 1 :]
    else:
        options, command = [], argv
    if "--inherit-pid1" in options:
        try:
            with open("/proc/1/environ", "rb") as fh:
                pairs = [p.split(b"=", 1) for p in fh.read().split(b"\0") if b"=" in p]
        except OSError:
            _fail("cannot read the environment of the main process")
        env = {k.decode(): v.decode() for k, v in pairs}
        os.execvpe(command[0], command, env)  # noqa: S606 (fixed argv, no shell)
    try:
        raw_spec = load_spec_text()
        try:
            spec = json.loads(raw_spec)
        except json.JSONDecodeError:
            raise VaultEnvError("VAULT_SPEC is not valid JSON") from None
        addr = os.environ.get("VAULT_ADDR")
        if not addr:
            raise VaultEnvError("VAULT_ADDR is not set")
        client = VaultClient(addr, os.environ.get("VAULT_CACERT"))
        client.approle_login(
            read_file("VAULT_ROLE_ID_FILE", "/run/secrets/vault_role_id"),
            read_file("VAULT_SECRET_ID_FILE", "/run/secrets/vault_secret_id"),
        )
        env = resolve(spec, client, os.environ.get("VAULT_KV_MOUNT", "cyberaudit"))
        if spec.get("token_file") and client.token:
            # Only for jobs that call Vault themselves (the backup job: raft snapshot).
            write_file(str(spec["token_file"]), client.token, {"mode": "0400"})
    except VaultEnvError as exc:
        _fail(f"secrets unavailable, refusing to start: {exc}")
    if not command:
        return
    child_env = {k: v for k, v in os.environ.items() if not k.startswith("VAULT_")}
    child_env.update(env)
    os.execvpe(command[0], command, child_env)  # noqa: S606 (fixed argv, no shell)


if __name__ == "__main__":
    main(sys.argv[1:])
