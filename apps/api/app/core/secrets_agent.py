"""Pilot secrets agent (Sprint 06.3): renders infrastructure secrets from Vault.

Infrastructure containers that cannot talk to Vault themselves (Redis, SeaweedFS,
nginx, PostgreSQL, the exporters) read their secrets from files on tmpfs volumes. This
agent logs in with its own AppRole, writes those files (only when the content
changed) and keeps TLS certificates issued by the Vault PKI fresh: a certificate is
re-issued when it is missing, unreadable, or expires within ``renew_before_days``.
Consumers reload a changed certificate themselves (the edge checks every 30 s).

Configuration (environment):
  VAULT_*            as in app.core.vault_env (VAULT_SPEC: the "files" part)
  AGENT_CERTS        JSON {"<path without extension>": {"role": "internal",
                     "common_name": "postgres", "alt_names": "", "ip_sans": "",
                     "ttl": "8760h", "renew_before_days": 30, "uid": 70, "gid": 70}}
                     -> <path>.crt (certificate + chain) and <path>.key (0600)
  AGENT_INTERVAL     seconds between rounds (default 300)
  AGENT_READY_FILE   touched after every successful round (health check)

One failed round is logged at ERROR and retried; files already rendered stay in
place, so a short Vault outage does not stop running services. Nothing is ever
written to the log but paths and reference names.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from app.core.vault_env import (
    Resolver,
    VaultClient,
    VaultEnvError,
    load_spec_text,
    read_file,
    write_file,
)


def _has_spec() -> bool:
    return bool(os.environ.get("VAULT_SPEC") or os.environ.get("VAULT_SPEC_FILE"))


def _log(level: str, message: str, **extra: Any) -> None:
    record = {
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "level": level,
        "service": "secrets-agent",
        "stream": "app",
        "message": message,
        **extra,
    }
    sys.stdout.write(json.dumps(record) + "\n")
    sys.stdout.flush()


def _write_if_changed(path: str, value: str, spec: dict[str, Any]) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            if fh.read() == value:
                return False
    except OSError:
        pass
    write_file(path, value, spec)
    return True


def cert_needs_renewal(path: str, renew_before: timedelta, now: datetime) -> bool:
    from cryptography import x509

    try:
        with open(path, "rb") as fh:
            cert = x509.load_pem_x509_certificate(fh.read())
    except (OSError, ValueError):
        return True
    return cert.not_valid_after_utc - now < renew_before


def issue_cert(client: VaultClient, base: str, spec: dict[str, Any], now: datetime) -> bool:
    renew_before = timedelta(days=float(spec.get("renew_before_days", 10)))
    if not cert_needs_renewal(f"{base}.crt", renew_before, now):
        return False
    body = {
        "common_name": spec["common_name"],
        "alt_names": spec.get("alt_names", ""),
        "ip_sans": spec.get("ip_sans", ""),
        "ttl": spec.get("ttl", "720h"),
        "format": "pem",
        "private_key_format": "pkcs8",
    }
    out = client.request("POST", f"pki/issue/{spec['role']}", body)
    data = (out or {}).get("data") or {}
    if not data.get("certificate") or not data.get("private_key"):
        raise VaultEnvError(f"PKI issue for {spec['common_name']}: incomplete answer")
    chain = "\n".join([data["certificate"], *data.get("ca_chain", [])]) + "\n"
    owner: dict[str, Any] = {k: spec[k] for k in ("uid", "gid") if k in spec}
    # Key first, then certificate: a consumer that reloads on a certificate change
    # always finds the matching key.
    write_file(f"{base}.key", data["private_key"] + "\n", {"mode": "0600", **owner})
    write_file(f"{base}.crt", chain, {"mode": "0644", **owner})
    return True


def run_round(now: datetime) -> dict[str, int]:
    spec = json.loads(load_spec_text()) if _has_spec() else {}
    certs = json.loads(os.environ.get("AGENT_CERTS") or "{}")
    if not certs and os.environ.get("AGENT_CERTS_FILE"):
        certs = json.loads(read_file("AGENT_CERTS_FILE", ""))
    client = VaultClient(os.environ["VAULT_ADDR"], os.environ.get("VAULT_CACERT"))
    client.approle_login(
        read_file("VAULT_ROLE_ID_FILE", "/run/secrets/vault_role_id"),
        read_file("VAULT_SECRET_ID_FILE", "/run/secrets/vault_secret_id"),
    )
    resolver = Resolver(client, os.environ.get("VAULT_KV_MOUNT", "cyberaudit"))
    changed = 0
    for path, file_spec in (spec.get("files") or {}).items():
        if _write_if_changed(path, resolver.render(str(file_spec["value"])), file_spec):
            changed += 1
            _log("INFO", "secret file updated", path=path)
    issued = 0
    for base, cert_spec in certs.items():
        if issue_cert(client, base, cert_spec, now):
            issued += 1
            _log(
                "INFO",
                "certificate issued",
                path=f"{base}.crt",
                common_name=cert_spec["common_name"],
            )
    with contextlib.suppress(VaultEnvError):
        client.request("POST", "auth/token/revoke-self", {})
    return {"files_changed": changed, "certificates_issued": issued}


def main() -> None:
    interval = int(os.environ.get("AGENT_INTERVAL", "300"))
    ready = os.environ.get("AGENT_READY_FILE")
    once = "--once" in sys.argv
    while True:
        try:
            result = run_round(datetime.now(UTC))
            _log("INFO", "secrets round complete", **result)
            if ready:
                with open(ready, "w", encoding="utf-8") as fh:
                    fh.write(datetime.now(UTC).isoformat())
        except (VaultEnvError, KeyError, ValueError) as exc:
            _log("ERROR", f"secrets round failed: {exc}")
            if once:
                sys.exit(78)
        if once:
            return
        time.sleep(interval)


if __name__ == "__main__":
    main()
