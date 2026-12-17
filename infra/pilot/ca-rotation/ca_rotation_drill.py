#!/usr/bin/env python3
"""Internal CA rotation drill (Sprint 06.6, R37), isolated from the pilot.

The pilot CA ("CyberAudit Pilot CA", expires 2027-03-12) lives in the pilot Vault's
PKI mount, and every internal TLS certificate chains to it, including the gateway
certificate that enrolled Local Agents pin in their ``gateway-ca.pem``. This drill
runs the planned rotation end to end on a throw-away Vault (same image as the pilot,
dev mode, its own network port on 127.0.0.1, removed at the end). It never touches
the pilot Vault, its keys or its certificates.

Steps and checks:

* the old CA is imported the way the pilot's was (``pki/config/ca``), then a server
  leaf is issued from it;
* a new root is generated **inside** Vault (its key is never exported), the new
  root's key is cross-signed by the old root, and the default issuer is switched;
* compatibility: real TLS handshakes for clients that trust the old root only, the
  new root only, or both, against old and new server certificates;
* offline agents: ``openssl verify -attime`` checks an agent that kept only the old
  root, before and after the old root expires, and one with the transition bundle;
* revocation: old leaf certificates are revoked once re-issued (CRL of the old
  issuer). The old CA itself is **not** revoked or deleted;
* rollback: the default issuer goes back to the old CA and new leaves chain to it
  again, then forward again;
* audit: every privileged operation is in Vault's audit log.

Usage: python3 ca_rotation_drill.py --out result.json [--keep]
Exit 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

VAULT_IMAGE = (
    "hashicorp/vault:1.21@sha256:4e33b126a59c0c333b76fb4e894722462659a6bec7c48c9ee8cea56fccfd2569"
)
NAME = "cyberaudit-ca-rotation-drill"
OLD_DAYS = 10  # the drill's "old" CA expires soon, like the pilot CA
LEAF_TTL = "720h"


class Drill:
    def __init__(self, work: Path, port: int) -> None:
        self.work, self.port = work, port
        self.token = secrets.token_urlsafe(24)
        self.results: list[dict[str, Any]] = []

    # -- helpers -------------------------------------------------------------------
    def check(self, case: str, ok: bool, detail: str = "") -> None:
        self.results.append({"case": case, "result": "PASS" if ok else "FAIL", "detail": detail})
        print(f"{'PASS' if ok else 'FAIL'}  {case}  {detail}", flush=True)

    def api(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/{path}",
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"X-Vault-Token": self.token, "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                raw = r.read()
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"{method} {path}: {exc.code} {exc.read()[:300]!r}") from None
        return json.loads(raw) if raw else {}

    def write(self, name: str, text: str) -> Path:
        p = self.work / name
        p.write_text(text if text.endswith("\n") else text + "\n")
        return p

    @staticmethod
    def openssl(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["openssl", *args], capture_output=True, text=True)

    def verify(self, trust: Path, leaf: Path, chain: Path | None, at: dt.datetime | None = None,
               crl: Path | None = None) -> tuple[bool, str]:
        args = ["verify", "-CAfile", str(trust)]
        if chain is not None:
            args += ["-untrusted", str(chain)]
        if at is not None:
            args += ["-attime", str(int(at.timestamp()))]
        if crl is not None:
            args += ["-crl_check", "-CRLfile", str(crl)]
        p = self.openssl(*args, str(leaf))
        lines = (p.stdout + p.stderr).strip().splitlines()
        reason = next((ln.split(":", 1)[-1].strip() for ln in lines if ln.startswith("error ")), "")
        return p.returncode == 0, ("OK" if p.returncode == 0 else reason or lines[-1])[:160]

    def expect_failure(self, ok: bool, detail: str, reason: str) -> bool:
        """A refusal counts only for the expected reason."""
        return not ok and reason in detail

    def handshake(self, server_cert: Path, server_key: Path, trust: Path) -> tuple[bool, str]:
        """A real TLS 1.3 handshake on 127.0.0.1 with hostname verification."""
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(str(server_cert), str(server_key))
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)
        port = lsock.getsockname()[1]

        def serve() -> None:
            try:
                conn, _ = lsock.accept()
                with sctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except (ssl.SSLError, OSError):
                pass
            finally:
                lsock.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        cctx = ssl.create_default_context(cafile=str(trust))
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with cctx.wrap_socket(raw, server_hostname="gateway.drill.test") as s:
                    s.sendall(b"x")
                    return True, f"{s.version()} ok"
        except ssl.SSLCertVerificationError as exc:
            return False, exc.verify_message or str(exc)
        except OSError as exc:
            return False, type(exc).__name__
        finally:
            t.join(timeout=5)

    # -- Vault ---------------------------------------------------------------------
    def start_vault(self) -> None:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
        subprocess.run(
            ["docker", "run", "-d", "--name", NAME, "-p", f"127.0.0.1:{self.port}:8200",
             "--user", "vault", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
             "-e", "SKIP_SETCAP=1", "-e", f"VAULT_DEV_ROOT_TOKEN_ID={self.token}",
             "-e", "VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200", VAULT_IMAGE, "server", "-dev"],
            check=True, capture_output=True,
        )
        for _ in range(60):
            try:
                if self.api("GET", "sys/health").get("initialized"):
                    return
            except OSError:
                pass
            time.sleep(1)
        raise SystemExit("drill Vault did not start")

    def audit_lines(self) -> list[dict[str, Any]]:
        p = subprocess.run(["docker", "exec", NAME, "cat", "/tmp/vault-audit.log"],
                           capture_output=True, text=True)
        return [json.loads(x) for x in p.stdout.splitlines() if x.strip()]

    # -- the drill -----------------------------------------------------------------
    def run(self) -> None:
        w = self.work
        self.start_vault()
        self.api("PUT", "sys/audit/file", {"type": "file",
                                           "options": {"file_path": "/tmp/vault-audit.log"}})
        self.api("POST", "sys/mounts/pki", {"type": "pki", "config": {"max_lease_ttl": "87600h"}})

        # 1. The old CA, created outside Vault and imported like the pilot CA.
        self.openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(w / "old.key"))
        self.openssl("req", "-x509", "-new", "-key", str(w / "old.key"), "-sha256",
                     "-days", str(OLD_DAYS), "-subj", "/CN=CyberAudit Pilot CA (drill v1)",
                     "-addext", "basicConstraints=critical,CA:TRUE",
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                     "-out", str(w / "old-root.crt"))
        bundle = (w / "old.key").read_text() + (w / "old-root.crt").read_text()
        imp = self.api("POST", "pki/config/ca", {"pem_bundle": bundle})["data"]
        (w / "old.key").unlink()  # the key now lives in Vault only
        old_id = imp["imported_issuers"][0]
        self.api("POST", f"pki/issuer/{old_id}",
                 {"issuer_name": "pilot-ca-v1", "leaf_not_after_behavior": "truncate"})
        self.api("POST", "pki/config/urls",
                 {"crl_distribution_points": ["http://vault.drill.test/v1/pki/crl"]})
        self.api("POST", "pki/roles/internal", {
            "allowed_domains": ["drill.test"], "allow_subdomains": True, "key_type": "ec",
            "key_bits": 256, "max_ttl": LEAF_TTL, "server_flag": True, "client_flag": True,
            "issuer_ref": "default", "not_before_duration": "1s",
        })
        time.sleep(3)  # the drill CA was created seconds ago; Vault backdates notBefore
        old_root = w / "old-root.crt"
        old_leaf = self.api("POST", "pki/issue/internal",
                            {"common_name": "gateway.drill.test", "ttl": LEAF_TTL})["data"]
        self.write("old-leaf.crt", old_leaf["certificate"])
        self.write("old-leaf.key", old_leaf["private_key"])
        self.write("old-served.crt", old_leaf["certificate"])
        old_expiry = dt.datetime.now(dt.UTC) + dt.timedelta(days=OLD_DAYS)

        # 2. The new root: generated inside Vault, key never exported.
        new = self.api("POST", "pki/root/generate/internal", {
            "common_name": "CyberAudit Pilot CA v2 (drill)", "issuer_name": "pilot-ca-v2",
            "key_name": "pilot-ca-v2-key", "key_type": "ec", "key_bits": 256, "ttl": "43800h",
        })["data"]
        self.check("new root generated inside Vault, key not exported",
                   "private_key" not in new and bool(new.get("key_id")),
                   f"issuer {new['issuer_id'][:8]}")
        new_root = self.write("new-root.crt", new["certificate"])

        # 3. Cross-sign: a CSR from the new root's key, signed by the old root.
        csr = self.api("POST", "pki/intermediate/cross-sign", {
            "common_name": "CyberAudit Pilot CA v2 (drill)", "key_ref": "pilot-ca-v2-key",
        })["data"]["csr"]
        cross = self.api("POST", "pki/issuer/pilot-ca-v1/sign-intermediate", {
            "csr": csr, "use_csr_values": True, "ttl": "43800h", "not_before_duration": "1s",
        })["data"]["certificate"]
        cross_p = self.write("cross.crt", cross)
        imported = self.api("POST", "pki/issuers/import/cert", {"pem_bundle": cross})["data"]
        cross_ids = imported.get("imported_issuers") or []
        if cross_ids:
            self.api("POST", f"pki/issuer/{cross_ids[0]}", {"issuer_name": "pilot-ca-v2-cross"})
        same_key = self.openssl("x509", "-in", str(cross_p), "-noout", "-pubkey").stdout == \
            self.openssl("x509", "-in", str(new_root), "-noout", "-pubkey").stdout
        cross_end = self.openssl("x509", "-in", str(cross_p), "-noout", "-enddate").stdout.strip()
        self.check("cross-certificate: new root key signed by the old root", same_key,
                   f"{cross_end} (truncated to the old root)")

        # 4. Trust distribution (before any server certificate changes).
        trust_bundle = self.write("trust-bundle.crt", old_root.read_text() + new_root.read_text())

        # 5. Switch the default issuer and re-issue the server certificate.
        self.api("POST", "pki/config/issuers", {"default": "pilot-ca-v2"})
        nl = self.api("POST", "pki/issue/internal",
                      {"common_name": "gateway.drill.test", "ttl": LEAF_TTL})["data"]
        self.write("new-leaf.crt", nl["certificate"])
        new_key = self.write("new-leaf.key", nl["private_key"])
        new_served = self.write("new-served.crt", nl["certificate"] + "\n" + cross)
        issuer = self.openssl("x509", "-in", str(w / "new-leaf.crt"), "-noout", "-issuer").stdout
        self.check("new leaves are issued by the new root", "v2" in issuer, issuer.strip())

        # 6. Compatibility matrix (real TLS handshakes).
        matrix = [
            ("old client (old root only) -> old server", w / "old-served.crt", w / "old-leaf.key", old_root, True),
            ("old client (old root only) -> new server (leaf + cross)", new_served, new_key, old_root, True),
            ("transition client (bundle) -> old server", w / "old-served.crt", w / "old-leaf.key", trust_bundle, True),
            ("transition client (bundle) -> new server", new_served, new_key, trust_bundle, True),
            ("new client (new root only) -> new server", new_served, new_key, new_root, True),
            ("new client (new root only) -> old server (not yet re-issued)", w / "old-served.crt", w / "old-leaf.key", new_root, False),
        ]
        for case, cert, key, trust, expected in matrix:
            ok, detail = self.handshake(cert, key, trust)
            self.check(f"TLS {case}: {'accepted' if expected else 'refused'}", ok == expected, detail)

        # 7. Offline agents (time travel with openssl -attime).
        after = old_expiry + dt.timedelta(days=1)
        cases = [
            ("offline agent, old root only, new server, before old-root expiry", old_root, None, True),
            ("offline agent, old root only, new server, after old-root expiry (fails closed: re-enrol)", old_root, after, False),
            ("agent with transition bundle, new server, after old-root expiry", trust_bundle, after, True),
        ]
        for case, trust, at, expected in cases:
            ok, detail = self.verify(trust, w / "new-leaf.crt", cross_p, at)
            good = ok if expected else self.expect_failure(ok, detail, "expired")
            self.check(case, good, detail)
        ok, detail = self.verify(old_root, w / "old-leaf.crt", None, after)
        self.check("an old leaf is not usable after the old root expires (re-issue before)",
                   self.expect_failure(ok, detail, "expired"), detail)

        # 8. Revoke old leaf certificates once replaced; the old CA stays.
        self.api("POST", "pki/revoke", {"serial_number": old_leaf["serial_number"]})
        with urllib.request.urlopen(
            f"http://127.0.0.1:{self.port}/v1/pki/issuer/pilot-ca-v1/crl/pem", timeout=10
        ) as r:
            crl_pem = r.read().decode()
        crl_p = self.write("old-issuer.crl", crl_pem)
        ok, detail = self.verify(old_root, w / "old-leaf.crt", None, None, crl_p)
        self.check("revoked old leaf fails a CRL check", self.expect_failure(ok, detail, "revoked"), detail)
        ok, detail = self.verify(old_root, w / "new-leaf.crt", cross_p, None, None)
        self.check("new leaf still valid for old clients after the revocation", ok, detail)
        iss = self.api("GET", "pki/issuer/pilot-ca-v1")["data"]
        self.check("old CA neither revoked nor deleted (kept until every client migrated)",
                   iss.get("revoked") is False, f"issuer pilot-ca-v1 revoked={iss.get('revoked')}")

        # 9. Rollback: back to the old issuer, then forward again.
        self.api("POST", "pki/config/issuers", {"default": "pilot-ca-v1"})
        rb = self.api("POST", "pki/issue/internal",
                      {"common_name": "gateway.drill.test", "ttl": LEAF_TTL})["data"]
        rb_p = self.write("rollback-leaf.crt", rb["certificate"])
        ok, detail = self.verify(old_root, rb_p, None)
        self.check("rollback: default issuer v1 again, new leaves chain to the old root", ok, detail)
        ok, detail = self.verify(new_root, w / "new-leaf.crt", None)
        self.check("rollback: leaves already issued by v2 stay valid for bundle/new clients", ok, detail)
        self.api("POST", "pki/config/issuers", {"default": "pilot-ca-v2"})
        cfg = self.api("GET", "pki/config/issuers")["data"]
        self.check("roll forward: default issuer v2 again", cfg.get("default") == new["issuer_id"],
                   cfg.get("default", "")[:8])

        # 10. Audit trail.
        paths = [a.get("request", {}).get("path", "") for a in self.audit_lines()
                 if a.get("type") == "response"]
        needed = ["pki/config/ca", "pki/root/generate/internal", "pki/intermediate/cross-sign",
                  "pki/issuer/pilot-ca-v1/sign-intermediate", "pki/issuers/import/cert",
                  "pki/config/issuers", "pki/revoke"]
        missing = [n for n in needed if n not in paths]
        self.check("audit log records every CA operation", not missing,
                   f"{len(paths)} responses audited" + (f", missing {missing}" if missing else ""))
        audit_text = json.dumps(self.audit_lines())
        self.check("audit log holds no private key in clear",
                   "BEGIN EC PRIVATE KEY" not in audit_text and "BEGIN PRIVATE KEY" not in audit_text)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=18200)
    ap.add_argument("--keep", action="store_true", help="keep the drill Vault running")
    a = ap.parse_args()
    started = dt.datetime.now(dt.UTC)
    with tempfile.TemporaryDirectory(prefix="ca-rotation-") as tmp:
        d = Drill(Path(tmp), a.port)
        try:
            d.run()
        finally:
            if not a.keep:
                subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    passed = sum(r["result"] == "PASS" for r in d.results)
    out = {
        "drill": "internal CA rotation (R37)", "started": started.isoformat(timespec="seconds"),
        "vault_image": VAULT_IMAGE, "isolated": "throw-away dev Vault; the pilot Vault is not used",
        "summary": f"{passed}/{len(d.results)} PASS", "cases": d.results,
    }
    Path(a.out).write_text(json.dumps(out, indent=2) + "\n")
    print(out["summary"])
    return 0 if passed == len(d.results) else 1


if __name__ == "__main__":
    sys.exit(main())
