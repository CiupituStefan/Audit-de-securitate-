"""Scenario helper of replica_test.sh (Sprint 06.6, R38). Runs inside the test network
against two ISOLATED, throw-away object stores (never the pilot's archives).

  replica_scenarios.py init                  buckets with Object Lock (COMPLIANCE, 1 day)
  replica_scenarios.py seed SET [N]          a backup-like set on the primary (sha256 metadata)
  replica_scenarios.py wrong-hash KEY        a primary object whose recorded sha256 is wrong
  replica_scenarios.py delete-attempts       premature deletes on the secondary (every identity)
  replica_scenarios.py forge-ledger          a ledger object that does not continue the chain
  replica_scenarios.py meta-check KEY        the secondary copy keeps the source metadata
  replica_scenarios.py filer-path KEY        filer path of the secondary copy of KEY
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BK, LG = "cyberaudit-archive-backups", "cyberaudit-archive-logs"


def cl(endpoint: str, ak: str, sk: str):  # type: ignore[no-untyped-def]
    return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1", aws_access_key_id=ak,
                        aws_secret_access_key=sk, config=Config(retries={"max_attempts": 2}))


def env(name: str):  # type: ignore[no-untyped-def]
    side, ident = name.split("-", 1)
    ep = os.environ["T_PRIMARY_EP"] if side == "p" else os.environ["T_REPLICA_EP"]
    return cl(ep, os.environ[f"T_{side.upper()}_{ident.upper()}_AK"], os.environ[f"T_{side.upper()}_{ident.upper()}_SK"])


def put(c, bucket: str, key: str, body: bytes, sha: str | None = None) -> str:  # type: ignore[no-untyped-def]
    out = c.put_object(Bucket=bucket, Key=key, Body=body,
                       ContentMD5=base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode(),
                       Metadata={"sha256": sha or hashlib.sha256(body).hexdigest()})
    return out.get("VersionId") or ""


def main() -> int:
    cmd = sys.argv[1]
    if cmd == "init":
        for side in ("p", "r"):
            a = env(f"{side}-admin")
            for b in (BK, LG):
                try:
                    a.create_bucket(Bucket=b, ObjectLockEnabledForBucket=True)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                        raise
                a.put_object_lock_configuration(Bucket=b, ObjectLockConfiguration={
                    "ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}}})
        print(json.dumps({"init": "ok"}))
    elif cmd == "seed":
        name, n = sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 3
        w = env("p-admin")
        for i in range(n):
            # Distinctive, incompressible content: the tamper step finds it on disk.
            body = f"RTEST-{name}-{i}-".encode() + secrets.token_bytes(64 * 1024)
            put(w, BK, f"{name}/part{i}.enc", body)
        put(w, BK, f"{name}/MANIFEST", f"manifest of {name}\n".encode())
        put(w, LG, f"tech/{name}.log", f"log line of {name}\n".encode())
        # Like a WAL file: authentication data in the object metadata (wal_ship.py).
        wal = secrets.token_bytes(4096)
        w.put_object(Bucket=BK, Key=f"wal/{name}.enc", Body=wal,
                     ContentMD5=base64.b64encode(hashlib.md5(wal, usedforsecurity=False).digest()).decode(),
                     Metadata={"plain-sha256": hashlib.sha256(b"plain " + wal).hexdigest(),
                               "hmac": hashlib.sha256(b"k" + wal).hexdigest()})
        print(json.dumps({"seeded": name, "files": n + 1}))
    elif cmd == "wrong-hash":
        put(env("p-admin"), BK, sys.argv[2], b"content whose recorded hash is wrong", sha="0" * 64)
        print(json.dumps({"wrong_hash_object": sys.argv[2]}))
    elif cmd == "delete-attempts":
        results = []
        for ident in ("writer", "reader", "admin"):
            c = env(f"r-{ident}")
            vs = c.list_object_versions(Bucket=BK)["Versions"]
            target = next(v for v in vs if not v["Key"].startswith("_replica-ledger/"))
            for label, kw in (("delete version", {"VersionId": target["VersionId"]}),
                              ("delete version with governance bypass",
                               {"VersionId": target["VersionId"], "BypassGovernanceRetention": True})):
                try:
                    c.delete_object(Bucket=BK, Key=target["Key"], **kw)
                    got = "allowed"
                except ClientError as exc:
                    got = "refused:" + exc.response["Error"]["Code"]
                results.append({"identity": f"replica-{ident}", "action": label, "got": got})
            try:
                c.put_object_retention(Bucket=BK, Key=target["Key"], VersionId=target["VersionId"],
                                       Retention={"Mode": "COMPLIANCE", "RetainUntilDate": target["LastModified"]})
                got = "allowed"
            except ClientError as exc:
                got = "refused:" + exc.response["Error"]["Code"]
            results.append({"identity": f"replica-{ident}", "action": "shorten retention", "got": got})
        # Still there, unchanged?
        c = env("r-reader")
        alive = all(c.head_object(Bucket=BK, Key=r["Key"], VersionId=r["VersionId"])
                    for r in [target])
        print(json.dumps({"delete_attempts": results, "object_still_present": bool(alive),
                          "all_refused": all(r["got"].startswith("refused") for r in results)}))
    elif cmd == "forge-ledger":
        w = env("r-writer")
        raw = json.dumps({"version": 1, "bucket": BK, "seq": 999, "prev_sha256": "f" * 64,
                          "created": "2026-01-01T00:00:00+00:00", "entries": []}).encode()
        put(w, BK, "_replica-ledger/000000000999.json", raw)
        print(json.dumps({"forged_ledger": "_replica-ledger/000000000999.json"}))
    elif cmd == "meta-check":
        p, r = env("p-reader"), env("r-reader")
        pm = p.head_object(Bucket=BK, Key=sys.argv[2])["Metadata"]
        rm = r.head_object(Bucket=BK, Key=sys.argv[2])["Metadata"]
        kept = all(rm.get(k) == v for k, v in pm.items())
        print(json.dumps({"key": sys.argv[2], "source_keys": sorted(pm), "kept": kept}))
    elif cmd == "filer-path":
        print(f"/buckets/{BK}/{sys.argv[2]}")
    else:
        raise SystemExit(f"unknown command {cmd}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
