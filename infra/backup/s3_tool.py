"""CYBERAUDIT PRO - S3 and Vault helpers of the backup job (R8). Standard library + boto3.

  s3_tool.py snapshot-bucket <out-dir>          hot copy of the documents bucket (read-only
                                                identity); writes <out-dir>/objects/... and
                                                <out-dir>/INDEX (key, size, sha256, etag)
  s3_tool.py restore-bucket <in-dir>            uploads a hot copy into an EMPTY bucket
  s3_tool.py vault-snapshot <file>              Raft snapshot of Vault (backup policy)
  s3_tool.py archive-put <set-dir>              uploads a backup set to the WORM archive
                                                and checks that every object is locked
  s3_tool.py archive-get <set-name> <out-dir>   downloads a set from the archive
  s3_tool.py archive-list                       sets present in the archive
  s3_tool.py archive-verify [SET ...]           Sprint 06.5 (R38): every set (or the named
                                                ones) downloaded from the archive: MANIFEST
                                                HMAC, each file's SHA-256, lock still in
                                                force; exit 3 if any set fails

Credentials come from the environment the Vault wrapper rendered (CA_BACKUP_S3_*,
CA_ARCHIVE_S3_*, VAULT token file). Nothing secret is printed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

import boto3
from botocore.config import Config

_CFG = Config(retries={"max_attempts": 8, "mode": "standard"}, signature_version="s3v4")


def _client(prefix: str):
    return boto3.client(
        "s3",
        endpoint_url=os.environ[f"{prefix}_ENDPOINT"],
        region_name=os.environ.get(f"{prefix}_REGION") or "us-east-1",
        aws_access_key_id=os.environ[f"{prefix}_ACCESS_KEY"],
        aws_secret_access_key=os.environ[f"{prefix}_SECRET_KEY"],
        config=_CFG,
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_key(key: str) -> str:
    parts = key.split("/")
    if key.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise SystemExit(f"refusing unsafe object key (sha256 {hashlib.sha256(key.encode()).hexdigest()[:16]})")
    return key


def snapshot_bucket(out: Path) -> None:
    s3, bucket = _client("CA_BACKUP_S3"), os.environ["CA_BACKUP_S3_BUCKET"]
    (out / "objects").mkdir(parents=True, exist_ok=True)
    count = total = 0
    with (out / "INDEX").open("w") as index:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                key = _safe_key(obj["Key"])
                dest = out / "objects" / key
                dest.parent.mkdir(parents=True, exist_ok=True)
                s3.download_file(bucket, key, str(dest))
                size = dest.stat().st_size
                if size != obj["Size"]:
                    raise SystemExit("object changed size during the copy; retry the backup")
                index.write(json.dumps({"key": key, "size": size, "sha256": _sha256_file(dest),
                                        "etag": obj["ETag"].strip('"')}, sort_keys=True) + "\n")
                count += 1
                total += size
    print(json.dumps({"bucket_objects": count, "bucket_bytes": total}))


def restore_bucket(src: Path) -> None:
    s3, bucket = _client("CA_RESTORE_S3"), os.environ["CA_RESTORE_S3_BUCKET"]
    if s3.list_objects_v2(Bucket=bucket, MaxKeys=1).get("KeyCount", 0):
        raise SystemExit("target bucket is not empty: refusing to overwrite")
    count = 0
    for line in (src / "INDEX").read_text().splitlines():
        item = json.loads(line)
        path = src / "objects" / _safe_key(item["key"])
        if _sha256_file(path) != item["sha256"]:
            raise SystemExit("object hash mismatch in the backup copy")
        s3.upload_file(str(path), bucket, item["key"])
        count += 1
    print(json.dumps({"restored_objects": count}))


def vault_snapshot(dest: Path) -> None:
    """Raft snapshot. CA_BACKUP_VAULT_ADDR may list every node (comma separated,
    Sprint 06.4/R30): a lost or sealed node is skipped; a standby forwards the request
    to the active node."""
    token = Path(os.environ["CA_BACKUP_VAULT_TOKEN_FILE"]).read_text().strip()
    ctx = ssl.create_default_context(cafile=os.environ["CA_BACKUP_VAULT_CACERT"])
    addrs = [a.strip().rstrip("/") for a in os.environ["CA_BACKUP_VAULT_ADDR"].split(",") if a.strip()]
    errors = []
    for addr in addrs:
        req = urllib.request.Request(
            addr + "/v1/sys/storage/raft/snapshot", headers={"X-Vault-Token": token}
        )
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=120) as resp, dest.open("wb") as f:
                while chunk := resp.read(1 << 20):
                    f.write(chunk)
            break
        except urllib.error.HTTPError as exc:
            if exc.code != 503:
                raise SystemExit(f"vault snapshot refused: HTTP {exc.code}") from None
            errors.append(f"{addr}: sealed")
        except (urllib.error.URLError, OSError) as exc:
            errors.append(f"{addr}: {type(getattr(exc, 'reason', exc)).__name__}")
    else:
        raise SystemExit("vault snapshot: no node answered (" + "; ".join(errors) + ")")
    if dest.stat().st_size < 1024:
        raise SystemExit("vault snapshot unexpectedly small")
    print(json.dumps({"vault_snapshot_bytes": dest.stat().st_size, "skipped_nodes": len(errors)}))


def archive_put(set_dir: Path) -> None:
    s3, bucket = _client("CA_ARCHIVE_S3"), os.environ["CA_ARCHIVE_S3_BUCKET"]
    name = set_dir.name
    files = sorted(p for p in set_dir.iterdir() if p.is_file() and p.name != "ARCHIVE_PENDING")
    # MANIFEST last: a set is complete in the archive only once its manifest is there.
    files.sort(key=lambda p: p.name in ("MANIFEST", "MANIFEST.hmac"))
    for path in files:
        sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)  # Object Lock needs Content-MD5
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                sha.update(chunk)
                md5.update(chunk)
        digest, md5 = sha, md5.digest()
        with path.open("rb") as body:
            s3.put_object(Bucket=bucket, Key=f"{name}/{path.name}", Body=body,
                          ContentMD5=base64.b64encode(md5).decode(),
                          Metadata={"sha256": digest.hexdigest()})
        head = s3.head_object(Bucket=bucket, Key=f"{name}/{path.name}")
        if head.get("ObjectLockMode") != "COMPLIANCE" or not head.get("ObjectLockRetainUntilDate"):
            raise SystemExit(f"{path.name}: archive copy is not under COMPLIANCE retention")
        if head.get("ContentLength") != path.stat().st_size:
            raise SystemExit(f"{path.name}: archive copy size mismatch")
    print(json.dumps({"archived_set": name, "files": len(files),
                      "retain_until": head["ObjectLockRetainUntilDate"].isoformat()}))


def archive_get(name: str, out: Path) -> None:
    s3, bucket = _client("CA_ARCHIVE_S3"), os.environ["CA_ARCHIVE_S3_BUCKET"]
    out.mkdir(parents=True, exist_ok=True)
    n = 0
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"{name}/"):
        for obj in page.get("Contents", []):
            fname = obj["Key"].split("/", 1)[1]
            if "/" in fname or fname in ("", ".", ".."):
                raise SystemExit("unexpected key layout in the archive")
            s3.download_file(bucket, obj["Key"], str(out / fname))
            n += 1
    if not (out / "MANIFEST").exists():
        raise SystemExit("set incomplete in the archive (no MANIFEST)")
    print(json.dumps({"downloaded_set": name, "files": n}))


def archive_list() -> None:
    s3, bucket = _client("CA_ARCHIVE_S3"), os.environ["CA_ARCHIVE_S3_BUCKET"]
    names = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith("/MANIFEST"):
                names.add(obj["Key"].split("/", 1)[0])
    print("\n".join(sorted(names)))


def archive_verify(names: list[str]) -> int:
    import hmac as _hmac
    import tempfile

    s3, bucket = _client("CA_ARCHIVE_S3"), os.environ["CA_ARCHIVE_S3_BUCKET"]
    secret = Path(os.environ["CA_BACKUP_PASSPHRASE_FILE"]).read_text().split("\n", 1)[0]
    mac_key = _hmac.new(secret.encode(), b"cyberaudit-backup-manifest", hashlib.sha256).hexdigest()
    if not names:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            names += [o["Key"].split("/", 1)[0] for o in page.get("Contents", [])
                      if o["Key"].endswith("/MANIFEST") and o["Key"].startswith("cyberaudit-")]
    failed = 0
    for name in sorted(set(names)):
        problems: list[str] = []
        with tempfile.TemporaryDirectory() as t:
            man = Path(t) / "MANIFEST"
            s3.download_file(bucket, f"{name}/MANIFEST", str(man))
            want = s3.get_object(Bucket=bucket, Key=f"{name}/MANIFEST.hmac")["Body"].read().decode().strip()
            got = _hmac.new(bytes.fromhex(mac_key), man.read_bytes(), hashlib.sha256).hexdigest()
            if not _hmac.compare_digest(want, got):
                problems.append("MANIFEST authentication failed")
            files = 0
            for line in man.read_text().splitlines():
                if not line.startswith("file="):
                    continue
                fields = dict(kv.split("=", 1) for kv in line.split())
                key = f"{name}/{fields['file']}.enc"
                local = Path(t) / "f"
                s3.download_file(bucket, key, str(local))
                if _sha256_file(local) != fields["cipher_sha256"]:
                    problems.append(f"{fields['file']}: hash mismatch")
                head = s3.head_object(Bucket=bucket, Key=key)
                if head.get("ObjectLockMode") != "COMPLIANCE":
                    problems.append(f"{fields['file']}: not under COMPLIANCE lock")
                local.unlink()
                files += 1
        failed += bool(problems)
        print(json.dumps({"set": name, "files": files, "ok": not problems, "problems": problems,
                          "retain_until": head["ObjectLockRetainUntilDate"].isoformat() if files else None}))
    print(json.dumps({"sets": len(set(names)), "failed": failed}))
    return 3 if failed else 0


def main(argv: list[str]) -> None:
    cmd, *args = argv
    if cmd == "snapshot-bucket":
        snapshot_bucket(Path(args[0]))
    elif cmd == "restore-bucket":
        restore_bucket(Path(args[0]))
    elif cmd == "vault-snapshot":
        vault_snapshot(Path(args[0]))
    elif cmd == "archive-put":
        archive_put(Path(args[0]))
    elif cmd == "archive-get":
        archive_get(args[0], Path(args[1]))
    elif cmd == "archive-list":
        archive_list()
    elif cmd == "archive-verify":
        sys.exit(archive_verify(list(args)))
    else:
        raise SystemExit(f"unknown command {cmd}")


if __name__ == "__main__":
    main(sys.argv[1:])
