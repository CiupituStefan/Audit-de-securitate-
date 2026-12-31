"""CYBERAUDIT PRO - WAL shipper and WAL fetch for point-in-time recovery (Sprint 06.5, R8).

PostgreSQL's archive_command (infra/pilot/postgres/archive_wal.sh) copies each completed
WAL file into the archive volume, pending/. This program copies those files to the WORM
archive (bucket cyberaudit-archive-backups, prefix wal/, Object Lock COMPLIANCE), each
one encrypted with the backup passphrase, and moves it to shipped/ once the archive
copy is confirmed locked. Local copies in shipped/ are pruned after
CA_WAL_LOCAL_RETENTION_DAYS.

  wal_ship.py loop            ship every CA_WAL_SHIP_INTERVAL_SECONDS (default 20)
  wal_ship.py once            one pass
  wal_ship.py status          what the archive holds (count, first and last file)
  wal_ship.py fetch <out-dir> [--from NAME] [--until NAME] [--as-of ISO-TIME]
                              restore side: download, authenticate, decrypt, verify;
                              a file that fails is NOT written (recovery stops at the
                              gap instead of replaying altered WAL); exit 3 if any failed.
                              --as-of: only files the archive received by then (drills:
                              what a loss of the primary at that time leaves);
                              --from: skip segments before the base backup's start

Per archive object, metadata: plain sha256, and an HMAC (key derived from the
passphrase) binding the file name to that hash, so a replaced object or a renamed one
is refused at restore even by someone who holds the archive's write identity but not
the passphrase. Nothing secret and no WAL content is ever logged.

Environment: CA_WAL_DIR (/wal-archive), CA_WAL_PASSPHRASE_FILE, CA_ARCHIVE_S3_ENDPOINT,
CA_ARCHIVE_S3_BUCKET, CA_ARCHIVE_S3_REGION (default us-east-1), CA_ARCHIVE_S3_ACCESS_KEY,
CA_ARCHIVE_S3_SECRET_KEY, AWS_CA_BUNDLE,
CA_WAL_PREFIX (default wal/).
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

# CA_WAL_PREFIX: only drills use another one (forged objects under their own prefix).
PREFIX = os.environ.get("CA_WAL_PREFIX", "wal/")
# WAL segment (24 hex), timeline history, backup label file; partial files are never archived.
NAME_RE = re.compile(r"^[0-9A-F]{24}(\.[0-9A-F]{8}\.backup)?$|^[0-9A-F]{8}\.history$")
# Short timeouts and few retries (Sprint 06.5 outage test: with the defaults a pass hung
# for minutes and logged nothing): an unreachable archive is reported within a minute
# ("wal shipping failed", alerted) and retried at the next pass; the WAL waits in pending/.
_CFG = Config(retries={"max_attempts": 3, "mode": "standard"}, signature_version="s3v4",
              connect_timeout=5, read_timeout=60)


def log(level: str, message: str, **fields: object) -> None:
    print(json.dumps({"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                      "service": "wal-shipper", "level": level, "message": message, **fields}),
          flush=True)


def _client():
    return boto3.client(
        "s3", endpoint_url=os.environ["CA_ARCHIVE_S3_ENDPOINT"],
        region_name=os.environ.get("CA_ARCHIVE_S3_REGION") or "us-east-1",
        aws_access_key_id=os.environ["CA_ARCHIVE_S3_ACCESS_KEY"],
        aws_secret_access_key=os.environ["CA_ARCHIVE_S3_SECRET_KEY"], config=_CFG)


def _passfile() -> str:
    return os.environ.get("CA_WAL_PASSPHRASE_FILE", "/run/walship/passphrase")


def _mac_key() -> bytes:
    with open(_passfile(), "rb") as f:
        secret = f.readline().rstrip(b"\n")
    if len(secret) < 32:
        raise SystemExit("passphrase shorter than 32 characters")
    return hmac.new(secret, b"cyberaudit-wal-archive", hashlib.sha256).digest()


def _mac(key: bytes, name: str, plain_sha: str) -> str:
    return hmac.new(key, f"{name}:{plain_sha}".encode(), hashlib.sha256).hexdigest()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _openssl(decrypt: bool, src: Path, dst: Path) -> None:
    # Same construction as the backup sets: AES-256-CBC, PBKDF2-SHA512, 600k iterations.
    cmd = ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-md", "sha512",
           "-pass", f"file:{_passfile()}", "-in", str(src), "-out", str(dst)]
    cmd.insert(3, "-d" if decrypt else "-salt")
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def ship_one(s3, bucket: str, key: bytes, path: Path, tmp: Path) -> None:
    name = path.name
    plain = _sha256(path)
    obj_key = PREFIX + name + ".enc"
    try:  # already archived (a retry after a crash between upload and move)?
        head = s3.head_object(Bucket=bucket, Key=obj_key)
        if head.get("Metadata", {}).get("plain-sha256") == plain:
            return
        raise SystemExit(f"{name}: archive already holds a different file under this name")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") not in ("404", "NoSuchKey", "NotFound"):
            raise
    # Compressed, then encrypted: a segment closed early by archive_timeout is mostly
    # zeros (wal_recycle=off), so an idle minute costs a few KiB, not 16 MiB.
    gz, enc = tmp / (name + ".gz"), tmp / (name + ".enc")
    with path.open("rb") as src, gzip.open(gz, "wb", compresslevel=6) as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
    _openssl(False, gz, enc)
    gz.unlink()
    data = enc.read_bytes()
    md5 = hashlib.md5(data, usedforsecurity=False).digest()  # Object Lock needs Content-MD5
    s3.put_object(Bucket=bucket, Key=obj_key, Body=data, ContentMD5=base64.b64encode(md5).decode(),
                  Metadata={"plain-sha256": plain, "cipher-sha256": hashlib.sha256(data).hexdigest(),
                            "hmac": _mac(key, name, plain), "compression": "gzip"})
    head = s3.head_object(Bucket=bucket, Key=obj_key)
    if head.get("ObjectLockMode") != "COMPLIANCE" or not head.get("ObjectLockRetainUntilDate"):
        raise SystemExit(f"{name}: archive copy is not under COMPLIANCE retention")
    if head.get("ContentLength") != len(data):
        raise SystemExit(f"{name}: archive copy size mismatch")
    enc.unlink()


def ship_pass() -> dict:
    wal = Path(os.environ.get("CA_WAL_DIR", "/wal-archive"))
    pending, shipped = wal / "pending", wal / "shipped"
    s3, bucket, key = _client(), os.environ["CA_ARCHIVE_S3_BUCKET"], _mac_key()
    files = sorted(p for p in pending.iterdir() if p.is_file() and NAME_RE.match(p.name))
    done, last = 0, None
    with tempfile.TemporaryDirectory(dir=os.environ.get("CA_WAL_TMP", "/tmp")) as t:
        for path in files:
            ship_one(s3, bucket, key, path, Path(t))
            os.replace(path, shipped / path.name)
            done, last = done + 1, path.name
            log("INFO", "wal segment shipped", file=path.name)
    keep = float(os.environ.get("CA_WAL_LOCAL_RETENTION_DAYS", "7")) * 86400
    now = time.time()
    for old in shipped.iterdir():
        if old.is_file() and now - old.stat().st_mtime > keep:
            old.unlink()
    left = sorted(p for p in pending.iterdir() if p.is_file() and NAME_RE.match(p.name))
    oldest = int(now - min(p.stat().st_mtime for p in left)) if left else 0
    return {"shipped": done, "last_shipped": last, "pending": len(left), "oldest_pending_age_s": oldest}


def loop() -> None:
    interval = int(os.environ.get("CA_WAL_SHIP_INTERVAL_SECONDS", "20"))
    status_every = int(os.environ.get("CA_WAL_STATUS_SECONDS", "60"))
    last_status = 0.0
    while True:
        try:
            st = ship_pass()
        except Exception as exc:  # noqa: BLE001 - logged and retried; the WAL stays in pending/
            log("ERROR", "wal shipping failed", error=type(exc).__name__,
                detail=str(exc)[:200] if isinstance(exc, SystemExit) else "")
            st = None
        if st is not None and time.time() - last_status >= status_every:
            log("INFO", "wal shipping status", **st)
            last_status = time.time()
        time.sleep(interval)


def status() -> None:
    s3, bucket = _client(), os.environ["CA_ARCHIVE_S3_BUCKET"]
    names = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=PREFIX):
        names += [o["Key"][len(PREFIX):-4] for o in page.get("Contents", []) if o["Key"].endswith(".enc")]
    names.sort()
    print(json.dumps({"files": len(names), "first": names[0] if names else None,
                      "last": names[-1] if names else None}))


def fetch(out: Path, until: str | None, as_of: datetime | None = None,
          start: str | None = None) -> int:
    s3, bucket, key = _client(), os.environ["CA_ARCHIVE_S3_BUCKET"], _mac_key()
    out.mkdir(parents=True, exist_ok=True)
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=PREFIX):
        keys += [o["Key"] for o in page.get("Contents", []) if o["Key"].endswith(".enc")
                 and (as_of is None or o["LastModified"] <= as_of)]
    ok, rejected = 0, []
    with tempfile.TemporaryDirectory() as t:
        for obj_key in sorted(keys):
            name = obj_key[len(PREFIX):-4]
            if not NAME_RE.match(name):
                rejected.append({"file": name, "reason": "unexpected name"})
                continue
            if until and not name.endswith(".history") and name[:24] > until:
                continue
            if start and not name.endswith(".history") and name[:24] < start:
                continue
            enc, plain = Path(t) / "f.enc", Path(t) / "f"
            s3.download_file(bucket, obj_key, str(enc))
            meta = s3.head_object(Bucket=bucket, Key=obj_key).get("Metadata", {})
            want = meta.get("plain-sha256", "")
            if not hmac.compare_digest(meta.get("hmac", ""), _mac(key, name, want)):
                rejected.append({"file": name, "reason": "authentication failed"})
                continue
            if _sha256(enc) != meta.get("cipher-sha256"):
                rejected.append({"file": name, "reason": "ciphertext hash mismatch"})
                continue
            try:
                _openssl(True, enc, plain)
                if meta.get("compression") == "gzip":
                    raw = Path(t) / "f.raw"
                    with gzip.open(plain, "rb") as src, raw.open("wb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                    os.replace(raw, plain)
            except (subprocess.CalledProcessError, OSError, EOFError):
                rejected.append({"file": name, "reason": "decryption failed"})
                continue
            if _sha256(plain) != want:
                rejected.append({"file": name, "reason": "plaintext hash mismatch"})
                plain.unlink()
                continue
            shutil.move(str(plain), str(out / name))
            ok += 1
    gaps = sequence_gaps(sorted(p.name for p in out.iterdir() if len(p.name) == 24))
    print(json.dumps({"fetched": ok, "rejected": rejected, "gap_count": len(gaps), "gaps": gaps[:20]}))
    # A missing or refused segment makes recovery stop there WITHOUT an error when no
    # recovery target is set (Sprint 06.5 drill): never silent here.
    return 3 if rejected or gaps else 0


def sequence_gaps(segments: list[str], seg_per_log: int = 0x100) -> list[str]:
    """Missing segments between the first and the last one of each timeline
    (16 MiB segments: 256 per logical log id)."""
    gaps, by_tli = [], {}
    for name in segments:
        by_tli.setdefault(name[:8], []).append(int(name[8:16], 16) * seg_per_log + int(name[16:24], 16))
    for tli, nums in by_tli.items():
        nums.sort()
        for a, b in zip(nums, nums[1:]):
            for missing in range(a + 1, b):
                gaps.append(f"{tli}{missing // seg_per_log:08X}{missing % seg_per_log:08X}")
    return gaps


def main(argv: list[str]) -> int:
    cmd, *args = argv or ["loop"]
    if cmd == "loop":
        loop()
    elif cmd == "once":
        print(json.dumps(ship_pass()))
    elif cmd == "status":
        status()
    elif cmd == "fetch":
        until = args[args.index("--until") + 1] if "--until" in args else None
        as_of = (datetime.fromisoformat(args[args.index("--as-of") + 1].replace("Z", "+00:00"))
                 if "--as-of" in args else None)
        start = args[args.index("--from") + 1] if "--from" in args else None
        return fetch(Path(args[0]), until, as_of, start)
    else:
        raise SystemExit(f"unknown command {cmd}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
