"""Secondary WORM archive replicator (Sprint 06.6, R38).

PULL model, run by the secondary archive's operators:
  * the primary archive is read with its read-only identity (DR kit ``archive_reader``:
    Read/List, no Write, no Delete), so nothing on the secondary side can alter the primary;
  * the secondary is written with ``replica-writer`` (Write/Read/List, no Admin), a
    credential that exists only on the secondary side (not in the primary's Vault), so the
    primary's operators and services cannot delete or overwrite the copies;
  * every secondary bucket has Object Lock with a default COMPLIANCE retention (created by
    archive_init.py with the secondary's own retention administrator).

For each object version of the primary (canaries ``_watch/`` and ``_wormtest/`` excepted):
  1. downloaded and hashed (SHA-256); when the primary recorded a ``sha256`` metadata
     value (backup sets) it must match, otherwise the version is NOT copied and the run
     reports ``primary_hash_mismatch`` (CRITICAL);
  2. written to the secondary (Content-MD5; the source's own metadata kept unchanged, plus
     replica-sha256, source version id and time);
  3. read back: COMPLIANCE lock in force for at least the policy, size equal, SHA-256 equal;
  4. recorded in the replication LEDGER: JSON objects ``_replica-ledger/<seq>.json`` in the
     same secondary bucket (locked like any object), each one carrying the SHA-256 of the
     previous one (hash chain). A fork, a gap or a broken link is ``ledger_broken``.

Each run also checks, without downloading:
  * every ledger entry still exists on the secondary with its size (``replica_missing``,
    ``replica_modified``), no delete marker on the secondary (``replica_delete_marker``);
  * every ledger entry still within the primary's retention still exists on the primary
    (``primary_missing``), no delete marker on the primary (``primary_delete_marker``);
  * the oldest primary version not yet replicated (``lag_seconds``).
A copy found missing, modified or corrupt is written again from the primary (new
version, new ledger entry marked ``repair``) when the primary still holds that version;
the problem is still reported. Versions on the secondary that no ledger entry names are
reported (``replica_unrecorded``) and ignored by restore.
Deep verification (``--deep``, or automatically every REPLICA_DEEP_INTERVAL seconds)
re-hashes every secondary object against the ledger (``replica_corrupt``) and every
primary object still present (``primary_corrupt``).

Output: one JSON line per bucket and one summary (``archive.replication_run``) on stdout,
stream ``audit``; ``outcome`` ok | degraded (a check found a problem) | failed (an archive
unreachable or a credential refused). Integrity problems are CRITICAL. Alerts:
ArchiveReplicationFailed, ArchiveReplicationIntegrity, ArchiveReplicationStale,
ArchiveReplicationLag (loki-rules/audit/rules.yaml).

  replicate.py run [--once] [--deep]     replicate + check (loop unless --once)
  replicate.py verify                    checks + deep verification, no copy
  replicate.py restore SET OUT_DIR       a backup set FROM THE SECONDARY, each file checked
                                         against the ledger and its metadata (exit 3 on any
                                         mismatch); the set's own MANIFEST HMAC is checked
                                         afterwards by restore.sh / archive-verify

Credentials are read from files (``*_FILE``) and never printed.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import sys
import signal
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, EndpointConnectionError

BUCKETS = {
    "cyberaudit-archive-backups": int(os.environ.get("ARCHIVE_BACKUP_RETENTION_DAYS", "35")),
    "cyberaudit-archive-logs": int(os.environ.get("ARCHIVE_LOG_RETENTION_DAYS", "400")),
}
SKIP_PREFIXES = ("_watch/", "_wormtest/")
LEDGER_PREFIX = "_replica-ledger/"
GENESIS = "0" * 64
STOP = threading.Event()  # set by SIGTERM/SIGINT: stop between objects, keep the ledger whole
CRED_ERRORS = {"InvalidAccessKeyId", "SignatureDoesNotMatch", "AccessDenied", "InvalidToken",
               "ExpiredToken", "Forbidden", "403"}
INTEGRITY = {"primary_hash_mismatch", "replica_write_corrupt", "replica_missing", "replica_modified",
             "replica_delete_marker", "primary_missing", "primary_delete_marker", "replica_corrupt",
             "primary_corrupt", "ledger_broken", "replica_lock_missing", "copy_failed"}


def _creds(path_env: str, prefix: str) -> tuple[str, str]:
    """Access/secret key from an env file (KEY=VALUE lines); the variable names end in
    _ACCESS_KEY / _SECRET_KEY after ``prefix``."""
    kv: dict[str, str] = {}
    for line in Path(os.environ[path_env]).read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv[f"{prefix}_ACCESS_KEY"], kv[f"{prefix}_SECRET_KEY"]


def _client(endpoint: str, ca: str, ak: str, sk: str):  # type: ignore[no-untyped-def]
    return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                        aws_access_key_id=ak, aws_secret_access_key=sk, verify=ca or True,
                        config=Config(retries={"max_attempts": 3, "mode": "standard"},
                                      connect_timeout=5, read_timeout=60, signature_version="s3v4"))


def primary_client():  # type: ignore[no-untyped-def]
    ak, sk = _creds("PRIMARY_CREDENTIALS_FILE", "CA_ARCHIVE_S3")
    return _client(os.environ["PRIMARY_ENDPOINT"], os.environ.get("PRIMARY_CA", ""), ak, sk)


def replica_client(cred_env: str = "REPLICA_CREDENTIALS_FILE"):  # type: ignore[no-untyped-def]
    ak, sk = _creds(cred_env, "REPLICA")
    return _client(os.environ["REPLICA_ENDPOINT"], os.environ.get("REPLICA_CA", ""), ak, sk)


def _code(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code") or exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode"))
    return type(exc).__name__


class ArchiveUnavailable(Exception):
    def __init__(self, side: str, exc: Exception) -> None:
        code = _code(exc)
        self.side = side
        self.credentials = code in CRED_ERRORS
        self.reason = f"{side}_credentials_rejected" if self.credentials else f"{side}_unavailable"
        super().__init__(f"{self.reason}: {code}")


def _guard(side: str, fn, *a, **kw):  # type: ignore[no-untyped-def]
    try:
        return fn(*a, **kw)
    except (EndpointConnectionError, BotoCoreError) as exc:
        raise ArchiveUnavailable(side, exc) from exc
    except ClientError as exc:
        if _code(exc) in CRED_ERRORS or exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0) >= 500:
            raise ArchiveUnavailable(side, exc) from exc
        raise


def _hash_stream(body, out=None) -> tuple[str, str, int]:  # type: ignore[no-untyped-def]
    sha, md5, n = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
    for chunk in iter(lambda: body.read(1 << 20), b""):
        sha.update(chunk)
        md5.update(chunk)
        n += len(chunk)
        if out is not None:
            out.write(chunk)
    return sha.hexdigest(), base64.b64encode(md5.digest()).decode(), n


def list_versions(s3, side: str, bucket: str) -> tuple[list[dict], list[dict]]:  # type: ignore[no-untyped-def]
    versions: list[dict] = []
    markers: list[dict] = []
    kw: dict[str, Any] = {"Bucket": bucket}
    while True:
        page = _guard(side, s3.list_object_versions, **kw)
        versions += page.get("Versions", [])
        markers += page.get("DeleteMarkers", [])
        if not page.get("IsTruncated"):
            break
        kw = {"Bucket": bucket, "KeyMarker": page.get("NextKeyMarker"),
              "VersionIdMarker": page.get("NextVersionIdMarker")}
    return versions, markers


@dataclass
class Ledger:
    bucket: str
    head_sha: str = GENESIS
    seq: int = 0
    entries: dict[tuple[str, str], dict] = field(default_factory=dict)  # (key, src_version) -> entry
    problems: list[str] = field(default_factory=list)
    quarantined: list[str] = field(default_factory=list)
    # Every secondary version any ledger entry ever named (copies superseded by a repair
    # stay on the secondary, locked, and are not "unrecorded").
    all_dst: set[tuple[str, str]] = field(default_factory=set)

    @classmethod
    def load(cls, s3, bucket: str, replica_versions: list[dict]) -> Ledger:  # type: ignore[no-untyped-def]
        led = cls(bucket)
        # Ledger objects an operator quarantined after investigating a ledger_broken alert
        # (e.g. an object injected with the writer credential): skipped, reported.
        quarantine = {k for k in os.environ.get("REPLICA_LEDGER_QUARANTINE", "").split(",") if k}
        objs = sorted((v for v in replica_versions if v["Key"].startswith(LEDGER_PREFIX)
                       and v["Key"] not in quarantine), key=lambda v: v["Key"])
        led.quarantined = sorted(quarantine & {v["Key"] for v in replica_versions})
        seen: set[int] = set()
        for v in objs:
            raw = _guard("replica", s3.get_object, Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])["Body"].read()
            try:
                doc = json.loads(raw)
                seq = int(doc["seq"])
            except (ValueError, KeyError, TypeError):
                led.problems.append(f"ledger_broken: unreadable {v['Key']}")
                continue
            if seq in seen:
                led.problems.append(f"ledger_broken: two ledger objects with seq {seq}")
                continue
            seen.add(seq)
            if seq != led.seq + 1 or doc.get("prev_sha256") != led.head_sha or doc.get("bucket") != bucket:
                led.problems.append(f"ledger_broken: seq {seq} does not continue the chain at {led.seq}")
                break
            for e in doc.get("entries", []):
                if not e.get("adopted"):
                    led.entries[(e["key"], e["src_version"])] = e
                led.all_dst.add((e["key"], e.get("dst_version") or ""))
            led.seq, led.head_sha = seq, hashlib.sha256(raw).hexdigest()
        return led

    def append(self, s3, entries: list[dict], now: dt.datetime) -> None:  # type: ignore[no-untyped-def]
        doc = {"version": 1, "bucket": self.bucket, "seq": self.seq + 1, "prev_sha256": self.head_sha,
               "created": now.isoformat(), "entries": entries}
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        key = f"{LEDGER_PREFIX}{self.seq + 1:012d}.json"
        _guard("replica", s3.put_object, Bucket=self.bucket, Key=key, Body=raw,
               ContentMD5=base64.b64encode(hashlib.md5(raw, usedforsecurity=False).digest()).decode(),
               Metadata={"sha256": hashlib.sha256(raw).hexdigest()})
        self.seq += 1
        self.head_sha = hashlib.sha256(raw).hexdigest()
        for e in entries:
            if not e.get("adopted"):
                self.entries[(e["key"], e["src_version"])] = e
            self.all_dst.add((e["key"], e.get("dst_version") or ""))


def _skip(key: str) -> bool:
    return key.startswith(SKIP_PREFIXES) or key.startswith(LEDGER_PREFIX)


def copy_version(src, dst, bucket: str, v: dict, days: int, now: dt.datetime, work: Path) -> tuple[dict | None, str | None]:  # type: ignore[no-untyped-def]
    """Copy one primary version; returns (ledger entry, problem)."""
    obj = _guard("primary", src.get_object, Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    claimed = (obj.get("Metadata") or {}).get("sha256")
    with tempfile.NamedTemporaryFile(dir=work) as tmp:
        sha, md5, size = _hash_stream(obj["Body"], tmp)
        if size != v["Size"]:
            return None, f"primary_hash_mismatch: {v['Key']} size {size} != listed {v['Size']}"
        if claimed and claimed != sha:
            return None, f"primary_hash_mismatch: {v['Key']} sha256 differs from its recorded value"
        tmp.flush()
        tmp.seek(0)
        # The source's own metadata is kept as it is (the WAL files carry their HMAC there:
        # without it a WAL copy cannot be authenticated on restore); ours is added.
        src_meta = dict(obj.get("Metadata") or {})
        meta = {**src_meta, "replica-sha256": sha, "src-version": v["VersionId"],
                "src-modified": v["LastModified"].isoformat()}
        put = _guard("replica", dst.put_object, Bucket=bucket, Key=v["Key"], Body=tmp, ContentMD5=md5,
                     Metadata=meta)
    dst_version = put.get("VersionId") or ""
    head = _guard("replica", dst.head_object, Bucket=bucket, Key=v["Key"], VersionId=dst_version) if dst_version \
        else _guard("replica", dst.head_object, Bucket=bucket, Key=v["Key"])
    until = head.get("ObjectLockRetainUntilDate")
    if head.get("ObjectLockMode") != "COMPLIANCE" or not until or until < now + dt.timedelta(days=days) - dt.timedelta(hours=1):
        return None, f"replica_lock_missing: {v['Key']} lock {head.get('ObjectLockMode')} until {until}"
    back = _guard("replica", dst.get_object, Bucket=bucket, Key=v["Key"], **({"VersionId": dst_version} if dst_version else {}))
    sha2, _, size2 = _hash_stream(back["Body"])
    if sha2 != sha or size2 != size:
        return None, f"replica_write_corrupt: {v['Key']} read back differs"
    if {k: (back.get("Metadata") or {}).get(k) for k in src_meta} != src_meta:
        return None, f"replica_write_corrupt: {v['Key']} metadata not kept"
    return {"key": v["Key"], "src_version": v["VersionId"], "src_modified": v["LastModified"].isoformat(),
            "size": size, "sha256": sha, "src_metadata": src_meta, "dst_version": dst_version,
            "replicated": now.isoformat(),
            "retain_until": until.isoformat()}, None


def adopt_interrupted(src, dst, bucket: str, unrecorded: list[tuple[str, str]], p_index: dict,  # type: ignore[no-untyped-def]
                      led: Ledger, now: dt.datetime) -> tuple[list[dict], list[tuple[str, str]]]:
    """A run stopped between a copy and its ledger batch leaves locked secondary versions
    that no entry names (they cannot be deleted). Such a version is ADOPTED, i.e.
    recorded in the ledger as ``adopted`` (known, never used by restore), only if its
    metadata names a primary version this replicator knows (``src-version``), its
    re-hash equals its ``replica-sha256`` and, when the primary still holds that
    version, the primary's own hash. Anything else stays ``replica_unrecorded``."""
    adopted: list[dict] = []
    left: list[tuple[str, str]] = []
    for key, ver in unrecorded:
        try:
            head = _guard("replica", dst.head_object, Bucket=bucket, Key=key, VersionId=ver)
            meta = head.get("Metadata") or {}
            src_ver, claimed = meta.get("src-version"), meta.get("replica-sha256")
            known = (key, src_ver) in p_index or (key, src_ver) in led.entries
            if not (src_ver and claimed and known):
                left.append((key, ver))
                continue
            sha = _hash_stream(_guard("replica", dst.get_object, Bucket=bucket, Key=key, VersionId=ver)["Body"])[0]
            if (key, src_ver) in led.entries:
                expected = led.entries[(key, src_ver)]["sha256"]
            else:
                expected = _hash_stream(_guard("primary", src.get_object, Bucket=bucket, Key=key,
                                               VersionId=src_ver)["Body"])[0]
            if sha != claimed or sha != expected:
                left.append((key, ver))
                continue
            adopted.append({"key": key, "src_version": src_ver, "dst_version": ver, "sha256": sha,
                            "size": head.get("ContentLength"), "adopted": True, "recorded": now.isoformat()})
        except ClientError:
            left.append((key, ver))
    if adopted:
        led.append(dst, adopted, now)
    return adopted, left


def replicate_bucket(src, dst, bucket: str, days: int, now: dt.datetime, *, copy: bool, deep: bool,
                     work: Path, max_copy: int) -> dict:  # type: ignore[no-untyped-def]
    problems: list[str] = []
    p_versions, p_markers = list_versions(src, "primary", bucket)
    r_versions, r_markers = list_versions(dst, "replica", bucket)
    led = Ledger.load(dst, bucket, r_versions)
    problems += led.problems
    problems += [f"ledger_quarantined: {k}" for k in led.quarantined]
    p_index = {(v["Key"], v["VersionId"]): v for v in p_versions if not _skip(v["Key"])}
    # Probe and test objects (``_watch/``, ``_wormtest/``: written by archive_watch and
    # worm_test on either store) are never replicated, so they are not "unrecorded" on
    # the secondary either; the ledger prefix is checked by Ledger.load.
    r_index = {(v["Key"], v["VersionId"]): v for v in r_versions if not _skip(v["Key"])}
    ledger_keys = [v["Key"] for v in r_versions if v["Key"].startswith(LEDGER_PREFIX)]
    if len(ledger_keys) != len(set(ledger_keys)):
        led.problems.append("ledger_broken: a ledger object has more than one version")
        problems.append(led.problems[-1])
    for m in p_markers:
        if not _skip(m["Key"]):
            problems.append(f"primary_delete_marker: {m['Key']}")
    for m in r_markers:
        problems.append(f"replica_delete_marker: {m['Key']}")
    # The secondary as the ledger describes it.
    damaged: set[tuple[str, str]] = set()
    recorded_dst: set[tuple[str, str]] = set()
    for (key, src_ver), e in led.entries.items():
        rv = r_index.get((key, e["dst_version"])) if e.get("dst_version") else next(
            (v for (k, _), v in r_index.items() if k == key), None)
        if rv is None:
            problems.append(f"replica_missing: {key}")
            damaged.add((key, src_ver))
        else:
            recorded_dst.add((key, rv["VersionId"]))
            if rv["Size"] != e["size"]:
                problems.append(f"replica_modified: {key} size {rv['Size']} != {e['size']}")
                damaged.add((key, src_ver))
    # Entries written before Sprint 06.6's metadata fix: copied again once (WARNING).
    legacy = [k for k, e in led.entries.items() if "src_metadata" not in e and k not in damaged]
    if legacy:
        problems.append(f"replica_metadata_missing: {len(legacy)} copies without the source metadata, copied again")
        damaged.update(legacy)
    unrecorded = [k for k in r_index if k not in recorded_dst and k not in led.all_dst]
    adopted: list[dict] = []
    if unrecorded and copy and not led.problems:
        adopted, unrecorded = adopt_interrupted(src, dst, bucket, unrecorded, p_index, led, now)
    if unrecorded:  # e.g. an injected object, or a copy that fails the adoption checks
        problems.append(f"replica_unrecorded: {len(unrecorded)} versions not in the ledger (ignored by restore)")
    # The primary as the ledger remembers it (within the primary's retention).
    for (key, src_ver), e in led.entries.items():
        if (key, src_ver) not in p_index:
            written = dt.datetime.fromisoformat(e["src_modified"])
            if now < written + dt.timedelta(days=days):
                problems.append(f"primary_missing: {key}")
    verified = 0
    if deep:  # re-hash both copies against the ledger
        for (key, src_ver), e in led.entries.items():
            if STOP.is_set():
                break
            if (key, src_ver) in damaged:
                continue
            kw = {"VersionId": e["dst_version"]} if e.get("dst_version") else {}
            try:
                sha = _hash_stream(dst.get_object(Bucket=bucket, Key=key, **kw)["Body"])[0]
            except (ClientError, BotoCoreError):
                sha = "unreadable"
            if sha != e["sha256"]:
                problems.append(f"replica_corrupt: {key} ({'unreadable' if sha == 'unreadable' else 'hash differs'})")
                damaged.add((key, src_ver))
            if (key, src_ver) in p_index:
                try:
                    psha = _hash_stream(src.get_object(Bucket=bucket, Key=key, VersionId=src_ver)["Body"])[0]
                except (ClientError, BotoCoreError):
                    psha = "unreadable"
                if psha != e["sha256"]:
                    problems.append(f"primary_corrupt: {key} ({'unreadable' if psha == 'unreadable' else 'hash differs'})")
            verified += 1
    pending = sorted((v for k, v in p_index.items() if k not in led.entries), key=lambda v: v["LastModified"])
    # A damaged copy is written again from the primary (new version, new ledger entry),
    # provided the primary still holds that version and it still matches.
    repairs = [p_index[k] for k in sorted(damaged) if k in p_index]
    copied = copied_bytes = repaired = 0
    if copy and not led.problems:
        batch: list[dict] = []
        for v in pending[:max_copy] + repairs:
            if STOP.is_set():  # SIGTERM: finish the ledger batch of what was copied, then exit
                problems.append("run_interrupted: stop requested, remaining copies left for the next run")
                break
            try:
                entry, problem = copy_version(src, dst, bucket, v, days, now, work)
            except ClientError as exc:  # e.g. a version that vanished between list and get
                entry, problem = None, f"copy_failed: {v['Key']} ({_code(exc)})"
            if problem:
                problems.append(problem)
                continue
            assert entry is not None
            if (v["Key"], v["VersionId"]) in damaged:
                entry["repair"] = True
                repaired += 1
            batch.append(entry)
            copied += 1
            copied_bytes += entry["size"]
            if len(batch) >= 200:
                led.append(dst, batch, now)
                batch = []
        if batch:
            led.append(dst, batch, now)
        pending = [v for v in pending if (v["Key"], v["VersionId"]) not in led.entries]
    lag = int((now - pending[0]["LastModified"]).total_seconds()) if pending else 0
    return {"bucket": bucket, "primary_versions": len(p_index), "replicated_total": len(led.entries),
            "adopted": len(adopted), "copied": copied, "copied_bytes": copied_bytes, "repaired": repaired, "pending": len(pending), "lag_seconds": lag,
            "deep_verified": verified, "ledger_seq": led.seq, "ledger_head": led.head_sha[:16],
            "problems": problems}


def _emit(event: str, level: str, **fields: object) -> None:
    print(json.dumps({"service": "archive-replicator", "stream": "audit", "event": event, "level": level,
                      "ts": dt.datetime.now(dt.timezone.utc).isoformat(), **fields}), flush=True)


def run_once(*, copy: bool, deep: bool) -> int:
    now = dt.datetime.now(dt.timezone.utc)
    work = Path(os.environ.get("REPLICA_WORK", tempfile.gettempdir()))
    max_copy = int(os.environ.get("REPLICA_MAX_COPY", "100000"))
    t0 = time.monotonic()
    results: list[dict] = []
    failure: ArchiveUnavailable | None = None
    try:
        src, dst = primary_client(), replica_client()
        for bucket, days in BUCKETS.items():
            r = replicate_bucket(src, dst, bucket, days, now, copy=copy, deep=deep, work=work, max_copy=max_copy)
            integrity = [p for p in r["problems"] if p.split(":", 1)[0] in INTEGRITY]
            _emit("archive.replication_bucket", "CRITICAL" if integrity else "INFO",
                  outcome="degraded" if r["problems"] else "ok", **r)
            results.append(r)
    except ArchiveUnavailable as exc:
        failure = exc
    problems = [p for r in results for p in r["problems"]]
    if failure:
        outcome, level = "failed", "CRITICAL" if failure.credentials else "ERROR"
        problems.append(failure.reason)
    elif problems:
        outcome = "degraded"
        level = "CRITICAL" if any(p.split(":", 1)[0] in INTEGRITY for p in problems) else "WARNING"
    else:
        outcome, level = "ok", "INFO"
    _emit("archive.replication_run", level, outcome=outcome, deep=deep,
          copied=sum(r["copied"] for r in results), copied_bytes=sum(r["copied_bytes"] for r in results),
          pending=sum(r["pending"] for r in results), lag_seconds=max((r["lag_seconds"] for r in results), default=0),
          problems=problems[:50], problem_count=len(problems), duration_s=round(time.monotonic() - t0, 2))
    return {"ok": 0, "degraded": 1, "failed": 2}[outcome]


def restore(set_name: str, out: Path) -> int:
    """A backup set from the secondary, each file checked against the ledger."""
    bucket = "cyberaudit-archive-backups"
    s3 = replica_client()  # the reader identity in restore runs (Read/List only)
    r_versions, _ = list_versions(s3, "replica", bucket)
    led = Ledger.load(s3, bucket, r_versions)
    if led.problems:
        print(json.dumps({"restore": set_name, "result": "refused", "problems": led.problems}))
        return 3
    by_key: dict[str, dict] = {}
    for (key, _), e in led.entries.items():
        if key.startswith(f"{set_name}/") and (key not in by_key or e["src_modified"] > by_key[key]["src_modified"]):
            by_key[key] = e
    if not by_key:
        print(json.dumps({"restore": set_name, "result": "refused", "problems": ["set not in the ledger"]}))
        return 3
    out.mkdir(parents=True, exist_ok=True)
    bad: list[str] = []
    for key, e in sorted(by_key.items()):
        name = key.split("/", 1)[1]
        if "/" in name or name in ("", ".", ".."):
            bad.append(f"unsafe key in set {set_name}")
            continue
        try:
            obj = s3.get_object(Bucket=bucket, Key=key, **({"VersionId": e["dst_version"]} if e.get("dst_version") else {}))
            with (out / name).open("wb") as f:
                sha, _, size = _hash_stream(obj["Body"], f)
            meta = (obj.get("Metadata") or {}).get("replica-sha256")
        except (ClientError, BotoCoreError) as exc:
            bad.append(f"{name}: unreadable on the secondary ({_code(exc)})")
            (out / name).unlink(missing_ok=True)
            continue
        if sha != e["sha256"] or size != e["size"] or meta != e["sha256"] or any(
                (obj.get("Metadata") or {}).get(k) != v for k, v in (e.get("src_metadata") or {}).items()):
            bad.append(f"{name}: hash differs from the ledger")
            (out / name).unlink()
    print(json.dumps({"restore": set_name, "source": "secondary", "files": len(by_key) - len(bad),
                      "result": "refused" if bad else "ok", "problems": bad}))
    return 3 if bad else 0


def main() -> None:
    p = argparse.ArgumentParser(description="secondary WORM archive replicator (R38)")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--once", action="store_true")
    r.add_argument("--deep", action="store_true")
    sub.add_parser("verify")
    rs = sub.add_parser("restore")
    rs.add_argument("set")
    rs.add_argument("out", type=Path)
    a = p.parse_args()
    # Python is PID 1 in the container: without a handler SIGTERM is ignored and the run
    # is killed (SIGKILL) mid-copy. With it, the current object completes and its ledger
    # batch is written (compose: stop_grace_period).
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: STOP.set())
    if a.cmd == "verify":
        sys.exit(run_once(copy=False, deep=True))
    if a.cmd == "restore":
        sys.exit(restore(a.set, a.out))
    if a.once:
        sys.exit(run_once(copy=True, deep=a.deep))
    interval = int(os.environ.get("REPLICA_INTERVAL", "300"))
    deep_every = int(os.environ.get("REPLICA_DEEP_INTERVAL", "86400"))
    last_deep = 0.0
    while not STOP.is_set():
        deep = time.time() - last_deep >= deep_every
        run_once(copy=True, deep=deep)
        if deep:
            last_deep = time.time()
        Path(os.environ.get("REPLICA_READY_FILE", "/tmp/replica-ready")).touch()
        STOP.wait(interval)


if __name__ == "__main__":
    main()
