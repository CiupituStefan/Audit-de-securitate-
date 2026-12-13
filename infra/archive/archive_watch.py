"""WORM archive retention monitor (Sprint 06.4, R31).

The retention administrator of the archive can still lower the default retention rule
of a bucket. That never touches objects already written (COMPLIANCE: no identity can
shorten or delete a locked version), but objects written afterwards would be locked
for less time. Reading the lock configuration needs that same administrator right,
so this monitor uses no privileged identity: it checks what the archive *does*.

Every run, for each archive bucket:
  * writes a small canary object (no lock headers: the default rule applies) and
    reads back its effective lock: mode must be COMPLIANCE and the retention at least
    the policy (in days);
  * reads back the lock of the most recent objects (written within the retention
    period): each must still be COMPLIANCE-locked.
One JSON line per bucket on stdout (``archive.retention_check``, outcome ok or drift;
drift is CRITICAL), collected into the audit stream and alerted (ArchiveRetentionDrift).

Identity: archive-watch (write and read the two buckets; no Admin, no delete).
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import sys
import time

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

POLICY = {
    "cyberaudit-archive-logs": int(os.environ.get("ARCHIVE_LOG_RETENTION_DAYS", "400")),
    "cyberaudit-archive-backups": int(os.environ.get("ARCHIVE_BACKUP_RETENTION_DAYS", "35")),
}
CANARY_PREFIX = "_watch/"
SAMPLE = int(os.environ.get("ARCHIVE_WATCH_SAMPLE", "50"))


def client():  # type: ignore[no-untyped-def]
    return boto3.client(
        "s3",
        endpoint_url=os.environ["ARCHIVE_ENDPOINT"],
        region_name="us-east-1",
        aws_access_key_id=os.environ["ARCHIVE_WATCH_ACCESS_KEY"],
        aws_secret_access_key=os.environ["ARCHIVE_WATCH_SECRET_KEY"],
        config=Config(retries={"max_attempts": 3, "mode": "standard"}),
    )


def check_bucket(s3, bucket: str, days: int, now: dt.datetime) -> dict:  # type: ignore[no-untyped-def]
    problems: list[str] = []
    body = json.dumps({"canary": now.isoformat()}).encode()
    key = f"{CANARY_PREFIX}{now.strftime('%Y%m%dT%H%M%SZ')}"
    s3.put_object(Bucket=bucket, Key=key, Body=body,
                  ContentMD5=base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode())
    head = s3.head_object(Bucket=bucket, Key=key)
    mode = head.get("ObjectLockMode")
    until = head.get("ObjectLockRetainUntilDate")
    written = head.get("LastModified") or now
    effective = (until - written).total_seconds() / 86400 if until else 0.0
    if mode != "COMPLIANCE":
        problems.append(f"canary lock mode {mode}")
    if effective < days - 0.01:
        problems.append(f"canary retention {effective:.2f} days < policy {days}")
    # Existing objects written within the retention period must still be locked.
    recent: list[dict] = []
    token = None
    while True:
        kw = {"Bucket": bucket, "MaxKeys": 1000}
        if token:
            kw["ContinuationToken"] = token
        page = s3.list_objects_v2(**kw)
        recent += [o for o in page.get("Contents", []) if not o["Key"].startswith(CANARY_PREFIX)
                   and (now - o["LastModified"]).total_seconds() < (days - 1) * 86400]
        token = page.get("NextContinuationToken")
        if not token:
            break
    recent.sort(key=lambda o: o["LastModified"], reverse=True)
    checked = unlocked = 0
    for obj in recent[:SAMPLE]:
        h = s3.head_object(Bucket=bucket, Key=obj["Key"])
        checked += 1
        u = h.get("ObjectLockRetainUntilDate")
        if h.get("ObjectLockMode") != "COMPLIANCE" or not u or u <= now:
            unlocked += 1
    if unlocked:
        problems.append(f"{unlocked} of {checked} recent objects not COMPLIANCE-locked")
    return {
        "bucket": bucket, "policy_days": days, "canary_mode": mode,
        "canary_retention_days": round(effective, 3), "recent_checked": checked,
        "recent_unlocked": unlocked, "problems": problems,
        "outcome": "drift" if problems else "ok",
    }


def run_once() -> int:
    now = dt.datetime.now(dt.timezone.utc)
    s3 = client()
    drift = 0
    for bucket, days in POLICY.items():
        try:
            result = check_bucket(s3, bucket, days, now)
        except (ClientError, BotoCoreError) as exc:
            code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
            result = {"bucket": bucket, "outcome": "drift", "problems": [f"check failed: {code}"]}
        drift += result["outcome"] != "ok"
        print(json.dumps({
            "service": "archive-watch", "stream": "audit", "event": "archive.retention_check",
            "level": "CRITICAL" if result["outcome"] != "ok" else "INFO",
            "ts": now.isoformat(), **result,
        }), flush=True)
    return 1 if drift else 0


def main() -> None:
    p = argparse.ArgumentParser(description="WORM archive retention monitor")
    p.add_argument("--once", action="store_true", help="one run; exit 1 on drift")
    args = p.parse_args()
    if args.once:
        sys.exit(run_once())
    interval = int(os.environ.get("ARCHIVE_WATCH_INTERVAL", "3600"))
    while True:
        run_once()
        open("/tmp/watch-ready", "w").close()  # noqa: SIM115 (health marker)
        time.sleep(interval)


if __name__ == "__main__":
    main()
