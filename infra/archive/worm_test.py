"""WORM archive acceptance test against the real archive (Sprint 06.4, R31).

Run from the pilot bastion with each identity's credentials in the environment
(WT_<IDENTITY>_AK / _SK for reader, backup, logwriter, retadmin). The retention-admin
credential can only be read with the break-glass quorum (alerted). Every write goes
under ``_wormtest/``; objects with a short explicit retention expire within minutes,
the others keep the bucket's retention like any archive object (they cannot be removed).

Cases: an administrator without modify rights (reader), an identity with limited
rights (backup writer), the retention administrator trying to shorten a retention,
delete a version, bypass the lock, downgrade it, suspend versioning or delete the
bucket; a misconfiguration of the default rule (detected by archive_watch, existing
locks unchanged, repaired by archive_init --repair-since); a retention that expires.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

EP = os.environ.get("ARCHIVE_ENDPOINT", "https://archive-storage:8333")
LOGS, BACKUPS = "cyberaudit-archive-logs", "cyberaudit-archive-backups"
RESULTS: list[dict] = []


def cl(name: str):  # type: ignore[no-untyped-def]
    return boto3.client("s3", endpoint_url=EP, region_name="us-east-1",
                        aws_access_key_id=os.environ[f"WT_{name}_AK"],
                        aws_secret_access_key=os.environ[f"WT_{name}_SK"],
                        config=Config(retries={"max_attempts": 2}))


def expect(case: str, want: str, fn) -> None:  # type: ignore[no-untyped-def]
    try:
        fn()
        got = "allowed"
    except ClientError as exc:
        got = "refused:" + exc.response["Error"]["Code"]
    ok = got == "allowed" if want == "allowed" else got.startswith("refused")
    RESULTS.append({"case": case, "expected": want, "got": got, "result": "PASS" if ok else "FAIL"})


def put(c, bucket: str, key: str, **kw) -> str:  # type: ignore[no-untyped-def]
    body = f"wormtest {key} {time.time()}".encode()
    out = c.put_object(Bucket=bucket, Key=key, Body=body,
                       ContentMD5=base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode(), **kw)
    return out.get("VersionId") or ""


def main() -> int:
    reader, backup, logw, ret = cl("READER"), cl("BACKUP"), cl("LOGWRITER"), cl("RETADMIN")
    now = dt.datetime.now(dt.timezone.utc)
    soon = now + dt.timedelta(days=1)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    # A locked object in each bucket (default rule applies).
    vb = put(backup, BACKUPS, f"_wormtest/{stamp}/locked")
    vl = put(logw, LOGS, f"_wormtest/{stamp}/locked")
    kb, kl = f"_wormtest/{stamp}/locked", f"_wormtest/{stamp}/locked"
    before = ret.get_object_retention(Bucket=BACKUPS, Key=kb, VersionId=vb)["Retention"]
    lock = lambda d: {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": d}}}  # noqa: E731
    shorten = {"Mode": "COMPLIANCE", "RetainUntilDate": soon}
    for who, c in (("reader (admin without modify rights)", reader), ("backup writer (limited rights)", backup)):
        expect(f"{who}: change the bucket lock rule", "refused", lambda c=c: c.put_object_lock_configuration(Bucket=BACKUPS, ObjectLockConfiguration=lock(1)))
        expect(f"{who}: delete a locked version", "refused", lambda c=c: c.delete_object(Bucket=BACKUPS, Key=kb, VersionId=vb))
        expect(f"{who}: shorten a retention", "refused", lambda c=c: c.put_object_retention(Bucket=BACKUPS, Key=kb, VersionId=vb, Retention=shorten))
    for bucket, key, ver in ((BACKUPS, kb, vb), (LOGS, kl, vl)):
        n = bucket.rsplit("-", 1)[-1]
        expect(f"retention admin: shorten a retention ({n})", "refused", lambda b=bucket, k=key, v=ver: ret.put_object_retention(Bucket=b, Key=k, VersionId=v, Retention=shorten))
        expect(f"retention admin: delete a locked version ({n})", "refused", lambda b=bucket, k=key, v=ver: ret.delete_object(Bucket=b, Key=k, VersionId=v))
        expect(f"retention admin: delete with governance bypass ({n})", "refused", lambda b=bucket, k=key, v=ver: ret.delete_object(Bucket=b, Key=k, VersionId=v, BypassGovernanceRetention=True))
        expect(f"retention admin: downgrade to GOVERNANCE ({n})", "refused", lambda b=bucket, k=key, v=ver: ret.put_object_retention(Bucket=b, Key=k, VersionId=v, Retention={"Mode": "GOVERNANCE", "RetainUntilDate": soon}))
        expect(f"retention admin: suspend versioning ({n})", "refused", lambda b=bucket: ret.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Suspended"}))
        expect(f"retention admin: delete the bucket ({n})", "refused", lambda b=bucket: ret.delete_bucket(Bucket=b))
    expect("retention admin: administer another bucket", "refused", lambda: ret.create_bucket(Bucket=f"wormtest-other-{stamp.lower()}"))

    # --- misconfiguration: the default rule of the logs bucket lowered to 1 day ---------
    sample = [o["Key"] for o in reader.list_objects_v2(Bucket=LOGS, MaxKeys=20).get("Contents", [])]
    until_before = {k: reader.head_object(Bucket=LOGS, Key=k).get("ObjectLockRetainUntilDate") for k in sample}
    t_mis = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=5)
    expect("retention admin: LOWER the default rule (residual power)", "allowed", lambda: ret.put_object_lock_configuration(Bucket=LOGS, ObjectLockConfiguration=lock(1)))
    short_key = f"_wormtest/{stamp}/written-during-misconfiguration"
    v_short = put(logw, LOGS, short_key)
    h = reader.head_object(Bucket=LOGS, Key=short_key)
    days_short = (h["ObjectLockRetainUntilDate"] - h["LastModified"]).total_seconds() / 86400
    watch = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "archive_watch.py"), "--once"],
                           capture_output=True, text=True, env={**os.environ, "ARCHIVE_WATCH_ACCESS_KEY": os.environ["WT_WATCH_AK"], "ARCHIVE_WATCH_SECRET_KEY": os.environ["WT_WATCH_SK"]})
    lines = [json.loads(x) for x in watch.stdout.splitlines() if x.startswith("{")]
    drift = [x for x in lines if x.get("bucket") == LOGS and x["outcome"] == "drift"]
    RESULTS.append({"case": "monitor detects the lowered rule", "expected": "drift, exit 1",
                    "got": f"exit {watch.returncode}, {drift[0]['problems'] if drift else 'no drift'}",
                    "result": "PASS" if watch.returncode == 1 and drift else "FAIL"})
    unchanged = all(reader.head_object(Bucket=LOGS, Key=k).get("ObjectLockRetainUntilDate") == u for k, u in until_before.items())
    RESULTS.append({"case": "existing locks unchanged by the lowered rule", "expected": f"{len(sample)} unchanged",
                    "got": "unchanged" if unchanged else "CHANGED", "result": "PASS" if unchanged else "FAIL"})
    RESULTS.append({"case": "object written during the misconfiguration", "expected": "short retention (the risk)",
                    "got": f"{days_short:.2f} days", "result": "PASS" if days_short < 2 else "FAIL"})
    rep = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "archive_init.py"), "--repair-since", t_mis.isoformat()],
                         capture_output=True, text=True, env={**os.environ, "ARCHIVE_ADMIN_ACCESS_KEY": os.environ["WT_RETADMIN_AK"], "ARCHIVE_ADMIN_SECRET_KEY": os.environ["WT_RETADMIN_SK"]})
    rlines = [json.loads(x) for x in rep.stdout.splitlines() if x.startswith("{")]
    restored = [x for x in rlines if x["event"] == "archive.default_rule_restored" and x["bucket"] == LOGS]
    repaired = [x for x in rlines if x["event"] == "archive.retention_repaired" and x["bucket"] == LOGS]
    h2 = reader.head_object(Bucket=LOGS, Key=short_key)
    days_after = (h2["ObjectLockRetainUntilDate"] - h2["LastModified"]).total_seconds() / 86400
    RESULTS.append({"case": "repair: rule restored and reported", "expected": "default_rule_restored (CRITICAL)",
                    "got": f"exit {rep.returncode}, restored={bool(restored)}", "result": "PASS" if rep.returncode == 0 and restored else "FAIL"})
    RESULTS.append({"case": "repair: short retention extended to the policy", "expected": ">= 400 days",
                    "got": f"{days_after:.2f} days, extended={repaired[0]['versions_extended'] if repaired else '?'}",
                    "result": "PASS" if days_after >= 399.99 else "FAIL"})
    watch2 = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "archive_watch.py"), "--once"],
                            capture_output=True, text=True, env={**os.environ, "ARCHIVE_WATCH_ACCESS_KEY": os.environ["WT_WATCH_AK"], "ARCHIVE_WATCH_SECRET_KEY": os.environ["WT_WATCH_SK"]})
    RESULTS.append({"case": "monitor after the repair", "expected": "ok, exit 0", "got": f"exit {watch2.returncode}",
                    "result": "PASS" if watch2.returncode == 0 else "FAIL"})

    # --- retention expiry ----------------------------------------------------------------
    exp_key = f"_wormtest/{stamp}/expires"
    until = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=45)
    v_exp = put(ret, BACKUPS, exp_key, ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until)
    expect("expiry: delete before the retain-until date", "refused", lambda: ret.delete_object(Bucket=BACKUPS, Key=exp_key, VersionId=v_exp))
    time.sleep(max(0.0, (until - dt.datetime.now(dt.timezone.utc)).total_seconds()) + 5)
    expect("expiry: reader still cannot delete after expiry (no right)", "refused", lambda: reader.delete_object(Bucket=BACKUPS, Key=exp_key, VersionId=v_exp))
    expect("expiry: delete after the retain-until date", "allowed", lambda: ret.delete_object(Bucket=BACKUPS, Key=exp_key, VersionId=v_exp))
    after = ret.get_object_retention(Bucket=BACKUPS, Key=kb, VersionId=vb)["Retention"]
    RESULTS.append({"case": "locked test object unchanged at the end", "expected": str(before["RetainUntilDate"]),
                    "got": str(after["RetainUntilDate"]), "result": "PASS" if after == before else "FAIL"})
    print(json.dumps({"run": stamp, "results": RESULTS,
                      "pass": sum(r["result"] == "PASS" for r in RESULTS),
                      "fail": sum(r["result"] == "FAIL" for r in RESULTS)}, indent=1, default=str))
    return 1 if any(r["result"] == "FAIL" for r in RESULTS) else 0


if __name__ == "__main__":
    sys.exit(main())
