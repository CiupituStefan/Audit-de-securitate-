"""Archive initialisation (idempotent): object-lock buckets with a default COMPLIANCE
retention. COMPLIANCE: nobody, the archive retention administrator included, can
delete a locked object version or shorten its retention before it expires.

Sprint 06.4 (R31):
  * the identity used here is the archive *retention* administrator: Admin on the two
    archive buckets only (no global Admin), held by this job alone (Vault policy
    svc-archive-init; human access only with the break-glass quorum, alerted);
  * a default rule found lower than the policy (misconfiguration, or abuse of that
    identity) is reported (``archive.default_rule_restored``) and restored;
  * ``--repair-since ISO-TIME``: objects written since then with a retention shorter
    than the policy (they were written under the lowered rule) get their retention
    extended to the policy. Extending is allowed in COMPLIANCE mode; shortening is not.
"""
import argparse
import datetime as dt
import json
import os
import sys

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

BUCKETS = {
    # bucket: default retention in days
    "cyberaudit-archive-logs": int(os.environ.get("ARCHIVE_LOG_RETENTION_DAYS", "400")),
    "cyberaudit-archive-backups": int(os.environ.get("ARCHIVE_BACKUP_RETENTION_DAYS", "35")),
}


def log(event: str, level: str = "INFO", **fields: object) -> None:
    print(json.dumps({"service": "archive-init", "stream": "audit", "event": event,
                      "level": level, **fields}), flush=True)


def repair(s3, bucket: str, days: int, since: dt.datetime) -> None:  # type: ignore[no-untyped-def]
    extended = checked = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []):
            if v["LastModified"] < since:
                continue
            checked += 1
            want = v["LastModified"] + dt.timedelta(days=days)
            try:
                cur = s3.get_object_retention(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
                until = cur["Retention"].get("RetainUntilDate")
            except ClientError:
                until = None
            if until is None or until < want - dt.timedelta(minutes=1):
                s3.put_object_retention(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                        Retention={"Mode": "COMPLIANCE", "RetainUntilDate": want})
                extended += 1
    log("archive.retention_repaired", "WARNING" if extended else "INFO", bucket=bucket,
        since=since.isoformat(), versions_checked=checked, versions_extended=extended)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--repair-since", help="ISO time: extend short retentions written since")
    args = p.parse_args()
    since = dt.datetime.fromisoformat(args.repair_since) if args.repair_since else None
    if since and since.tzinfo is None:
        since = since.replace(tzinfo=dt.timezone.utc)
    s3 = boto3.client(
        "s3",
        endpoint_url=os.environ["ARCHIVE_ENDPOINT"],
        region_name="us-east-1",
        aws_access_key_id=os.environ["ARCHIVE_ADMIN_ACCESS_KEY"],
        aws_secret_access_key=os.environ["ARCHIVE_ADMIN_SECRET_KEY"],
        config=Config(retries={"max_attempts": 10, "mode": "standard"}),
    )
    for bucket, days in BUCKETS.items():
        try:
            s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
            print(f"bucket {bucket} created with object lock")
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                raise
            print(f"bucket {bucket} present")
            try:
                cur = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
                rule = cur.get("Rule", {}).get("DefaultRetention", {})
                if rule.get("Mode") != "COMPLIANCE" or int(rule.get("Days", 0)) < days:
                    log("archive.default_rule_restored", "CRITICAL", bucket=bucket,
                        found_mode=rule.get("Mode"), found_days=rule.get("Days"), policy_days=days)
            except ClientError:
                pass
        s3.put_object_lock_configuration(
            Bucket=bucket,
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": days}},
            },
        )
        got = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
        versioning = s3.get_bucket_versioning(Bucket=bucket).get("Status")
        rule = got["Rule"]["DefaultRetention"]
        print(f"{bucket}: versioning={versioning} default retention {rule['Mode']} {rule['Days']} days")
        if versioning != "Enabled" or rule["Mode"] != "COMPLIANCE":
            sys.exit(f"{bucket}: object lock not in force")
        if since:
            repair(s3, bucket, days, since)


if __name__ == "__main__":
    main()
