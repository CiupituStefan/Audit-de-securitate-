"""Archive initialisation (idempotent): object-lock buckets with a default COMPLIANCE
retention. COMPLIANCE: nobody, the archive administrator included, can delete a
locked object version or shorten its retention before it expires."""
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
