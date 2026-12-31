#!/usr/bin/env bash
# Inside the "restore" container (see restore.sh): one backup set from the archive into
# the empty database and the empty file storage of a new installation.
set -euo pipefail
name=${1:?name of the set}
secret() { tr -d '\n' < "/run/secrets/$1"; }
export CA_ARCHIVE_S3_ACCESS_KEY CA_ARCHIVE_S3_SECRET_KEY CA_RESTORE_S3_ACCESS_KEY CA_RESTORE_S3_SECRET_KEY
CA_ARCHIVE_S3_ACCESS_KEY=$(secret archive_s3_access_key); CA_ARCHIVE_S3_SECRET_KEY=$(secret archive_s3_secret_key)
CA_RESTORE_S3_ACCESS_KEY=$(secret s3_access_key); CA_RESTORE_S3_SECRET_KEY=$(secret s3_secret_key)
CA_RESTORE_ADMIN_URL="postgresql://postgres:$(secret pg_admin_password)@postgres:5432/cyberaudit"
export CA_RESTORE_ADMIN_URL CA_RESTORE_ROLE=cyberaudit_owner CA_RESTORE_INTO_EMPTY=1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 /backup/s3_tool.py archive-get "$name" "$work/set"
bash /backup/restore.sh "$work/set" cyberaudit "$work/storage"
if [ -d "$work/storage/objects-copy" ]; then
  python3 /backup/s3_tool.py restore-bucket "$work/storage/objects-copy"
fi
