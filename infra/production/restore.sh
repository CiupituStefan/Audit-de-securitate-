#!/usr/bin/env bash
# Brings one backup set back, on a NEW server (docs/LAUNCH.md, "Restoring").
#
#   infra/production/restore.sh            lists the sets of the archive
#   infra/production/restore.sh <set>      restores that set
#
# Before: .env filled in, ./secrets with the keys of the lost server (the backups and the
# files do not open without them), an EMPTY file storage bucket, and nothing started. A
# database or a bucket that holds anything is refused, never overwritten.
set -euo pipefail
cd "$(dirname "$0")"
if [ $# -eq 0 ]; then
  docker compose run --rm -T --no-deps --entrypoint bash restore -c '
    export CA_ARCHIVE_S3_ACCESS_KEY=$(cat /run/secrets/archive_s3_access_key)
    export CA_ARCHIVE_S3_SECRET_KEY=$(cat /run/secrets/archive_s3_secret_key)
    python3 /backup/s3_tool.py archive-list'
  exit 0
fi
if [ -n "$(docker compose ps -q --status running api worker beat)" ]; then
  echo "the platform is running: restore only into a new installation" >&2; exit 4
fi
docker compose up -d --wait postgres
docker compose run --rm -T db-roles > /dev/null   # the roles the backup refers to
docker compose run --rm -T --no-deps restore "$1"
# The journal of the restored database starts again with names the archive already has.
sed -i '/^CA_WAL_PREFIX=/d' .env
echo "CA_WAL_PREFIX=wal-$(date -u +%Y%m%dT%H%M%SZ)/" >> .env
echo "Restored. Now: docker compose -f infra/production/compose.yml up -d, then"
echo "  docker compose -f infra/production/compose.yml run --rm cli python -m app.cli backup-verify"
echo "and infra/production/check.sh"
