#!/usr/bin/env bash
# CYBERAUDIT PRO - backup of one installation (R8).
#
# Produces one backup set: a PostgreSQL custom-format dump, an archive of the object
# storage (already encrypted per object by the application keyring) and a manifest
# with the SHA-256 of every file. Each file is encrypted again with a passphrase that
# lives only in the secrets manager (never next to the backups); the manifest is
# authenticated with an HMAC derived from the same secret.
#
# Environment:
#   CA_BACKUP_DATABASE_URL     libpq URL of a dedicated backup role (pg_read_all_data,
#                              no write privilege); never the owner or the migrator
#   CA_BACKUP_STORAGE_DIR      local storage root (CA_STORAGE_LOCAL_DIR); for S3 the
#                              bucket is copied by the storage platform (versioning +
#                              replication), see docs/OPERATIONS.md
#   CA_BACKUP_DEST             directory receiving backup sets (mounted, off-host)
#   CA_BACKUP_PASSPHRASE_FILE  file with the encryption passphrase (>= 32 characters)
#   CA_BACKUP_RETENTION_DAYS   delete sets older than this (default 35)
#   CA_BACKUP_S3_ENDPOINT/_REGION/_BUCKET/_ACCESS_KEY/_SECRET_KEY
#                              optional: hot copy of the documents bucket with a
#                              read-only identity (objects stay encrypted by the app)
#   CA_BACKUP_VAULT_TOKEN_FILE optional: Vault token of the backup AppRole; adds a Raft
#                              snapshot of Vault (CA_BACKUP_VAULT_ADDR, CA_BACKUP_VAULT_CACERT)
#   CA_BACKUP_CONFIG_DIR       optional: non-secret configuration to include (tar)
#   CA_BACKUP_BASEBACKUP=1     optional (Sprint 06.5): also a physical base backup
#                              (pg_basebackup, verified with pg_verifybackup) for
#                              point-in-time recovery with the archived WAL
#                              (wal_ship.py); CA_BACKUP_REPLICATION_URL: a separate
#                              login with REPLICATION only (cyberaudit_basebackup)
#   CA_ARCHIVE_S3_ENDPOINT/_REGION/_BUCKET/_ACCESS_KEY/_SECRET_KEY
#                              optional: write-only copy of the set to the WORM archive
#                              (separate infrastructure, Object Lock COMPLIANCE)
set -Eeuo pipefail
umask 077

: "${CA_BACKUP_DATABASE_URL:?}" "${CA_BACKUP_DEST:?}" "${CA_BACKUP_PASSPHRASE_FILE:?}"
retention=${CA_BACKUP_RETENTION_DAYS:-35}

stamp=$(date -u +%Y%m%dT%H%M%SZ)
set_dir="$CA_BACKUP_DEST/cyberaudit-$stamp"
work=$(mktemp -d)
here=$(cd "$(dirname "$0")" && pwd)
step=start

log() { printf '{"ts":"%s","service":"backup","level":"%s","message":"%s"}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)" "$1" "$2"; }
# Any failure is logged in a fixed form that the log pipeline turns into the
# cyberaudit_job_runs_total{job="backup",outcome="failure"} metric (alert BackupFailed);
# an incomplete set is removed so it can never be mistaken for a good one.
on_err() {
  [ "$BASH_SUBSHELL" -eq 0 ] || return 0
  if [ "$step" = archive ]; then
    # Sprint 06.5 (R38): the archive is unreachable but the set is complete and verified
    # locally: keep it, marked, so it is copied to the archive by the next run
    # (schedule.sh) instead of losing the day's backup. Still a failure (alerted).
    touch "$set_dir/ARCHIVE_PENDING"
    log ERROR "backup failed at step archive (exit $1): set $(basename "$set_dir") kept locally, archive copy pending"
    return 0
  fi
  if [ "$step" = archive-pending ]; then  # this run's set is archived; an older one is not
    log ERROR "backup failed at step archive (exit $1): an older pending set is still not archived"
    return 0
  fi
  log ERROR "backup failed at step $step (exit $1)"; rm -rf "$set_dir"
}
trap 'on_err $?' ERR
trap 'rm -rf "$work"' EXIT
mkdir -p "$set_dir"

step=passphrase
pass_len=$(head -n1 "$CA_BACKUP_PASSPHRASE_FILE" | tr -d '\n' | wc -c)
[ "$pass_len" -ge 32 ] || { echo "passphrase shorter than 32 characters" >&2; false; }

step=database; log INFO "database dump started"
pg_dump --format=custom --compress=6 --no-password --file "$work/database.dump" \
  --dbname "$CA_BACKUP_DATABASE_URL"
pg_restore --list "$work/database.dump" > /dev/null  # the dump is readable
revision=$(psql --no-password -Atc "SELECT version_num FROM alembic_version" "$CA_BACKUP_DATABASE_URL")

if [ "${CA_BACKUP_BASEBACKUP:-0}" = 1 ]; then
  step=basebackup; log INFO "physical base backup started"
  # Separate login with REPLICATION only (the logical-dump role stays a plain read-only
  # role, R27).
  : "${CA_BACKUP_REPLICATION_URL:?CA_BACKUP_REPLICATION_URL is required for the base backup}"
  pg_basebackup --dbname "$CA_BACKUP_REPLICATION_URL" --pgdata "$work/base" --format=plain \
    --wal-method=fetch --checkpoint=fast --label "cyberaudit-$stamp" --no-password \
    --manifest-checksums=SHA256
  pg_verifybackup --quiet "$work/base"  # files against the manifest, and the WAL it needs
  tar -C "$work/base" -czf "$work/basebackup.tar.gz" .
  rm -rf "$work/base"
fi

if [ -n "${CA_BACKUP_STORAGE_DIR:-}" ]; then
  step=storage; log INFO "storage archive started"
  tar -C "$CA_BACKUP_STORAGE_DIR" -cf "$work/storage.tar" .
elif [ -n "${CA_BACKUP_S3_BUCKET:-}" ]; then
  step=object-storage; log INFO "object storage hot copy started"
  mkdir "$work/s3"
  python3 "$here/s3_tool.py" snapshot-bucket "$work/s3"
  tar -C "$work/s3" -cf "$work/objects.tar" .
  rm -rf "$work/s3"
fi
if [ -n "${CA_BACKUP_VAULT_TOKEN_FILE:-}" ]; then
  step=vault; log INFO "vault snapshot started"
  python3 "$here/s3_tool.py" vault-snapshot "$work/vault.snap"
fi
if [ -n "${CA_BACKUP_CONFIG_DIR:-}" ]; then
  step=config
  tar -C "$CA_BACKUP_CONFIG_DIR" -cf "$work/config.tar" .
fi
step=encrypt

enc() {  # AES-256-CBC, PBKDF2-SHA512 600k iterations, random salt
  openssl enc -aes-256-cbc -salt -pbkdf2 -iter 600000 -md sha512 \
    -pass "file:$CA_BACKUP_PASSPHRASE_FILE" -in "$1" -out "$2"
}

{
  echo "format=cyberaudit-backup/1"
  echo "created_at=$stamp"
  echo "alembic_revision=$revision"
  for f in "$work"/database.dump "$work"/basebackup.tar.gz "$work"/storage.tar "$work"/objects.tar "$work"/vault.snap "$work"/config.tar; do
    [ -f "$f" ] || continue
    name=$(basename "$f")
    plain=$(sha256sum "$f" | cut -d' ' -f1)
    enc "$f" "$set_dir/$name.enc"
    cipher=$(sha256sum "$set_dir/$name.enc" | cut -d' ' -f1)
    echo "file=$name plain_sha256=$plain cipher_sha256=$cipher size=$(stat -c %s "$f")"
  done
} > "$set_dir/MANIFEST"
hmac_key=$(printf 'cyberaudit-backup-manifest' | openssl dgst -sha256 -hmac "$(head -n1 "$CA_BACKUP_PASSPHRASE_FILE")" | awk '{print $NF}')
openssl dgst -sha256 -mac HMAC -macopt "hexkey:$hmac_key" "$set_dir/MANIFEST" | awk '{print $NF}' > "$set_dir/MANIFEST.hmac"
if [ -n "${CA_ARCHIVE_S3_BUCKET:-}" ]; then
  step=archive; log INFO "archive upload started"
  python3 "$here/s3_tool.py" archive-put "$set_dir"
  # Sets an earlier run could not copy (archive unavailable then), oldest first.
  step=archive-pending
  for pending in $(ls -d "$CA_BACKUP_DEST"/cyberaudit-*/ARCHIVE_PENDING 2>/dev/null | sort); do
    old_set=$(dirname "$pending")
    python3 "$here/s3_tool.py" archive-put "$old_set"
    rm -f "$pending"
    log INFO "pending set $(basename "$old_set") copied to the archive"
  done
fi
step=done
log INFO "backup set $(basename "$set_dir") written (revision $revision)"

# Retention: whole sets only, never the newest one.
find "$CA_BACKUP_DEST" -maxdepth 1 -type d -name 'cyberaudit-*' -mtime "+$retention" \
  ! -path "$set_dir" -print -exec rm -rf {} + | while read -r old; do log INFO "retention removed $(basename "$old")"; done
echo "$set_dir"
