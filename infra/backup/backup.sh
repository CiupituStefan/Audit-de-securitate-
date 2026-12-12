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
set -euo pipefail
umask 077

: "${CA_BACKUP_DATABASE_URL:?}" "${CA_BACKUP_DEST:?}" "${CA_BACKUP_PASSPHRASE_FILE:?}"
retention=${CA_BACKUP_RETENTION_DAYS:-35}
pass_len=$(head -n1 "$CA_BACKUP_PASSPHRASE_FILE" | tr -d '\n' | wc -c)
[ "$pass_len" -ge 32 ] || { echo "passphrase shorter than 32 characters" >&2; exit 2; }

stamp=$(date -u +%Y%m%dT%H%M%SZ)
set_dir="$CA_BACKUP_DEST/cyberaudit-$stamp"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$set_dir"

log() { printf '{"ts":"%s","service":"backup","level":"%s","message":"%s"}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)" "$1" "$2"; }

log INFO "database dump started"
pg_dump --format=custom --compress=6 --no-password --file "$work/database.dump" \
  --dbname "$CA_BACKUP_DATABASE_URL"
pg_restore --list "$work/database.dump" > /dev/null  # the dump is readable
revision=$(psql --no-password -Atc "SELECT version_num FROM alembic_version" "$CA_BACKUP_DATABASE_URL")

if [ -n "${CA_BACKUP_STORAGE_DIR:-}" ]; then
  log INFO "storage archive started"
  tar -C "$CA_BACKUP_STORAGE_DIR" -cf "$work/storage.tar" .
fi

enc() {  # AES-256-CBC, PBKDF2-SHA512 600k iterations, random salt
  openssl enc -aes-256-cbc -salt -pbkdf2 -iter 600000 -md sha512 \
    -pass "file:$CA_BACKUP_PASSPHRASE_FILE" -in "$1" -out "$2"
}

{
  echo "format=cyberaudit-backup/1"
  echo "created_at=$stamp"
  echo "alembic_revision=$revision"
  for f in "$work"/database.dump "$work"/storage.tar; do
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
log INFO "backup set $(basename "$set_dir") written (revision $revision)"

# Retention: whole sets only, never the newest one.
find "$CA_BACKUP_DEST" -maxdepth 1 -type d -name 'cyberaudit-*' -mtime "+$retention" \
  ! -path "$set_dir" -print -exec rm -rf {} + | while read -r old; do log INFO "retention removed $(basename "$old")"; done
echo "$set_dir"
