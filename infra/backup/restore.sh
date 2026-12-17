#!/usr/bin/env bash
# CYBERAUDIT PRO - restore of one backup set into a NEW database and storage root (R8).
#
#   restore.sh <backup-set-dir> <target-database-name> <target-storage-dir>
#   restore.sh --extract <backup-set-dir> <out-dir>
#
# --extract (disaster recovery, Sprint 06.3): verify and decrypt every file of the set
# into an empty directory, nothing else (the Vault snapshot is needed before any
# database or service exists). Needs only CA_BACKUP_PASSPHRASE_FILE.
#
# Never restores over an existing database or a non-empty storage directory. The
# manifest HMAC and every file's SHA-256 are verified before anything is restored.
#
# Environment:
#   CA_RESTORE_ADMIN_URL       libpq URL of the administrator used for the restore
#                              (break-glass credential, see docs/OPERATIONS.md); the
#                              database part is ignored
#   CA_RESTORE_ROLE            role that owns the restored objects (the owner role);
#                              optional in development
#   CA_BACKUP_PASSPHRASE_FILE  the backup passphrase
#   CA_RESTORE_INTO_EMPTY=1    allow an existing database with no relation at all (the
#                              empty database of a new cluster, disaster recovery)
# Afterwards: db-grants, db-integrity-check, backup-verify (docs/OPERATIONS.md).
set -euo pipefail
umask 077
extract_only=
if [ "${1:-}" = "--extract" ]; then
  extract_only=1; shift
  set_dir=${1:?backup set}; out_dir=${2:?output directory}
  : "${CA_BACKUP_PASSPHRASE_FILE:?}"
  if [ -d "$out_dir" ] && [ -n "$(ls -A "$out_dir")" ]; then
    echo "output directory not empty: refusing to overwrite" >&2; exit 4
  fi
else
  set_dir=${1:?backup set}; target_db=${2:?target database}; target_storage=${3:?target storage dir}
  : "${CA_RESTORE_ADMIN_URL:?}" "${CA_BACKUP_PASSPHRASE_FILE:?}"
  [[ "$target_db" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || { echo "invalid database name" >&2; exit 2; }
fi
hmac_key=$(printf 'cyberaudit-backup-manifest' | openssl dgst -sha256 -hmac "$(head -n1 "$CA_BACKUP_PASSPHRASE_FILE")" | awk '{print $NF}')
actual=$(openssl dgst -sha256 -mac HMAC -macopt "hexkey:$hmac_key" "$set_dir/MANIFEST" | awk '{print $NF}')
[ "$actual" = "$(cat "$set_dir/MANIFEST.hmac")" ] || { echo "MANIFEST authentication failed" >&2; exit 3; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
while read -r line; do
  case "$line" in file=*) ;; *) continue ;; esac
  name=$(sed -E 's/^file=([^ ]+).*/\1/' <<<"$line")
  plain=$(sed -E 's/.*plain_sha256=([0-9a-f]{64}).*/\1/' <<<"$line")
  cipher=$(sed -E 's/.*cipher_sha256=([0-9a-f]{64}).*/\1/' <<<"$line")
  [ "$(sha256sum "$set_dir/$name.enc" | cut -d' ' -f1)" = "$cipher" ] || { echo "$name: ciphertext hash mismatch" >&2; exit 3; }
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha512 \
    -pass "file:$CA_BACKUP_PASSPHRASE_FILE" -in "$set_dir/$name.enc" -out "$work/$name"
  [ "$(sha256sum "$work/$name" | cut -d' ' -f1)" = "$plain" ] || { echo "$name: plaintext hash mismatch" >&2; exit 3; }
  echo "verified $name"
done < "$set_dir/MANIFEST"
if [ -n "$extract_only" ]; then
  mkdir -p "$out_dir"
  cp "$work"/* "$out_dir"/
  cp "$set_dir/MANIFEST" "$out_dir/MANIFEST"
  echo "set verified and extracted into $out_dir"
  exit 0
fi

admin_db_url=$CA_RESTORE_ADMIN_URL
target_url=$(python3 -c 'import sys, urllib.parse as u; p=u.urlsplit(sys.argv[1]); print(u.urlunsplit(p._replace(path="/"+sys.argv[2])))' "$admin_db_url" "$target_db")
exists=$(psql --no-password -Atc "SELECT 1 FROM pg_database WHERE datname = '$target_db'" "$admin_db_url")
if [ -n "$exists" ]; then
  # Disaster recovery on a new cluster (Sprint 06.3): its initialisation created the
  # database empty and network logins may only reach that database (pg_hba.conf).
  # CA_RESTORE_INTO_EMPTY=1 restores into it, only if it holds no relation at all.
  [ "${CA_RESTORE_INTO_EMPTY:-}" = 1 ] || { echo "database $target_db already exists: refusing to overwrite" >&2; exit 4; }
  relations=$(psql --no-password -Atc "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%'" "$target_url")
  [ "$relations" = 0 ] || { echo "database $target_db is not empty ($relations relations): refusing to overwrite" >&2; exit 4; }
  echo "restoring into the existing, empty database $target_db"
fi
if [ -d "$target_storage" ] && [ -n "$(ls -A "$target_storage")" ]; then
  echo "storage directory not empty: refusing to overwrite" >&2; exit 4
fi

[ -n "$exists" ] || psql --no-password -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"$target_db\"${CA_RESTORE_ROLE:+ OWNER \"$CA_RESTORE_ROLE\"}" "$admin_db_url"
pg_restore --no-password --exit-on-error --no-owner ${CA_RESTORE_ROLE:+--role="$CA_RESTORE_ROLE"} \
  --dbname "$target_url" "$work/database.dump"
echo "database restored into $target_db"
if [ -f "$work/storage.tar" ]; then
  mkdir -p "$target_storage"
  tar -C "$target_storage" -xf "$work/storage.tar"
  echo "storage restored into $target_storage"
fi
# Object storage hot copy: unpacked into <target-storage>/objects-copy with its INDEX; it
# is uploaded into an empty bucket with `s3_tool.py restore-bucket` (docs/OPERATIONS.md).
if [ -f "$work/objects.tar" ]; then
  mkdir -p "$target_storage/objects-copy"
  tar -C "$target_storage/objects-copy" -xf "$work/objects.tar"
  echo "object storage copy unpacked into $target_storage/objects-copy"
fi
for extra in vault.snap config.tar basebackup.tar.gz; do
  [ -f "$work/$extra" ] || continue
  mkdir -p "$target_storage/recovery"
  cp "$work/$extra" "$target_storage/recovery/$extra"
  echo "$extra verified and placed in $target_storage/recovery"
done
