#!/usr/bin/env bash
# Generates the secrets of this installation into ./secrets, once, as root on the server.
#
#   infra/production/init-secrets.sh [api-image]
#
# Everything the platform can generate is generated here and shown nowhere. What only the
# suppliers give (file storage, backup archive, e-mail) is left in empty files that you
# fill in; the platform does not start while one of them is empty.
#
# THE SERVER HOLDS THE ONLY COPY: put a copy of ca_encryption_key,
# ca_storage_encryption_key and backup_passphrase in a safe place outside this server
# before the first real data. Without them neither the stored files nor the backups open.
set -euo pipefail
umask 077
[ "$(id -u)" = 0 ] || { echo "run as root (the files belong to the users of the containers)" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
image=${1:-cyberaudit-production-api:local}
dir=$here/secrets
[ -e "$dir" ] && { echo "$dir exists: nothing was changed" >&2; exit 2; }
work=$(mktemp -d "$here/.secrets.XXXXXX")
trap 'rm -rf "$work"' EXIT
rand() { openssl rand -base64 96 | tr -d '\n=+/' | cut -c1-48 | tr -d '\n'; }
key() { openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n'; }
for n in pg_admin_password db_migrator_password db_runtime_password db_worker_password \
         db_backup_password db_basebackup_password redis_password backup_passphrase; do
  rand > "$work/$n"
done
key > "$work/ca_encryption_key"
key > "$work/ca_storage_encryption_key"
# The keys of the technical tests, made by the application itself.
mkdir "$work/tech"; chown 10001:10001 "$work" "$work/tech"
docker run --rm --network none --user 10001:10001 -v "$work/tech:/out" "$image" \
  python -m app.cli technical-keys-init --out-dir /out/k > /dev/null
mv "$work/tech/k/task_signing_key" "$work/tech/k/agent_gateway_secret" "$work/"
mv "$work/tech/k/agent_ca_key.pem" "$work/agent_ca_key"
mv "$work/tech/k/agent_ca_cert.pem" "$work/agent_ca_cert"
rm -rf "$work/tech"
supplied="s3_access_key s3_secret_key smtp_username smtp_password
          backup_s3_access_key backup_s3_secret_key archive_s3_access_key archive_s3_secret_key"
for n in $supplied; do : > "$work/$n"; done
# Compose mounts the files with their owner and mode: each belongs to the user of the
# container that reads it (application 10001, PostgreSQL 70, Redis 999, backup 1000); a
# value read by two of them has two copies.
copy() { cp "$work/$1" "$work/$1.$2"; }
copy pg_admin_password roles; copy redis_password app; copy db_backup_password job
copy db_basebackup_password job
copy backup_passphrase wal; copy agent_gateway_secret gateway; copy agent_ca_cert gateway
chown 10001:10001 "$work"/*
chown 70:70 "$work"/{pg_admin_password,db_backup_password,db_basebackup_password,backup_passphrase.wal}
chown 999:999 "$work/redis_password"
chown 1000:1000 "$work"/{db_backup_password.job,db_basebackup_password.job,backup_passphrase} \
  "$work"/{backup_s3_access_key,backup_s3_secret_key}
chown 0:0 "$work"/{agent_gateway_secret.gateway,agent_ca_cert.gateway}
# Read by the backup (1000) and by the shipper of the journal (70).
chown 1000:70 "$work"/{archive_s3_access_key,archive_s3_secret_key}
chmod 600 "$work"/*; chmod 640 "$work"/{archive_s3_access_key,archive_s3_secret_key}
chown 0:0 "$work"; chmod 711 "$work"
mv "$work" "$dir"
trap - EXIT
echo "Secrets generated in $dir."
echo "Fill in these files (one value each):"
for n in $supplied; do echo "  $dir/$n"; done
echo "Then keep a copy outside this server of: ca_encryption_key, ca_storage_encryption_key, backup_passphrase."
