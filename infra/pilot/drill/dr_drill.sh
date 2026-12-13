#!/bin/bash
# Disaster-recovery drill of the pilot on NEW infrastructure: a new Compose project with
# empty volumes; only the WORM archive and the custodians' DR kit are reused
# (Sprint 06.3, updated in Sprint 06.4 for the 3-node Vault and OpenPGP key shares).
#
#   DR_LOG=/path/log DR_WORK=/path/work dr_drill.sh STEP
#
# Steps, in order: fetch vault vault-ha base db objects app   (each one timestamped)
# The primary project must be down first (the recovery project reuses its addresses on
# the shared secrets network). Custodian shares: secrets/custodians/unseal_key_N.pgp,
# each decrypted by custodian N (pilot simulation: secrets/custodians/pgp/custodian-N).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
P=$(cd "$here/.." && pwd)
B=$(cd "$P/../backup" && pwd)
LOG=${DR_LOG:?set DR_LOG}
W=${DR_WORK:?set DR_WORK}
PROJECT=${DR_PROJECT:-cyberaudit-dr}
UNSEAL=${DR_UNSEAL:-"2 4 5"}       # three custodians for unsealing
ROOTGEN=${DR_ROOTGEN:-"1 3 5"}     # three custodians for the break-glass token
K="$P/secrets/custodians/unseal_key_"
shares() { for n in $1; do printf '%s%s.pgp ' "$K" "$n"; done; }
dc() { (cd "$P" && docker compose -p "$PROJECT" "$@"); }
vc() { (cd "$P" && python3 vaultctl.py "$@"); }
log() { echo "$(date -u +%FT%T.%3NZ) $*" | tee -a "$LOG"; }
kit_run() {  # backup image with the DR kit only (no Vault yet)
  docker run --rm --network cyberaudit-archive-link \
    --env-file "$P/secrets/custodians/dr-kit/archive_reader.env" \
    -e CA_ARCHIVE_S3_ENDPOINT=https://archive-storage:8333 -e CA_ARCHIVE_S3_BUCKET=cyberaudit-archive-backups \
    -e AWS_CA_BUNDLE=/ca.crt -e CA_BACKUP_PASSPHRASE_FILE=/kit/backup_passphrase \
    -v "$P/secrets/pilot_ca.crt:/ca.crt:ro" -v "$P/secrets/custodians/dr-kit:/kit:ro" -v "$B:/backup:ro" \
    -v "$W:/work" -u 0 --entrypoint bash cyberaudit-pilot-backup:local -c "$1"
}
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

case "${1:-}" in
fetch)  # latest set from the WORM archive, HMAC + hashes verified, decrypted (DR kit)
  log "STEP fetch: start"
  mkdir -p "$W" && chmod 700 "$W"
  kit_run 'set=$(python3 /backup/s3_tool.py archive-list | tail -1 | awk "{print \$1}"); echo "set=$set";
           python3 /backup/s3_tool.py archive-get "$set" /work/set && bash /backup/restore.sh --extract /work/set /work/out' 2>&1 | tee -a "$LOG"
  du -sh "$W/set" "$W/out" | tee -a "$LOG"
  log "STEP fetch: done"
  ;;
vault)  # first node: new, empty; forced snapshot restore; original shares; break-glass
  log "STEP vault: start"
  dc up -d --no-deps vault
  snap=$(mktemp); cp "$W/out/vault.snap" "$snap"
  vc dr-vault "$snap" --container "$PROJECT-vault-1" | tee -a "$LOG"
  rm -f "$snap"
  # shellcheck disable=SC2046
  vc unseal --node vault $(shares "$UNSEAL") | tee -a "$LOG"
  # shellcheck disable=SC2046
  vc generate-root $(shares "$ROOTGEN") | tee -a "$LOG"
  log "STEP vault: done"
  ;;
vault-ha)  # two more empty nodes join the restored one (raft), each unsealed
  log "STEP vault-ha: start"
  dc up -d --no-deps vault-2 vault-3
  for node in vault-2 vault-3; do
    for _ in $(seq 1 60); do
      st=$(vc unseal --node "$node" $(shares "$UNSEAL") 2>&1 | tail -1) || true
      echo "$st" | grep -q '"sealed": false' && break
      sleep 2
    done
    log "$node: $st"
  done
  for _ in $(seq 1 60); do
    n=$(vc call --breakglass GET sys/storage/raft/configuration | json 'sum(1 for s in d["data"]["config"]["servers"] if s["voter"])')
    [ "$n" = 3 ] && break; sleep 2
  done
  log "raft voters: $n"
  log "STEP vault-ha: done"
  ;;
base)   # secrets agent, PostgreSQL (new cluster), Redis, object storage
  log "STEP base: start"
  dc up -d --no-deps --wait secrets-agent
  dc up -d --no-deps --wait postgres redis object-storage
  dc up --no-deps storage-init
  log "STEP base: done"
  ;;
db)     # DB engine on the new cluster, roles, restore (break-glass credential), static roles
  log "STEP db: start"
  vc dr-db --phase reconnect | tee -a "$LOG"
  dc up --no-deps db-roles 2>&1 | tail -3 | tee -a "$LOG"
  vc dr-db --phase static | tee -a "$LOG"
  creds=$(vc call --breakglass GET database/creds/breakglass)
  u=$(json 'd["data"]["username"]' <<<"$creds"); pw=$(json 'd["data"]["password"]' <<<"$creds")
  lease=$(json 'd["lease_id"]' <<<"$creds")
  log "break-glass database credential issued: $u"
  docker run --rm --network "${PROJECT}_data" -u 0 \
    -e CA_RESTORE_ADMIN_URL="postgresql://$u:$pw@postgres:5432/cyberaudit?sslmode=verify-full&sslrootcert=/ca.crt" \
    -e CA_RESTORE_ROLE=cyberaudit_owner -e CA_RESTORE_INTO_EMPTY=1 -e CA_BACKUP_PASSPHRASE_FILE=/kit/backup_passphrase \
    -v "$P/secrets/pilot_ca.crt:/ca.crt:ro" -v "$P/secrets/custodians/dr-kit:/kit:ro" -v "$B:/backup:ro" -v "$W:/work" \
    --entrypoint bash cyberaudit-pilot-backup:local -c 'bash /backup/restore.sh /work/set cyberaudit /work/storage' 2>&1 | tee -a "$LOG"
  vc call --breakglass PUT sys/leases/revoke "{\"lease_id\": \"$lease\"}" >/dev/null
  log "break-glass database credential revoked"
  log "STEP db: done"
  ;;
objects)  # documents, evidence, reports: hot copy into the new (empty) bucket
  log "STEP objects: start"
  s3=$(vc call --breakglass GET cyberaudit/data/s3/app)
  ak=$(json 'd["data"]["data"]["access_key"]' <<<"$s3"); sk=$(json 'd["data"]["data"]["secret_key"]' <<<"$s3")
  docker run --rm --network "${PROJECT}_storage" -u 0 \
    -e CA_RESTORE_S3_ENDPOINT=https://object-storage:8333 -e CA_RESTORE_S3_BUCKET=cyberaudit-pilot-documents \
    -e CA_RESTORE_S3_ACCESS_KEY="$ak" -e CA_RESTORE_S3_SECRET_KEY="$sk" -e AWS_CA_BUNDLE=/ca.crt \
    -v "$P/secrets/pilot_ca.crt:/ca.crt:ro" -v "$B:/backup:ro" -v "$W:/work" \
    --entrypoint python3 cyberaudit-pilot-backup:local /backup/s3_tool.py restore-bucket /work/storage/objects-copy 2>&1 | tail -3 | tee -a "$LOG"
  log "STEP objects: done"
  ;;
app)    # migrations (no-op), grants, then every service incl. the backup scheduler
  log "STEP app: start"
  dc up -d --wait 2>&1 | tail -5 | tee -a "$LOG"
  log "STEP app: done"
  ;;
*) echo "usage: DR_LOG=... DR_WORK=... $0 fetch|vault|vault-ha|base|db|objects|app" >&2; exit 2 ;;
esac
