#!/bin/bash
# Point-in-time recovery drill (Sprint 06.5, R8): a base backup set and the archived WAL,
# both taken from the WORM archive with the custodians' DR kit only, restored into a NEW
# volume and replayed by an isolated PostgreSQL (no network). The primary is never
# touched; nothing here writes to the pilot.
#
#   PITR_SOURCE=secondary        any step: read from the secondary archive (R38, Sprint 06.6)
#   PITR_WORK=/path pitr_drill.sh fetch SET [AS_OF]    set + WAL from the archive, verified;
#                                   AS_OF (ISO UTC): only WAL the archive held then
#   PITR_WORK=/path pitr_drill.sh verify-wal [WAL_DIR]  pg_waldump over the chain: refuses
#                                   a chain that breaks before the last archived file
#   PITR_WORK=/path pitr_drill.sh restore NAME [TARGET_TIME] [WAL_DIR]
#                                   new volume cyberaudit-pitr-NAME, replay to TARGET_TIME
#                                   (UTC, e.g. "2026-12-17 17:01:00+00") or to the end of
#                                   the WAL; prints how recovery ended
#   PITR_WORK=/path pitr_drill.sh sql NAME "SQL"        query the recovered instance
#   PITR_WORK=/path pitr_drill.sh drop NAME             remove the drill instance + volume
#   PITR_WORK=/path pitr_drill.sh objects               documents bucket copy of the set
#                                   restored into a NEW, isolated object store; every
#                                   object's SHA-256 compared with the set's INDEX
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
P=$(cd "$here/.." && pwd)
B=$(cd "$P/../backup" && pwd)
W=${PITR_WORK:?set PITR_WORK}
PG_IMAGE=postgres:16-alpine@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6
S3_IMAGE=chrislusf/seaweedfs:4.57@sha256:ac75168c58bd25cb9a01ae7e41647373c53a20894ed5696f3aa2d17f12a29e6f
ts() { date -u +%FT%T.%3NZ; }
# Sprint 06.6 (R38): PITR_SOURCE=secondary takes the set and the WAL from the SECONDARY
# archive (infra/archive-replica) with its read-only identity and its own CA instead.
R=$(cd "$P/../archive-replica" && pwd)
if [ "${PITR_SOURCE:-primary}" = secondary ]; then
  A_NET=cyberaudit-archive-replica_replica-link; A_EP=https://replica-storage:8333
  A_CA="$R/secrets/ca.crt"; A_ENV=$(mktemp); trap 'rm -f "$A_ENV"' EXIT
  sed -n 's/^REPLICA_ACCESS_KEY=/CA_ARCHIVE_S3_ACCESS_KEY=/p; s/^REPLICA_SECRET_KEY=/CA_ARCHIVE_S3_SECRET_KEY=/p' "$R/secrets/replica-reader.env" > "$A_ENV"
else
  A_NET=cyberaudit-archive-link; A_EP=https://archive-storage:8333
  A_CA="$P/secrets/pilot_ca.crt"; A_ENV="$P/secrets/custodians/dr-kit/archive_reader.env"
fi
kit_run() {  # backup image with the DR kit only (archive read identity + passphrase)
  docker run --rm --network "$A_NET" \
    --env-file "$A_ENV" \
    -e CA_ARCHIVE_S3_ENDPOINT="$A_EP" -e CA_ARCHIVE_S3_BUCKET=cyberaudit-archive-backups \
    -e AWS_CA_BUNDLE=/ca.crt -e CA_BACKUP_PASSPHRASE_FILE=/kit/backup_passphrase \
    -e CA_WAL_PASSPHRASE_FILE=/kit/backup_passphrase ${PITR_WAL_PREFIX:+-e CA_WAL_PREFIX="$PITR_WAL_PREFIX"} \
    -v "$A_CA:/ca.crt:ro" -v "$P/secrets/custodians/dr-kit:/kit:ro" -v "$B:/backup:ro" \
    -v "$W:/work" -u 0 --entrypoint bash cyberaudit-pilot-backup:local -c "$1"
}

case "${1:-}" in
fetch)
  set=${2:?backup set name}
  mkdir -p "$W" && chmod 700 "$W"
  echo "$(ts) fetch $set"
  kit_run "python3 /backup/s3_tool.py archive-get '$set' /work/set && bash /backup/restore.sh --extract /work/set /work/out"
  echo "$(ts) fetch WAL"
  # Segments from the base backup's start on (backup_label inside the base backup).
  start=$(tar -xzOf "$W/out/basebackup.tar.gz" ./backup_label | sed -nE 's/^START WAL LOCATION: .*\(file ([0-9A-F]{24})\)$/\1/p')
  echo "$(ts) base backup starts in WAL file $start"
  kit_run "python3 /backup/wal_ship.py fetch /work/wal --from $start ${3:+--as-of $3}" || echo "WAL fetch reported rejected files (exit $?)"
  echo "$(ts) fetched: $(ls "$W/wal" | wc -l) WAL files, last $(ls "$W/wal" | grep -v history | tail -1)"
  ;;
verify-wal)  # the WAL chain from the base backup on is readable record by record
  wal=${2:-$W/wal}
  start=$(tar -xzOf "$W/out/basebackup.tar.gz" ./backup_label | sed -nE 's/^START WAL LOCATION: ([0-9A-F]+\/[0-9A-F]+) .*/\1/p')
  last=$(ls "$wal" | grep -E '^[0-9A-F]{24}$' | sort | tail -1)
  out=$(docker run --rm --network none -u 0 -v "$wal:/wal:ro" --entrypoint pg_waldump "$PG_IMAGE" \
        --quiet --path=/wal --start="$start" 2>&1 || true)
  lsn=$(sed -nE 's/.*error in WAL record at ([0-9A-F]+\/[0-9A-F]+).*/\1/p' <<<"$out" | head -1)
  [ -n "$lsn" ] || lsn=$(sed -nE 's/.*(invalid record length|incorrect|invalid magic|could not find a valid record) .*at ([0-9A-F]+\/[0-9A-F]+).*/\2/p' <<<"$out" | head -1)
  # The chain must end in the last file present: either a record error inside it (the
  # unwritten tail of the open segment), or the next file missing (a switched segment).
  missing=$(sed -nE 's/.*could not find file "([0-9A-F]{24})".*/\1/p' <<<"$out" | head -1)
  end_seg=$(python3 -c "
import sys
lsn, last, missing = sys.argv[1], sys.argv[2], sys.argv[3]
if missing:
    n = int(missing[8:16], 16) * 256 + int(missing[16:24], 16) - 1
else:
    hi, lo = lsn.split('/'); n = ((int(hi, 16) << 32) | int(lo, 16)) // (16 << 20)
print('%s%08X%08X' % (last[:8], n // 256, n % 256))" "${lsn:-0/0}" "$last" "$missing")
  echo "$(ts) WAL chain from $start readable through file $end_seg${lsn:+ (stops at $lsn)}; last file present $last"
  if [ "$end_seg" != "$last" ]; then
    echo "WAL chain broken before the last archived file: $(head -c 300 <<<"$out")" >&2; exit 3
  fi
  ;;
restore)
  name=${2:?instance name}; target=${3:-}; wal=${4:-$W/wal}
  # Without a target, PostgreSQL stops silently at a missing or damaged WAL file; the
  # chain is verified first (PITR_SKIP_VERIFY=1 only to show that behaviour in a drill).
  [ "${PITR_SKIP_VERIFY:-0}" = 1 ] || bash "$0" verify-wal "$wal"
  vol=cyberaudit-pitr-$name
  docker volume inspect "$vol" >/dev/null 2>&1 && { echo "volume $vol exists: drop it first" >&2; exit 4; }
  docker volume create "$vol" >/dev/null
  docker run --rm -u 0 -v "$vol:/data" -v "$W/out:/in:ro" --network none --entrypoint sh "$PG_IMAGE" -c '
    set -e; tar -C /data -xzf /in/basebackup.tar.gz; rm -f /data/postmaster.pid
    touch /data/recovery.signal; chown -R postgres:postgres /data; chmod 700 /data'
  {
    echo "restore_command = 'cp /wal/%f %p'"
    echo "archive_mode = off"
    if [ -n "$target" ]; then
      echo "recovery_target_time = '$target'"
      echo "recovery_target_action = 'promote'"
    fi
  } > "$W/recovery-$name.conf"
  docker run --rm -u 0 -v "$vol:/data" -v "$W/recovery-$name.conf:/r.conf:ro" --network none --entrypoint sh "$PG_IMAGE" \
    -c 'cat /r.conf >> /data/postgresql.auto.conf; chown postgres:postgres /data/postgresql.auto.conf'
  echo "$(ts) replay start (target: ${target:-end of archived WAL}; $(ls "$wal" | wc -l) WAL files)"
  docker run -d --name "$vol" --network none -v "$vol:/var/lib/postgresql/data" -v "$wal:/wal:ro" "$PG_IMAGE" >/dev/null
  for _ in $(seq 1 600); do
    if ! docker ps -q --filter "name=^$vol$" | grep -q .; then break; fi
    if docker exec "$vol" gosu postgres psql -Atc "SELECT NOT pg_is_in_recovery()" 2>/dev/null | grep -q t; then break; fi
    sleep 1
  done
  echo "$(ts) replay finished"
  docker logs "$vol" 2>&1 | grep -E "starting point-in-time|recovery stopping|redo done|last completed transaction|consistent recovery state|FATAL|invalid record|incorrect|archive recovery complete|database system is ready|recovery ended|could not" || true
  ;;
sql)
  docker exec "cyberaudit-pitr-${2:?name}" gosu postgres psql -d cyberaudit -Atc "${3:?sql}"
  ;;
drop)
  docker rm -f "cyberaudit-pitr-${2:?name}" >/dev/null 2>&1 || true
  docker volume rm "cyberaudit-pitr-${2:?name}" >/dev/null 2>&1 || true
  echo "dropped cyberaudit-pitr-$2"
  ;;
objects)
  net=cyberaudit-pitr-objects
  docker network create --internal "$net" >/dev/null 2>&1 || true
  ak=pitr$(openssl rand -hex 8); sk=$(openssl rand -hex 24)
  cfg=$(mktemp -d); chmod 755 "$cfg"
  printf '{"identities":[{"name":"restore","credentials":[{"accessKey":"%s","secretKey":"%s"}],"actions":["Admin","Read","Write","List"]}]}' "$ak" "$sk" > "$cfg/s3.json"
  chmod 644 "$cfg/s3.json"
  docker rm -f cyberaudit-pitr-s3 >/dev/null 2>&1 || true
  docker run -d --name cyberaudit-pitr-s3 --network "$net" --network-alias pitr-s3 -v "$cfg:/cfg:ro" "$S3_IMAGE" \
    server -s3 -s3.config=/cfg/s3.json -s3.port=8333 -dir=/data >/dev/null
  for _ in $(seq 1 60); do docker exec cyberaudit-pitr-s3 sh -c 'wget -qO- http://127.0.0.1:8333/ >/dev/null 2>&1' && break; sleep 1; done
  sleep 5
  rm -rf "$W/objects-copy"; mkdir -p "$W/objects-copy"; tar -C "$W/objects-copy" -xf "$W/out/objects.tar"
  echo "$(ts) objects: $(wc -l < "$W/objects-copy/INDEX") in the set INDEX"
  docker run --rm --network "$net" -u 0 -v "$B:/backup:ro" -v "$W:/work" --entrypoint python3 \
    -e CA_RESTORE_S3_ENDPOINT=http://pitr-s3:8333 -e CA_RESTORE_S3_BUCKET=restored \
    -e CA_RESTORE_S3_ACCESS_KEY="$ak" -e CA_RESTORE_S3_SECRET_KEY="$sk" cyberaudit-pilot-backup:local -c '
import os, runpy, sys, boto3
s3 = boto3.client("s3", endpoint_url=os.environ["CA_RESTORE_S3_ENDPOINT"], region_name="us-east-1",
                  aws_access_key_id=os.environ["CA_RESTORE_S3_ACCESS_KEY"], aws_secret_access_key=os.environ["CA_RESTORE_S3_SECRET_KEY"])
s3.create_bucket(Bucket="restored")
sys.argv = ["s3_tool.py", "restore-bucket", "/work/objects-copy"]
runpy.run_path("/backup/s3_tool.py", run_name="__main__")
'
  # Read every object back from the new store and compare with the INDEX.
  docker run --rm --network "$net" -u 0 -v "$W:/work" --entrypoint python3 \
    -e EP=http://pitr-s3:8333 -e AK="$ak" -e SK="$sk" cyberaudit-pilot-backup:local -c '
import hashlib, json, os, boto3
s3 = boto3.client("s3", endpoint_url=os.environ["EP"], region_name="us-east-1", aws_access_key_id=os.environ["AK"], aws_secret_access_key=os.environ["SK"])
ok = bad = 0
for line in open("/work/objects-copy/INDEX"):
    it = json.loads(line)
    body = s3.get_object(Bucket="restored", Key=it["key"])["Body"].read()
    if hashlib.sha256(body).hexdigest() == it["sha256"] and len(body) == it["size"]: ok += 1
    else: bad += 1
listed = sum(len(p.get("Contents", [])) for p in s3.get_paginator("list_objects_v2").paginate(Bucket="restored"))
print(json.dumps({"objects_read_back_ok": ok, "mismatch": bad, "listed_in_new_store": listed}))
'
  docker rm -f cyberaudit-pitr-s3 >/dev/null; docker network rm "$net" >/dev/null; rm -rf "$cfg" "$W/objects-copy"
  echo "$(ts) objects: isolated store removed"
  ;;
*)
  sed -n 2,18p "$0"; exit 2
  ;;
esac
