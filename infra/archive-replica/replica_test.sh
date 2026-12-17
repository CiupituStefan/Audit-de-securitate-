#!/bin/bash
# Secondary-archive replication acceptance test (Sprint 06.6, R38).
#
# Two ISOLATED, throw-away SeaweedFS stores (Compose project cyberaudit-replica-test, own
# network, volumes removed at the end) stand for the primary and the secondary archive;
# the pilot's archives are never touched. Every case runs the real replicate.py against
# real S3 Object Lock stores; host-level attacks (filer delete, bytes changed on disk,
# store stopped, credential revoked) are made the way a host or storage administrator
# would make them.
#
#   replica_test.sh [OUT_JSON]       exit 0 only if every case PASSes
#
# Cases: baseline replication; primary unavailable; secondary unavailable (catch-up after);
# wrong hash on the primary; premature delete / retention shortening on the secondary by
# every identity; object removed behind S3 on the secondary (missing) and repaired; bytes
# changed on the secondary's disk (corrupt) detected by the deep check, restore refused,
# repaired; object removed behind S3 on the primary; forged ledger object (chain broken,
# copying halted, then quarantined); secondary credential revoked; primary credential
# revoked; restore of a set from the secondary.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-/dev/null}
P=cyberaudit-replica-test
NET=$P-net
IMG=${CA_IMAGE:-cyberaudit-pilot-api:local}
S3_IMAGE=chrislusf/seaweedfs:4.57@sha256:ac75168c58bd25cb9a01ae7e41647373c53a20894ed5696f3aa2d17f12a29e6f
W=$(mktemp -d); chmod 755 "$W"
RESULTS="$W/results.jsonl"; : > "$RESULTS"
[ -n "${RT_KEEP:-}" ] || trap 'docker rm -f $P-primary $P-replica >/dev/null 2>&1; docker volume rm -f $P-pdata $P-rdata >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; rm -rf "$W"' EXIT

# Throw-away credentials of the test stores; the eval below only builds variable names.
key() { python3 -c 'import secrets; print(secrets.token_hex(12))'; }
for id in P_ADMIN P_READER R_ADMIN R_WRITER R_READER; do
  eval "T_${id}_AK=t$(key)"; eval "T_${id}_SK=$(key)$(key)"
done
cfg() {  # file admin_ak admin_sk [name ak sk actions]...
  python3 - "$@" <<'EOF'
import json, sys
a = sys.argv[1:]
B = ["cyberaudit-archive-backups", "cyberaudit-archive-logs"]
ids, i = [], 1
while i < len(a):
    name, ak, sk, acts = a[i:i + 4]
    ids.append({"name": name, "credentials": [{"accessKey": ak, "secretKey": sk}],
                "actions": [f"{x}:{b}" for b in B for x in acts.split(",")]})
    i += 4
open(a[0], "w").write(json.dumps({"identities": ids}))
EOF
}
write_cfgs() {
  cfg "$W/p.json" admin "$T_P_ADMIN_AK" "$T_P_ADMIN_SK" Admin,Read,List,Write reader "$T_P_READER_AK" "$T_P_READER_SK" Read,List
  cfg "$W/r.json" admin "$T_R_ADMIN_AK" "$T_R_ADMIN_SK" Admin,Read,List writer "$T_R_WRITER_AK" "$T_R_WRITER_SK" Write,Read,List \
      reader "$T_R_READER_AK" "$T_R_READER_SK" Read,List
  chmod 644 "$W"/p.json "$W"/r.json
}
store() {  # name volume config
  docker rm -f "$1" >/dev/null 2>&1
  docker run -d --name "$1" --network $NET --network-alias "${1#$P-}" -v "$2:/data" -v "$3:/cfg.json:ro" \
    "$S3_IMAGE" server -ip.bind=0.0.0.0 -dir=/data -s3 -s3.port=8333 -s3.config=/cfg.json >/dev/null
  for _ in $(seq 120); do case "$(docker exec "$1" wget -q -S -O /dev/null http://127.0.0.1:8333/ 2>&1)" in *HTTP/*) return 0;; esac; sleep 1; done
  echo "store $1 did not start" >&2; return 1
}
envargs() {
  echo -e "-e T_PRIMARY_EP=http://primary:8333 -e T_REPLICA_EP=http://replica:8333"
  for id in P_ADMIN P_READER R_ADMIN R_WRITER R_READER; do
    eval "echo -e \"-e T_${id}_AK=\$T_${id}_AK -e T_${id}_SK=\$T_${id}_SK\""
  done
}
scen() { # shellcheck disable=SC2046
  docker run --rm --network $NET $(envargs) -v "$here/replica_scenarios.py:/t/s.py:ro" --entrypoint python "$IMG" /t/s.py "$@"; }
creds_files() {
  printf 'CA_ARCHIVE_S3_ACCESS_KEY=%s\nCA_ARCHIVE_S3_SECRET_KEY=%s\n' "$T_P_READER_AK" "$T_P_READER_SK" > "$W/primary-reader.env"
  printf 'REPLICA_ACCESS_KEY=%s\nREPLICA_SECRET_KEY=%s\n' "$T_R_WRITER_AK" "$T_R_WRITER_SK" > "$W/replica-writer.env"
  printf 'REPLICA_ACCESS_KEY=%s\nREPLICA_SECRET_KEY=%s\n' "$T_R_READER_AK" "$T_R_READER_SK" > "$W/replica-reader.env"
  chmod 644 "$W"/*.env
}
rep() {  # replicate.py ARGS... ; stdout = JSON lines; exit code kept
  docker run --rm --network $NET -u 10001:10001 --read-only --tmpfs /tmp --tmpfs /work:uid=10001,size=256m \
    -e PRIMARY_ENDPOINT=http://primary:8333 -e REPLICA_ENDPOINT=http://replica:8333 \
    -e PRIMARY_CREDENTIALS_FILE=/c/primary-reader.env -e REPLICA_CREDENTIALS_FILE=/c/${REP_CRED:-replica-writer}.env \
    -e REPLICA_WORK=/work -e ARCHIVE_BACKUP_RETENTION_DAYS=1 -e ARCHIVE_LOG_RETENTION_DAYS=1 \
    ${REPLICA_LEDGER_QUARANTINE:+-e REPLICA_LEDGER_QUARANTINE=$REPLICA_LEDGER_QUARANTINE} \
    -v "$W:/c:ro" -v "$here/replicate.py:/r/replicate.py:ro" -v "$W/restore:/restore" \
    --entrypoint python "$IMG" /r/replicate.py "$@"
}
summary() { grep '"archive.replication_run"' | tail -1; }
# field EXPR: EXPR is a fixed expression written in this script (never input data).
field() { python3 -c "import json,sys; d=json.loads(sys.stdin.read() or '{}'); print(eval(sys.argv[1]))" "$1"; }
record() {  # case expected got pass(0/1) detail
  python3 -c 'import json,sys; print(json.dumps({"case":sys.argv[1],"expected":sys.argv[2],"got":sys.argv[3],"result":"PASS" if sys.argv[4]=="1" else "FAIL"}))' \
    "$1" "$2" "$3" "$4" | tee -a "$RESULTS"
}
has() { case "$1" in *"$2"*) echo 1;; *) echo 0;; esac; }
filer_rm() {  # container key : remove every version of KEY behind the S3 API (the filer,
  # reachable only from inside the store's network namespace: a storage administrator's path)
  docker run --rm --network "container:$1" --entrypoint python "$IMG" -c '
import sys, urllib.request, urllib.error
for p in (sys.argv[1] + ".versions", sys.argv[1]):
    req = urllib.request.Request(f"http://127.0.0.1:8888/buckets/cyberaudit-archive-backups/{p}?recursive=true", method="DELETE")
    try:
        print(p, urllib.request.urlopen(req).status)
    except urllib.error.HTTPError as e:
        print(p, e.code)
' "$2"
}

docker network create --internal $NET >/dev/null
mkdir -p "$W/restore"; chmod 777 "$W/restore"
write_cfgs; creds_files
docker volume create $P-pdata >/dev/null; docker volume create $P-rdata >/dev/null
store $P-primary $P-pdata "$W/p.json" && store $P-replica $P-rdata "$W/r.json" || exit 2
scen init >/dev/null
scen seed set-A 3 >/dev/null

# 1. Baseline: everything copied, verified, ledger written.
o=$(rep run --once | summary)
record "baseline replication" "ok, 6 copied" "$(echo "$o" | field 'd["outcome"]+", "+str(d["copied"])+" copied"')" \
  "$( [ "$(echo "$o" | field 'd["outcome"]')" = ok ] && [ "$(echo "$o" | field 'd["copied"]')" = 6 ] && echo 1 || echo 0)"
o=$(scen meta-check wal/set-A.enc)
record "source metadata kept (WAL authentication data)" "kept" "$(echo "$o" | field '"kept" if d["kept"] else "lost"')" \
  "$(has "$o" '"kept": true')"

# 2. Primary unavailable: failed, no copy, exit 2; nothing lost on the secondary.
docker stop $P-primary >/dev/null
o=$(rep run --once | summary); rc=$?
record "primary archive unavailable" "failed: primary_unavailable" "$(echo "$o" | field 'd["outcome"]+": "+",".join(d["problems"])')" \
  "$(has "$o" '"outcome": "failed"')"
docker start $P-primary >/dev/null; sleep 4

# 3. Secondary unavailable while a new set arrives; catch-up once it is back.
docker stop $P-replica >/dev/null
scen seed set-B 2 >/dev/null
o=$(rep run --once | summary)
record "secondary archive unavailable" "failed: replica_unavailable" "$(echo "$o" | field 'd["outcome"]+": "+",".join(d["problems"])')" \
  "$(has "$o" 'replica_unavailable')"
docker start $P-replica >/dev/null; sleep 4
o=$(rep run --once | summary)
record "secondary back: catch-up" "ok, 5 copied" "$(echo "$o" | field 'd["outcome"]+", "+str(d["copied"])+" copied"')" \
  "$( [ "$(echo "$o" | field 'd["outcome"]')" = ok ] && [ "$(echo "$o" | field 'd["copied"]')" = 5 ] && echo 1 || echo 0)"

# 4. Wrong hash on the primary: not copied, CRITICAL.
scen wrong-hash set-C/part0.enc >/dev/null
o=$(rep run --once | summary)
record "wrong hash on the primary" "degraded CRITICAL primary_hash_mismatch, not copied" \
  "$(echo "$o" | field 'd["outcome"]+" "+d["level"]+" "+",".join(d["problems"])')" \
  "$( [ "$(has "$o" primary_hash_mismatch)" = 1 ] && [ "$(has "$o" '"level": "CRITICAL"')" = 1 ] && echo 1 || echo 0)"

# 5. Premature delete / retention shortening on the secondary, every identity.
o=$(scen delete-attempts)
record "premature delete on the secondary (writer, reader, retention admin)" "all refused, object present" \
  "$(echo "$o" | field '"all refused" if d["all_refused"] else str(d["delete_attempts"])')" \
  "$( [ "$(has "$o" '"all_refused": true')" = 1 ] && [ "$(has "$o" '"object_still_present": true')" = 1 ] && echo 1 || echo 0)"

# 6. Object removed behind the S3 API on the secondary (storage administrator): missing,
#    then written again from the primary (repair).
filer_rm $P-replica set-A/part1.enc
o=$(rep run --once | summary)
record "missing object on the secondary" "CRITICAL replica_missing, repaired from the primary" \
  "$(echo "$o" | field 'd["level"]+" "+",".join(d["problems"])+" copied="+str(d["copied"])')" \
  "$( [ "$(has "$o" 'replica_missing: set-A/part1.enc')" = 1 ] && [ "$(echo "$o" | field 'd["copied"]')" = 1 ] && echo 1 || echo 0)"
o=$(rep run --once --deep | summary)
record "after repair" "ok (wrong-hash primary object still reported)" "$(echo "$o" | field 'd["outcome"]+" "+",".join(d["problems"])')" \
  "$( [ "$(has "$o" replica_missing)" = 0 ] && [ "$(has "$o" replica_corrupt)" = 0 ] && echo 1 || echo 0)"

# 7. Bytes changed on the secondary's disk (host root): the deep check finds it, a
#    restore from the secondary refuses the file, then the copy is repaired.
docker stop $P-replica >/dev/null
docker run --rm -i -u 0 -v $P-rdata:/d --entrypoint python "$IMG" - <<'EOF'
import pathlib
marker = b"RTEST-set-B-0-"
for f in pathlib.Path("/d").rglob("*.dat"):
    data = bytearray(f.read_bytes())
    i = data.find(marker)
    if i >= 0:
        j = i + len(marker) + 100
        data[j] ^= 0xFF
        f.write_bytes(bytes(data))
        print("tampered", f.name, "offset", j)
EOF
docker start $P-replica >/dev/null; sleep 4
o=$(REP_CRED=replica-reader rep restore set-B /restore/set-B | tail -1)
record "restore from the secondary of a corrupted set" "refused" "$(echo "$o" | field 'd["result"]+" "+",".join(d["problems"])')" \
  "$(has "$o" '"result": "refused"')"
o=$(rep run --once --deep | summary)
record "corrupt object on the secondary (deep check)" "CRITICAL replica_corrupt, repaired" \
  "$(echo "$o" | field 'd["level"]+" "+",".join(d["problems"])+" copied="+str(d["copied"])')" \
  "$( [ "$(has "$o" 'replica_corrupt: set-B/part0.enc')" = 1 ] && [ "$(echo "$o" | field 'd["copied"]')" -ge 1 ] && echo 1 || echo 0)"

# 8. Restore of a set from the secondary (after the repair): every file matches the ledger.
o=$(REP_CRED=replica-reader rep restore set-B /restore/set-B2 | tail -1)
same=$(cd "$W/restore/set-B2" 2>/dev/null && ls | wc -l)
record "restore of a set from the secondary" "ok, 3 files" "$(echo "$o" | field 'd["result"]+", "+str(d["files"])+" files"')" \
  "$( [ "$(has "$o" '"result": "ok"')" = 1 ] && [ "$same" = 3 ] && echo 1 || echo 0)"

# 9. Object removed behind the S3 API on the PRIMARY: reported from the ledger.
filer_rm $P-primary set-A/part2.enc
o=$(rep run --once | summary)
record "object removed from the primary" "CRITICAL primary_missing" "$(echo "$o" | field 'd["level"]+" "+",".join(d["problems"])')" \
  "$(has "$o" 'primary_missing: set-A/part2.enc')"

# 10. Forged ledger object (writer credential misused): chain broken, copying halted;
#     after investigation the operator quarantines it and copying resumes.
scen forge-ledger >/dev/null
scen seed set-D 1 >/dev/null
o=$(rep run --once | grep '"archive.replication_bucket"' | grep '"cyberaudit-archive-backups"')
record "forged ledger object" "CRITICAL ledger_broken, nothing copied into that bucket" \
  "$(echo "$o" | field 'd["level"]+" copied="+str(d["copied"])+" "+",".join(p for p in d["problems"] if "ledger" in p)')" \
  "$( [ "$(has "$o" ledger_broken)" = 1 ] && [ "$(echo "$o" | field 'd["copied"]')" = 0 ] && echo 1 || echo 0)"
o=$(REPLICA_LEDGER_QUARANTINE=_replica-ledger/000000000999.json rep run --once | summary)
record "forged ledger object quarantined" "copying resumes (3 copied), quarantine reported" \
  "$(echo "$o" | field 'str(d["copied"])+" copied, "+",".join(p for p in d["problems"] if "ledger" in p)')" \
  "$( [ "$(has "$o" ledger_quarantined)" = 1 ] && [ "$(echo "$o" | field 'd["copied"]')" = 3 ] && echo 1 || echo 0)"

# 11. Secondary credential revoked (store reloaded without it): failed, CRITICAL.
old_ak=$T_R_WRITER_AK; T_R_WRITER_AK=t$(key); write_cfgs; T_R_WRITER_AK=$old_ak
store $P-replica $P-rdata "$W/r.json" >/dev/null
o=$(rep run --once | summary)
record "secondary credential lost / revoked" "failed CRITICAL replica_credentials_rejected" \
  "$(echo "$o" | field 'd["outcome"]+" "+d["level"]+" "+",".join(d["problems"])')" \
  "$(has "$o" replica_credentials_rejected)"
write_cfgs; store $P-replica $P-rdata "$W/r.json" >/dev/null

# 12. Primary read credential revoked.
old_ak=$T_P_READER_AK; T_P_READER_AK=t$(key); write_cfgs; T_P_READER_AK=$old_ak
store $P-primary $P-pdata "$W/p.json" >/dev/null
o=$(rep run --once | summary)
record "primary read credential lost / revoked" "failed CRITICAL primary_credentials_rejected" \
  "$(echo "$o" | field 'd["outcome"]+" "+d["level"]+" "+",".join(d["problems"])')" \
  "$(has "$o" primary_credentials_rejected)"

python3 - "$RESULTS" "$OUT" <<'EOF'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
ok = sum(r["result"] == "PASS" for r in rows)
doc = {"cases": rows, "passed": ok, "total": len(rows)}
if sys.argv[2] != "/dev/null":
    open(sys.argv[2], "w").write(json.dumps(doc, indent=1) + "\n")
print(f"replica_test: {ok}/{len(rows)} PASS")
sys.exit(0 if ok == len(rows) else 1)
EOF
