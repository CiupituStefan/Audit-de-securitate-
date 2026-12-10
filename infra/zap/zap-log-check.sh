#!/bin/sh
# Sprint 05.1 (risk R4): verify that a running ZAP container never exposed its API key.
#   usage: zap-log-check.sh <container> <key-file> [api-url]
# Fails (exit 1) if the key appears in: the container log (stdout/stderr), ZAP's own
# log files, "docker inspect" (arguments, environment, health-check output), the process
# list inside the container; or if the API answers without the key / with a wrong key,
# or does not answer with the right key. Prints counts only, never the key.
set -u
C="$1"; KEY_FILE="$2"; URL="${3:-http://127.0.0.1:8090}"
KEY="$(head -n 1 "$KEY_FILE" | tr -d '\r\n')"
[ -n "$KEY" ] || { echo "zap-log-check: empty key file"; exit 1; }
fail=0
count() { grep -cF -- "$KEY" || true; }
logs=$(docker logs "$C" 2>&1 | count)
inspect=$(docker inspect "$C" | count)
zaplog=$(docker exec "$C" sh -c 'cat "$HOME"/.ZAP/zap.log* 2>/dev/null' | count)
procs=$(docker exec "$C" sh -c 'for f in /proc/[0-9]*/cmdline /proc/[0-9]*/environ; do tr "\0" " " < "$f" 2>/dev/null; echo; done' | count)
echo "key occurrences: container log=$logs inspect=$inspect zap.log=$zaplog processes=$procs"
for n in "$logs" "$inspect" "$zaplog" "$procs"; do [ "$n" = 0 ] || fail=1; done
ok=$(curl -s -o /dev/null -w '%{http_code}' -H "X-ZAP-API-Key: $KEY" "$URL/JSON/core/view/version/")
nokey=$(curl -s -o /dev/null -w '%{http_code}' "$URL/JSON/core/view/version/" || true)
wrong=$(curl -s -o /dev/null -w '%{http_code}' -H "X-ZAP-API-Key: wrong-$$" "$URL/JSON/core/view/version/" || true)
echo "api: with key=$ok without key=$nokey wrong key=$wrong (000 = connection closed by ZAP)"
[ "$ok" = 200 ] || fail=1
case "$nokey" in 2??) fail=1 ;; esac
case "$wrong" in 2??) fail=1 ;; esac
[ "$fail" = 0 ] && echo "zap-log-check: PASS" || echo "zap-log-check: FAIL"
exit "$fail"
