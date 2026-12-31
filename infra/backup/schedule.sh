#!/usr/bin/env bash
# CYBERAUDIT PRO - backup scheduler (R8). Runs one backup every CA_BACKUP_INTERVAL_SECONDS
# (default 86400), aligned to CA_BACKUP_OFFSET_SECONDS after midnight UTC. Every run logs
# in to Vault again through the wrapper, so it gets fresh short-lived credentials and
# nothing is kept between runs. Failures are logged by backup.sh ("backup failed ...")
# and alerted on (BackupFailed); a missing success raises BackupMissing.
set -uo pipefail
interval=${CA_BACKUP_INTERVAL_SECONDS:-86400}
offset=${CA_BACKUP_OFFSET_SECONDS:-7200}
[ "$interval" -ge 300 ] || { echo "interval below 300 s refused" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
while true; do
  now=$(date -u +%s)
  next=$(( (now - offset) / interval * interval + interval + offset ))
  [ "${CA_BACKUP_RUN_AT_START:-0}" = 1 ] && { next=$now; CA_BACKUP_RUN_AT_START=0; }
  printf '{"ts":"%s","service":"backup","level":"INFO","message":"next scheduled backup at %s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)" "$(date -u -d "@$next" +%Y-%m-%dT%H:%M:%SZ)"
  sleep $(( next - now ))
  if ! python3 "${VAULT_ENV_PY:-$here/vault_env.py}" -- bash "$here/backup.sh"; then
    # vault_env exits before backup.sh starts when Vault is unavailable: log the failure
    # in the same form so it is alerted on too.
    printf '{"ts":"%s","service":"backup","level":"ERROR","message":"backup failed (scheduler: run exited non-zero)"}\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
  elif [ -n "${CA_BACKUP_PING_URL:-}" ]; then
    # Asked only after a good backup (an outside service tells somebody when the call is
    # missing: a failed backup, or a server that is down). It carries nothing.
    python3 -c 'import os, urllib.request as u; u.urlopen(os.environ["CA_BACKUP_PING_URL"], timeout=20).close()' 2>/dev/null ||
      printf '{"ts":"%s","service":"backup","level":"WARNING","message":"the backup is good, the address told about it did not answer"}\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
  fi
done
