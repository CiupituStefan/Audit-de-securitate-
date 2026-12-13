#!/bin/bash
# CYBERAUDIT PRO pilot — bring the pilot back after a host restart (Sprint 06.4).
#
# Every Vault node starts sealed. Three custodians each decrypt their own key share
# (OpenPGP, after the rekey of Sprint 06.4) and the shares are applied to each of the
# three raft nodes; nothing that needs a secret starts before that (fail-closed).
# The archive (separate Compose project) renders its configuration from Vault, so it
# is started after the unseal; archive-storage waits for that configuration.
#
#   infra/pilot/start-after-reboot.sh SHARE SHARE SHARE
#   e.g. secrets/custodians/unseal_key_1.pgp secrets/custodians/unseal_key_3.pgp ...
set -euo pipefail
cd "$(dirname "$0")"
[ $# -ge 3 ] || { echo "usage: $0 SHARE SHARE SHARE" >&2; exit 2; }
docker compose -f compose.yml up -d --no-deps vault vault-2 vault-3
for ip in 10 11 12; do
  for _ in $(seq 60); do
    curl -s --noproxy '*' --cacert secrets/pilot_ca.crt "https://172.31.250.$ip:8200/v1/sys/seal-status" \
      | grep -q '"sealed"' && break
    sleep 1
  done
done
python3 vaultctl.py unseal "$@"
docker compose -f ../archive/compose.yml up -d   # archive-init is a one-shot job (exits 0)
for _ in $(seq 60); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' cyberaudit-archive-archive-storage-1)" = healthy ] && break
  sleep 3
done
echo "archive storage: $(docker inspect -f '{{.State.Health.Status}}' cyberaudit-archive-archive-storage-1)"
docker compose -f compose.yml up -d --wait
curl -s -o /dev/null -w "edge ready %{http_code}\n" --noproxy '*' --cacert secrets/pilot_ca.crt \
  https://127.0.0.1:8443/api/v1/health/ready
