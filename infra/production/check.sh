#!/usr/bin/env bash
# Checks a started installation, before the first users and whenever something changes:
#   infra/production/check.sh [--mail-to you@example.com]
# 1. the platform and everything it needs (python -m app.cli launch-check);
# 2. the backup sets of the archive, downloaded and verified.
# Exit 0 only when both are in order.
set -uo pipefail
cd "$(dirname "$0")" || exit 2
bad=0
docker compose run --rm -T --no-deps cli \
  python -m app.cli launch-check "$@" || bad=1
echo
echo "Copii de siguranță / Backups:"
sets=$(docker compose exec -T backup python3 /opt/with_secrets.py -- python3 /backup/s3_tool.py archive-list) || bad=1
if [ -z "$sets" ]; then
  echo "FAIL  nu există nicio copie în arhivă / no set in the archive"; bad=1
else
  docker compose exec -T backup python3 /opt/with_secrets.py -- python3 /backup/s3_tool.py archive-verify || bad=1
fi
exit $bad
