#!/usr/bin/env bash
# One command for the demonstration: loads the invented presentation audits
# (showcase.py, docs/DEMO.md). When they are already there, nothing changes.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${CODESPACE_NAME:?only for the demonstration in GitHub Codespaces}"
[ -e .env ] || { echo "Demonstrația nu a pornit încă." >&2; exit 1; }

echo "Pregătesc auditurile de prezentare (câteva minute):"
# A report reaches the client only signed. This signature is a test one, without legal
# effect, and the platform shows it as such; the application refuses it in production.
grep -q '^CA_REPORT_SIGNATURE_PROVIDER=' .env || echo 'CA_REPORT_SIGNATURE_PROVIDER=sandbox' >> .env
docker compose up -d --wait --wait-timeout 900 edge worker beat mailpit

# Public records of NVD, CISA KEV and FIRST EPSS kept with the tests: real, but few.
docker compose run --rm -T -v "$PWD/apps/api/tests/fixtures/vuln:/data:ro" api sh -euc '
  for f in cve_2021_41773 cve_2021_44228 nginx_p0 nginx_p1; do
    python -m app.cli vuln-import --source nvd --file /data/nvd_$f.json; done
  python -m app.cli vuln-import --source kev --file /data/cisa_kev_subset.json
  python -m app.cli vuln-import --source epss --file /data/epss_scores_subset.csv.gz' > /tmp/showcase-import.txt ||
  { cat /tmp/showcase-import.txt >&2; exit 1; }
docker compose exec -T api python - < .devcontainer/showcase.py
