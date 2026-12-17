#!/bin/bash
# Deployment gate (Sprint 06.6, R46): an image is deployed only by digest, only if it is
# signed by a TRUSTED release key, carries the signed SBOM and release-gate attestations,
# is not revoked, and pulls to the image ID recorded at build time.
#
#   COSIGN=/path/cosign verify_deploy.sh releases/<tag>.json [--write-env FILE]
#
# --write-env: on success only, sets CA_API_IMAGE / CA_WEB_IMAGE / CA_BACKUP_IMAGE in FILE
# (the pilot's .env) to the verified digests; Compose then runs exactly those.
# Exit 0 = every image verified; 4 = refused (nothing written). One JSON line per check.
set -uo pipefail
. "$(dirname "$0")/common.sh"
M=${1:?release manifest}; ENV_OUT=""
[ "${2:-}" = "--write-env" ] && ENV_OUT=${3:?env file}
refused=0
emit() { python3 -c 'import json,sys; print(json.dumps({"event":"release.verify","image":sys.argv[1],"check":sys.argv[2],"result":sys.argv[3],"detail":sys.argv[4]}))' "$@"; }
keys=$(find "$TRUSTED_KEYS" -maxdepth 1 -name '*.pub' 2>/dev/null | sort)
[ -n "$keys" ] || { emit "*" trusted-keys FAIL "no trusted release key"; exit 4; }
login_as "$ROOT/infra/registry/secrets/deployer.env"
commit=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$M")
declare -A VAR=([pilot-api]=CA_API_IMAGE [pilot-web]=CA_WEB_IMAGE [pilot-backup]=CA_BACKUP_IMAGE)
declare -A OK=()
expected=$(python3 "$REL/manifest_refs.py" "$M" 2>/dev/null | wc -l)
while read -r name ref image_id; do
  [ "$name" = MANIFEST-ERROR ] && { emit "*" manifest FAIL "unreadable release manifest"; refused=1; continue; }
  case "$ref" in *@sha256:*) ;; *) emit "$name" pinned FAIL "not pinned by digest: $ref"; refused=1; continue;; esac
  digest=${ref#*@}
  if grep -qxF "$digest" "$REVOKED" 2>/dev/null; then emit "$name" revoked FAIL "$digest is revoked"; refused=1; continue; fi
  signer=""
  for k in $keys; do
    if "$COSIGN" verify --key "$k" --insecure-ignore-tlog=true --registry-cacert "$REG_CA" \
         -a commit="$commit" "$ref" >/dev/null 2>&1; then signer=$(basename "$k"); break; fi
  done
  if [ -z "$signer" ]; then emit "$name" signature FAIL "no valid signature by a trusted key for commit $commit"; refused=1; continue; fi
  emit "$name" signature PASS "signed by $signer, commit $commit"
  att_ok=1
  for t in spdxjson https://cyberaudit.invalid/attestations/release-gate/v1; do
    if "$COSIGN" verify-attestation --key "$TRUSTED_KEYS/$signer" --insecure-ignore-tlog=true \
         --registry-cacert "$REG_CA" --type "$t" "$ref" >/dev/null 2>&1; then
      emit "$name" "attestation $t" PASS "signed"
    else emit "$name" "attestation $t" FAIL "missing or not signed by $signer"; att_ok=0; fi
  done
  [ $att_ok = 1 ] || { refused=1; continue; }
  if ! docker pull -q "$ref" >/dev/null 2>&1; then emit "$name" pull FAIL "deployer cannot pull $ref"; refused=1; continue; fi
  got=$(docker image inspect -f '{{.Id}}' "$ref")
  if [ "$got" != "$image_id" ]; then emit "$name" image-id FAIL "$got != $image_id"; refused=1; continue; fi
  emit "$name" image-id PASS "$got"
  OK[$name]=$ref
done < <(python3 "$REL/manifest_refs.py" "$M" || echo "MANIFEST-ERROR - -")
rm -rf "$DOCKER_CONFIG"
# Fail closed: every image of the manifest must have passed every check.
if [ "$refused" != 0 ] || [ "$expected" -eq 0 ] || [ "${#OK[@]}" -ne "$expected" ]; then emit "*" deploy FAIL "refused: nothing written"; exit 4; fi
if [ -n "$ENV_OUT" ]; then
  touch "$ENV_OUT"
  for n in "${!OK[@]}"; do
    v=${VAR[$n]}; sed -i "/^$v=/d" "$ENV_OUT"; echo "$v=${OK[$n]}" >> "$ENV_OUT"
  done
  emit "*" write-env PASS "${ENV_OUT#$ROOT/}"
fi
emit "*" deploy PASS "release $commit verified"
