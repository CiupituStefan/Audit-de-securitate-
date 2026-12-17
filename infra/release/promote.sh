#!/bin/bash
# Promote a CI release artifact to the registry and sign it (Sprint 06.6, R46).
#
#   COSIGN=/path/cosign VAULT_TOKEN_FILE=... promote.sh ARTIFACT_DIR
#
# ARTIFACT_DIR: the unpacked artifact of the CI job "Release images" (BUILD-RECORD.txt,
# SHA256SUMS, image archive, SBOMs, scans). Steps, each one refusing on failure:
#   1. every file of SHA256SUMS verified; the scan gate re-checked (no secret, no fixable
#      CRITICAL) from the scan files themselves, not from the summary;
#   2. images loaded; their IDs must equal BUILD-RECORD.txt;
#   3. pushed by the release-publisher identity; the registry digest recorded;
#   4. each digest signed with the Vault transit key (hashivault://cyberaudit-release, not
#      exportable; token with policy release-signer), annotated with the commit; SBOM
#      (SPDX) and the release gate result attached as signed attestations. No public
#      transparency log is used (private pilot; --tlog-upload=false);
#   5. releases/<tag>.json written: what verify_deploy.sh deploys (digests only).
set -euo pipefail
. "$(dirname "$0")/common.sh"
A=$(cd "${1:?artifact dir}" && pwd)
: "${VAULT_TOKEN_FILE:?token with policy release-signer}"
export VAULT_ADDR=${VAULT_ADDR:-https://172.31.250.10:8200} VAULT_CACERT=${VAULT_CACERT:-$ROOT/infra/pilot/secrets/pilot_ca.crt}
VAULT_TOKEN=$(cat "$VAULT_TOKEN_FILE"); export VAULT_TOKEN
KEY=hashivault://cyberaudit-release
log() { echo "$(date -u +%FT%TZ) $*"; }

(cd "$A" && sha256sum --quiet -c SHA256SUMS) || { log "REFUSED: artifact checksums"; exit 3; }
commit=$(sed -n 's/^commit=//p' "$A/BUILD-RECORD.txt"); run=$(sed -n 's/^workflow_run=//p' "$A/BUILD-RECORD.txt")
tag=${commit:0:12}
python3 - "$A" <<'PY' || { echo "REFUSED: release gate"; exit 3; }
import json, sys, pathlib
a = pathlib.Path(sys.argv[1]); bad = []
for f in sorted(a.glob("scan-*.json")):
    d = json.loads(f.read_text())
    for r in d.get("Results") or []:
        if r.get("Secrets"): bad.append(f"{f.name}: secret in {r.get('Target')}")
        for v in r.get("Vulnerabilities") or []:
            if v.get("Severity") == "CRITICAL" and v.get("FixedVersion"):
                bad.append(f"{f.name}: fixable CRITICAL {v['VulnerabilityID']}")
print("release gate:", "FAIL " + "; ".join(bad) if bad else "PASS")
sys.exit(1 if bad else 0)
PY
for n in $IMAGES; do docker image inspect "cyberaudit-$n:$tag" >/dev/null 2>&1 || { log "loading images"; gunzip -c "$A"/pilot-images-*.tar.gz | docker load -q; break; }; done
login_as "$ROOT/infra/registry/secrets/release-publisher.env"
out="$REL/releases/$tag.json"
python3 - "$out" "$commit" "$run" <<'PY'
import json, sys
json.dump({"commit": sys.argv[2], "workflow_run": sys.argv[3], "registry": None, "images": {}}, open(sys.argv[1], "w"))
PY
for n in $IMAGES; do
  want=$(sed -n "s/^image=cyberaudit-$n:$tag id=\([^ ]*\).*/\1/p" "$A/BUILD-RECORD.txt")
  got=$(docker image inspect -f '{{.Id}}' "cyberaudit-$n:$tag")
  [ "$want" = "$got" ] || { log "REFUSED: $n image id $got != build record $want"; exit 3; }
  ref="$REGISTRY/$REPO_PREFIX/$n:$tag"
  docker tag "cyberaudit-$n:$tag" "$ref"
  docker push -q "$ref" >/dev/null
  digest=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" | grep "^$REGISTRY/$REPO_PREFIX/$n@" | head -1 | cut -d@ -f2)
  [ -n "$digest" ] || { log "REFUSED: no registry digest for $n"; exit 3; }
  pinned="$REGISTRY/$REPO_PREFIX/$n@$digest"
  "$COSIGN" sign --yes --tlog-upload=false --registry-cacert "$REG_CA" --key "$KEY" \
    -a commit="$commit" -a image_id="$got" "$pinned" >/dev/null 2>&1 || { log "REFUSED: signing $n"; exit 3; }
  "$COSIGN" attest --yes --tlog-upload=false --registry-cacert "$REG_CA" --key "$KEY" \
    --type spdxjson --predicate "$A/sbom-$n.spdx.json" "$pinned" >/dev/null 2>&1 || { log "REFUSED: SBOM attestation $n"; exit 3; }
  gate=$(mktemp)
  python3 - "$A" "$n" "$commit" "$run" > "$gate" <<'PY'
import hashlib, json, sys, pathlib
a, n = pathlib.Path(sys.argv[1]), sys.argv[2]
h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
print(json.dumps({"commit": sys.argv[3], "workflow_run": sys.argv[4], "gate": "PASS",
                  "rule": "no secret, no CRITICAL with a fix",
                  "scan_sha256": h(a / f"scan-{n}.json"), "build_record_sha256": h(a / "BUILD-RECORD.txt"),
                  "summary": [l for l in (a / "SCAN-SUMMARY.txt").read_text().splitlines() if l.startswith(n + ":")]}))
PY
  "$COSIGN" attest --yes --tlog-upload=false --registry-cacert "$REG_CA" --key "$KEY" \
    --type https://cyberaudit.invalid/attestations/release-gate/v1 --predicate "$gate" "$pinned" >/dev/null 2>&1 || { log "REFUSED: gate attestation $n"; exit 3; }
  rm -f "$gate"
  python3 - "$out" "$n" "$digest" "$got" "$REGISTRY/$REPO_PREFIX" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["registry"] = sys.argv[5]
d["images"][sys.argv[2]] = {"digest": sys.argv[3], "image_id": sys.argv[4]}
json.dump(d, open(sys.argv[1], "w"), indent=1, sort_keys=True)
PY
  log "promoted and signed $n $digest"
done
rm -rf "$DOCKER_CONFIG"
log "release manifest: ${out#$ROOT/}"
