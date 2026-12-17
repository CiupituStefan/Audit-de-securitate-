#!/bin/bash
# Registry and image-signing acceptance test (Sprint 06.6, R46), against the pilot registry
# (infra/registry) and the release signed by promote.sh. Nothing is deployed: every case
# runs the real deployment gate (verify_deploy.sh) or the real registry.
#
#   COSIGN=/path/cosign release_test.sh releases/<tag>.json [OUT_JSON]
#
# Cases: signed release accepted; image pushed but not signed refused; image signed by an
# untrusted key refused; signed without the attestations refused; reference by tag (not
# digest) refused; revoked digest refused; signature for another commit refused; release
# key revoked (removed from the trusted set) -> previously signed release refused; anonymous
# pull refused; deployer push refused; publisher delete refused; manifest whose image ID
# differs from the pulled image refused; empty or unreadable manifest refused (fail closed).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/common.sh"
M=$(cd "$(dirname "${1:?release manifest}")" && pwd)/$(basename "$1"); OUT=${2:-/dev/null}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
R="$W/results.jsonl"; : > "$R"
record() { python3 -c 'import json,sys; print(json.dumps({"case":sys.argv[1],"expected":sys.argv[2],"got":sys.argv[3],"result":"PASS" if sys.argv[4]=="1" else "FAIL"}))' "$@" | tee -a "$R"; }
gate() { "$here/verify_deploy.sh" "$@" >"$W/gate.out" 2>&1; echo $?; }
why() { grep '"FAIL"' "$W/gate.out" | head -1 | python3 -c 'import json,sys; l=sys.stdin.read(); print(json.loads(l)["check"]+": "+json.loads(l)["detail"] if l else "-")'; }
mk() {  # name jq-like python edit -> manifest file
  python3 - "$M" "$W/$1.json" "$2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); exec(sys.argv[3]); json.dump(d, open(sys.argv[2], "w"))
PY
  echo "$W/$1.json"; }
commit=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$M")
api_digest=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"]["pilot-api"]["digest"])' "$M")

# 1. The signed release.
rc=$(gate "$M"); record "signed release (3 images, SBOM + gate attestations)" "accepted" "exit $rc" "$([ "$rc" = 0 ] && echo 1 || echo 0)"

# Test images: built locally from scratch content (no pull), pushed by the publisher.
login_as "$ROOT/infra/registry/secrets/release-publisher.env"; PUB_CFG=$DOCKER_CONFIG
mkimg() { printf 'FROM scratch\nCOPY x /x\n' > "$W/Dockerfile"; echo "$1 $(date +%s%N)" > "$W/x"
  docker build -q -t "$REGISTRY/$REPO_PREFIX/pilot-api:$1" "$W" >/dev/null
  docker push -q "$REGISTRY/$REPO_PREFIX/pilot-api:$1" >/dev/null
  docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$REGISTRY/$REPO_PREFIX/pilot-api:$1" | grep "^$REGISTRY/" | head -1 | cut -d@ -f2; }
unsigned=$(mkimg unsigned-test)
uid=$(docker image inspect -f '{{.Id}}' "$REGISTRY/$REPO_PREFIX/pilot-api:unsigned-test")
f=$(mk unsigned "d['images']={'pilot-api':{'digest':'$unsigned','image_id':'$uid'}}")
rc=$(gate "$f"); record "image pushed but not signed" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"

# Signed by a key that is not trusted.
(cd "$W" && COSIGN_PASSWORD="" "$COSIGN" generate-key-pair >/dev/null 2>&1)
other=$(mkimg other-key-test); oid=$(docker image inspect -f '{{.Id}}' "$REGISTRY/$REPO_PREFIX/pilot-api:other-key-test")
COSIGN_PASSWORD="" "$COSIGN" sign --yes --tlog-upload=false --registry-cacert "$REG_CA" --key "$W/cosign.key" \
  -a commit="$commit" "$REGISTRY/$REPO_PREFIX/pilot-api@$other" >/dev/null 2>&1
f=$(mk otherkey "d['images']={'pilot-api':{'digest':'$other','image_id':'$oid'}}")
rc=$(gate "$f"); record "image signed by an untrusted key" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"

# Signed by an (artificially) trusted key but without the attestations.
mkdir -p "$W/keys2"; cp "$W/cosign.pub" "$W/keys2/test.pub"
rc=$(CA_TRUSTED_KEYS="$W/keys2" gate "$f"); record "signed, attestations missing" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"

# Reference by tag instead of digest.
f=$(mk bytag "d['images']['pilot-api']={'tag':'$(echo "$commit" | cut -c1-12)','image_id':d['images']['pilot-api']['image_id']}")
rc=$(gate "$f"); record "reference by tag (mutable)" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"

# Revoked digest.
cp "$REVOKED" "$W/revoked.txt"; echo "$api_digest" >> "$W/revoked.txt"
rc=$(CA_REVOKED_DIGESTS="$W/revoked.txt" gate "$M"); record "revoked digest" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"

# Signature valid but for another commit (annotation mismatch).
f=$(mk othercommit "d['commit']='0'*64")
rc=$(gate "$f"); record "signature made for another commit" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"

# Release key revoked: removed from the trusted set (a new key would be the only one).
mkdir -p "$W/keys3"; cp "$W/cosign.pub" "$W/keys3/new-key.pub"
rc=$(CA_TRUSTED_KEYS="$W/keys3" gate "$M"); record "release key revoked (not in the trusted set)" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"

# Image ID in the manifest differs from what the digest pulls.
f=$(mk wrongid "d['images']['pilot-api']['image_id']='sha256:'+'0'*64")
rc=$(gate "$f"); record "manifest image ID differs from the pulled image" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"

# Manifest with no image, and an unreadable manifest: the gate must fail closed (a
# defect found while writing this test: it once reported PASS with nothing verified).
f=$(mk empty "d['images']={}")
rc=$(gate "$f"); record "release manifest with no image" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"
echo '{not json' > "$W/broken.json"
rc=$(gate "$W/broken.json"); record "unreadable release manifest" "refused" "exit $rc, $(why)" "$([ "$rc" = 4 ] && echo 1 || echo 0)"

# Registry access control.
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$REG_CA" "https://$REGISTRY/v2/$REPO_PREFIX/pilot-api/manifests/$api_digest")
record "anonymous pull" "refused (401)" "$code" "$([ "$code" = 401 ] && echo 1 || echo 0)"
dp=$(sed -n 's/^REGISTRY_PASSWORD=//p' "$ROOT/infra/registry/secrets/deployer.env")
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$REG_CA" -u "deployer:$dp" -X POST "https://$REGISTRY/v2/$REPO_PREFIX/pilot-api/blobs/uploads/")
record "deployer starts an upload (push)" "refused (403)" "$code" "$([ "$code" = 403 ] && echo 1 || echo 0)"
pp=$(sed -n 's/^REGISTRY_PASSWORD=//p' "$ROOT/infra/registry/secrets/release-publisher.env")
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$REG_CA" -u "release-publisher:$pp" -X DELETE "https://$REGISTRY/v2/$REPO_PREFIX/pilot-api/manifests/$api_digest")
record "publisher deletes a release manifest" "refused (403)" "$code" "$([ "$code" = 403 ] && echo 1 || echo 0)"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$REG_CA" -u "deployer:$dp" "https://$REGISTRY/v2/$REPO_PREFIX/pilot-api/manifests/$api_digest" -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json')
record "deployer pulls the release manifest" "allowed (200)" "$code" "$([ "$code" = 200 ] && echo 1 || echo 0)"
rm -rf "$PUB_CFG"

python3 - "$R" "$OUT" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
ok = sum(r["result"] == "PASS" for r in rows)
if sys.argv[2] != "/dev/null":
    open(sys.argv[2], "w").write(json.dumps({"cases": rows, "passed": ok, "total": len(rows)}, indent=1) + "\n")
print(f"release_test: {ok}/{len(rows)} PASS")
sys.exit(0 if ok == len(rows) else 1)
PY
