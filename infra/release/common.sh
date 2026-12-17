# Shared settings of the release tools (Sprint 06.6, R46). Sourced, not run.
REL=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$REL/../.." && pwd)
REGISTRY=${CA_REGISTRY:-127.0.0.1:5443}
REPO_PREFIX=${CA_REGISTRY_PREFIX:-cyberaudit}
COSIGN=${COSIGN:-cosign}
IMAGES="pilot-api pilot-web pilot-backup"
REG_CA=${CA_REGISTRY_CA:-$ROOT/infra/registry/secrets/ca.crt}
# Trusted release keys: every *.pub in trusted-keys/ (revoked keys are moved out of it,
# see OPERATIONS.md §27); digests withdrawn from deployment: revoked-digests.txt.
TRUSTED_KEYS=${CA_TRUSTED_KEYS:-$REL/trusted-keys}
REVOKED=${CA_REVOKED_DIGESTS:-$REL/revoked-digests.txt}
# cosign and docker per identity: each tool run sees only one registry credential.
login_as() {  # identity-env-file -> exports DOCKER_CONFIG for that identity (stdout/stderr quiet)
  local f=$1 user pass
  user=$(sed -n 's/^REGISTRY_USER=//p' "$f"); pass=$(sed -n 's/^REGISTRY_PASSWORD=//p' "$f")
  DOCKER_CONFIG=$(mktemp -d); export DOCKER_CONFIG
  printf "%s" "$pass" | docker login "$REGISTRY" -u "$user" --password-stdin >/dev/null 2>&1
}
