#!/usr/bin/env bash
# Pull a container image pinned by digest, with retries and a fallback registry.
#
#   infra/ci/pull-pinned.sh <repository> <sha256:digest>
#   e.g. infra/ci/pull-pinned.sh chrislusf/seaweedfs sha256:ac75...
#
# Sprint 06.2: Docker Hub's token service answered 500/504 during two CI runs. The image
# is pulled from Docker Hub first (4 attempts with back-off); only if that fails, from
# Google's official Docker Hub mirror (mirror.gcr.io). Pulling by digest means the
# content is the one recorded from Docker Hub (the digest is the hash of the manifest),
# whichever registry serves it; the script checks the digest after the pull and prints
# the reference that was pulled, to be used with "docker run".
# Digests are recorded in infra/ci/IMAGES.md together with where they were read.
set -euo pipefail
repo="$1"
digest="$2"
case "$digest" in sha256:[0-9a-f]*) ;; *) echo "digest must be sha256:<hex>" >&2; exit 2 ;; esac
case "$repo" in */*) hub="$repo" ;; *) hub="library/$repo" ;; esac
pulled=""
for attempt in 1 2 3 4; do
  if docker pull -q "docker.io/${hub}@${digest}" >/dev/null; then
    pulled="docker.io/${hub}@${digest}"; break
  fi
  echo "docker.io pull failed (attempt $attempt), retrying" >&2
  sleep $((attempt * 5))
done
if [ -z "$pulled" ]; then
  echo "falling back to mirror.gcr.io for ${hub}@${digest}" >&2
  for attempt in 1 2 3; do
    if docker pull -q "mirror.gcr.io/${hub}@${digest}" >/dev/null; then
      pulled="mirror.gcr.io/${hub}@${digest}"; break
    fi
    sleep $((attempt * 5))
  done
fi
[ -n "$pulled" ] || { echo "could not pull ${hub}@${digest}" >&2; exit 1; }
# The local image must carry exactly the requested digest.
docker image inspect --format '{{join .RepoDigests "\n"}}' "$pulled" | grep -q "@${digest}$" \
  || { echo "digest mismatch for $pulled" >&2; exit 1; }
echo "$pulled"
