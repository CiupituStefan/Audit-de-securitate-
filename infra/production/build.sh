#!/usr/bin/env bash
# Builds the images of this installation from this checkout.
set -euo pipefail
cd "$(dirname "$0")/../.."
p=cyberaudit-production
docker build -t cyberaudit-api:local apps/api
docker build -t cyberaudit-validator:local apps/validator
docker build -f infra/pilot/api.Dockerfile --build-arg API_IMAGE=cyberaudit-api:local \
  --build-arg VALIDATOR_IMAGE=cyberaudit-validator:local -t $p-api:local infra/pilot
docker build -t $p-web:local apps/web
docker build -f infra/pilot/backup.Dockerfile -t $p-backup:local infra/pilot
docker build -t $p-acme:local infra/edge/acme
docker build -t $p-scanner:local apps/agent
echo "Images built from $(git rev-parse --short=12 HEAD)$([ -z "$(git status --porcelain)" ] || echo ' with local changes')"
