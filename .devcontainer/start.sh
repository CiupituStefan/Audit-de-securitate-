#!/usr/bin/env bash
# Starts the demonstration: the development stack, with its own random secrets and its
# own accounts. Runs at every start of the codespace; what exists is kept.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
: "${CODESPACE_NAME:?only for GitHub Codespaces; on a computer see README.md}"
url() { echo "https://$CODESPACE_NAME-$1.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"; }
notes=~/cyberaudit-demo.txt
for _ in $(seq 60); do docker info > /dev/null 2>&1 && break; sleep 2; done
docker info > /dev/null || { echo "Docker nu a pornit" >&2; exit 1; }

if [ ! -e .env ]; then
  hex() { openssl rand -hex 24; }
  key() { openssl rand -base64 32 | tr '+/' '-_'; }
  cat > .env.new <<ENV
# Written by .devcontainer/start.sh for this demonstration only.
POSTGRES_PASSWORD=$(hex)
CA_DB_MIGRATOR_PASSWORD=$(hex)
CA_DB_RUNTIME_PASSWORD=$(hex)
CA_DB_WORKER_PASSWORD=$(hex)
CA_ENCRYPTION_KEY=$(key)
CA_STORAGE_ENCRYPTION_KEY=$(key)
CA_AGENT_GATEWAY_SECRET=$(hex)
ZAP_API_KEY=$(hex)
S3_ACCESS_KEY=$(hex)
S3_SECRET_KEY=$(hex)
CA_COOKIE_SECURE=true
CA_APP_BASE_URL=$(url 3000)
# The forwarding of GitHub shows the platform its own local address as the origin.
CA_ALLOWED_ORIGINS=["$(url 3000)","http://localhost:3000","https://localhost:3000"]
ENV
  mv .env.new .env
fi

if [ -z "$(docker images -q cyberaudit-api:local)" ] || [ -z "$(docker images -q cyberaudit-web:local)" ]; then
  docker compose build
  docker builder prune -af > /dev/null   # the free space of the codespace is small
fi
docker compose up -d --wait --wait-timeout 900 edge worker beat mailpit

if [ ! -e "$notes" ]; then
  [ -e ~/.cyberaudit-demo-password ] || echo "Demo-$(openssl rand -hex 8)-Zq" > ~/.cyberaudit-demo-password
  CA_BOOTSTRAP_PASSWORD=$(cat ~/.cyberaudit-demo-password); export CA_BOOTSTRAP_PASSWORD
  cli() { docker compose run --rm -T -e CA_BOOTSTRAP_PASSWORD api python -m app.cli "$@"; }
  cli seed-dev
  cli create-platform-admin --email admin@example.com --name "Administrator Demo"
  cat > "$notes.new" <<TXT

CYBERAUDIT PRO - demonstratie. Folositi numai date inventate.

  Platforma:           $(url 3000)
  E-mailuri de test:   $(url 8025)

  Administrator:       admin@example.com
  Auditor:             lead.auditor@provider.example.com
  Client:              client.admin@acme.example.com
  Parola (la toate):   $CA_BOOTSTRAP_PASSWORD

TXT
  mv "$notes.new" "$notes"
  rm ~/.cyberaudit-demo-password
fi
cat "$notes"
