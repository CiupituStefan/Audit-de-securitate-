#!/bin/bash
# CYBERAUDIT PRO — pilot image registry, key material (Sprint 06.6, R40/R46).
#
# Creates in infra/registry/secrets/ (never committed):
#   ca.crt / ca.key           the registry's own TLS CA
#   server.crt / server.key   TLS certificate for 127.0.0.1 / registry.pilot.internal
#   htpasswd                  two identities (SHA-512 crypt):
#       release-publisher   push (used only by infra/release/promote.sh)
#       deployer            pull only (nginx refuses every write method for it)
#   release-publisher.env / deployer.env   REGISTRY_USER / REGISTRY_PASSWORD
# and installs ca.crt for the local Docker daemon (/etc/docker/certs.d/127.0.0.1:5443/).
# Idempotent; --rotate IDENTITY issues a new password for that identity.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
S="$here/secrets"
umask 077
mkdir -p "$S"
newpass() { python3 -c 'import secrets; print(secrets.token_urlsafe(32))'; }
ident() { printf 'REGISTRY_USER=%s\nREGISTRY_PASSWORD=%s\n' "$1" "$(newpass)" > "$S/$1.env"; }
if [ "${1:-}" = "--rotate" ]; then ident "${2:?identity}"; echo "rotated $2"; fi
if [ ! -s "$S/ca.key" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1825 \
    -subj "/CN=CYBERAUDIT pilot registry CA" -keyout "$S/ca.key" -out "$S/ca.crt" 2>/dev/null
fi
if [ ! -s "$S/server.key" ] || ! openssl x509 -checkend 2592000 -noout -in "$S/server.crt" >/dev/null 2>&1; then
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=registry.pilot.internal" \
    -keyout "$S/server.key" -out "$S/server.csr" 2>/dev/null
  printf 'subjectAltName=IP:127.0.0.1,DNS:registry.pilot.internal\nextendedKeyUsage=serverAuth\n' > "$S/server.ext"
  openssl x509 -req -in "$S/server.csr" -CA "$S/ca.crt" -CAkey "$S/ca.key" -CAcreateserial -days 365 \
    -extfile "$S/server.ext" -out "$S/server.crt" 2>/dev/null
  rm -f "$S/server.csr" "$S/server.ext"
fi
for id in release-publisher deployer; do [ -s "$S/$id.env" ] || ident "$id"; done
: > "$S/htpasswd.new"
for id in release-publisher deployer; do
  pw=$(sed -n 's/^REGISTRY_PASSWORD=//p' "$S/$id.env")
  printf '%s:%s\n' "$id" "$(openssl passwd -6 "$pw")" >> "$S/htpasswd.new"
done
mv "$S/htpasswd.new" "$S/htpasswd"
chmod 0755 "$S"; chmod 0644 "$S/ca.crt" "$S/server.crt" "$S/htpasswd"; chmod 0600 "$S/server.key"
mkdir -p /etc/docker/certs.d/127.0.0.1:5443 && install -m 0644 "$S/ca.crt" /etc/docker/certs.d/127.0.0.1:5443/ca.crt
echo "registry key material ready (identities: release-publisher, deployer)"
