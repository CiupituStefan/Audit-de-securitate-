#!/bin/sh
# Issue, then renew, the public edge certificate (Sprint 06.4, R36).
#
#   CA_PUBLIC_DOMAIN   public name(s) of the platform, comma-separated (required)
#   CA_ACME_EMAIL      ACME account contact (required)
#   CA_ACME_DIRECTORY  ACME directory URL (required). Let's Encrypt production:
#                      https://acme-v02.api.letsencrypt.org/directory, staging:
#                      https://acme-staging-v02.api.letsencrypt.org/directory
#   CA_ACME_INTERVAL   seconds between renewal checks (default 43200 = 12 h)
#   CA_ACME_PROFILE    optional ACME certificate profile (draft-aaron-acme-profiles),
#                      e.g. Let's Encrypt "tlsserver" or "shortlived"; the CA's
#                      default when unset or unknown (--preferred-profile)
#   CA_ACME_EDGE_URL   the edge's HTTP server seen from this container (default
#                      http://edge:8080): before asking the CA, the client checks that
#                      the edge serves the webroot (it may still be starting)
#
# HTTP-01 through the edge's webroot: the client opens no port and holds no DNS
# credentials. certbot renews inside its renewal window (or when the CA asks through
# ACME Renewal Information). The deploy hook copies chain and key into the edge's
# certificate volume with an atomic rename; the edge reloads nginx when the file
# changes. Until the first issuance the edge gets a self-signed placeholder, so that
# nginx can start and answer the challenge. Failures are logged at ERROR (alert
# AcmeRenewalFailed); expiry is watched by the blackbox probe (CertificateExpiresSoon).
set -eu
: "${CA_PUBLIC_DOMAIN:?CA_PUBLIC_DOMAIN is required}"
: "${CA_ACME_EMAIL:?CA_ACME_EMAIL is required}"
: "${CA_ACME_DIRECTORY:?CA_ACME_DIRECTORY is required}"
INTERVAL="${CA_ACME_INTERVAL:-43200}"
OUT=/run/edge
NAME=edge
TOOL=/usr/local/lib/acme/certtool.py
log() { printf '{"service":"acme","level":"%s","message":"%s"}\n' "$1" "$2"; }

if [ "${1:-}" = "deploy" ]; then
  # certbot deploy hook; RENEWED_LINEAGE is the live directory of the certificate.
  umask 077
  cp "$RENEWED_LINEAGE/privkey.pem" "$OUT/.edge.key.new"
  cp "$RENEWED_LINEAGE/fullchain.pem" "$OUT/.edge.crt.new"
  chmod 0640 "$OUT/.edge.key.new"; chmod 0644 "$OUT/.edge.crt.new"
  mv "$OUT/.edge.key.new" "$OUT/edge.key"
  mv "$OUT/.edge.crt.new" "$OUT/edge.crt"
  log INFO "certificate deployed, not after $(python3 "$TOOL" not-after "$OUT/edge.crt")"
  exit 0
fi

if [ ! -s "$OUT/edge.crt" ]; then
  python3 "$TOOL" placeholder "$OUT"
  log WARNING "no certificate yet: self-signed placeholder until issuance"
fi

# Pre-flight: the CA must find the challenge file at the edge, so wait (up to 120 s)
# until the edge serves a probe file from the shared webroot.
probe=$(python3 -c "import secrets;print(secrets.token_hex(16))")
mkdir -p /var/www/acme/.well-known/acme-challenge
echo "$probe" > "/var/www/acme/.well-known/acme-challenge/$probe"
i=0
until python3 -c "import sys,urllib.request as u;sys.exit(0 if u.urlopen(sys.argv[1],timeout=3).read().strip()==sys.argv[2].encode() else 1)" \
    "${CA_ACME_EDGE_URL:-http://edge:8080}/.well-known/acme-challenge/$probe" "$probe" 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then log ERROR "edge does not serve the ACME webroot"; break; fi
  sleep 2
done
rm -f "/var/www/acme/.well-known/acme-challenge/$probe"

set --
if [ -n "${CA_ACME_PROFILE:-}" ]; then set -- --preferred-profile "$CA_ACME_PROFILE"; fi
for d in $(echo "$CA_PUBLIC_DOMAIN" | tr ',' ' '); do set -- "$@" -d "$d"; done

while :; do
  if [ ! -d "/etc/letsencrypt/live/$NAME" ]; then
    if certbot certonly --non-interactive --agree-tos --webroot -w /var/www/acme \
        --server "$CA_ACME_DIRECTORY" --email "$CA_ACME_EMAIL" --key-type ecdsa \
        --cert-name "$NAME" --deploy-hook "/usr/local/lib/acme/acme.sh deploy" "$@"; then
      log INFO "certificate issued"
    else
      log ERROR "certificate issuance failed; retry in 600 s"
      sleep 600; continue
    fi
  elif certbot renew --non-interactive --cert-name "$NAME" \
      --deploy-hook "/usr/local/lib/acme/acme.sh deploy"; then
    log INFO "renewal check done"
  else
    log ERROR "certificate renewal failed"
  fi
  date +%s > /tmp/acme-ready
  sleep "$INTERVAL"
done
