#!/bin/bash
# CYBERAUDIT PRO — secondary WORM archive, key material (Sprint 06.6, R38).
#
# Run by the SECONDARY archive's own administrator, on the secondary site. Creates, in
# infra/archive-replica/secrets/ (never committed, mode 0700/0600):
#   ca.crt / ca.key           the secondary's own TLS CA (independent of the pilot Vault PKI)
#   server.crt / server.key   TLS certificate of replica-storage
#   s3_config.json            S3 identities of the secondary store:
#       replica-admin    Admin on the two buckets (retention administrator, init job only)
#       replica-writer   Write/Read/List (the replicator; no Admin: cannot change the lock)
#       replica-reader   Read/List (restore, audit, drills)
#   replica-admin.env / replica-writer.env / replica-reader.env   one credential each
#
# None of these credentials exist in the primary's Vault, and the primary's operators
# do not receive them. The replicator PULLS from the primary with the primary's
# read-only identity (DR kit: archive_reader.env, which has no write or delete right).
#
# --import-primary READER_ENV PRIMARY_CA: installs the copy of the primary's read-only
# credential (DR kit archive_reader.env) and the primary's CA certificate handed over to
# the secondary operators, readable by the replicator only.
#
# Idempotent: existing material is kept unless --rotate IDENTITY is given (issues a new
# credential for that identity; the store must then be restarted to load it).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
S="$here/secrets"
umask 077
mkdir -p "$S"

new_key() { python3 -c 'import secrets; print(secrets.token_urlsafe(30))'; }
write_identity() {  # name prefix
  printf 'REPLICA_ACCESS_KEY=%s\nREPLICA_SECRET_KEY=%s\n' "$2-$(python3 -c 'import secrets; print(secrets.token_hex(8))')" "$(new_key)" > "$S/$1.env"
}

if [ "${1:-}" = "--rotate" ]; then
  id=${2:?identity: replica-admin, replica-writer or replica-reader}
  case "$id" in replica-admin|replica-writer|replica-reader) ;; *) echo "unknown identity $id" >&2; exit 2;; esac
  write_identity "$id" "${id#replica-}"
  echo "rotated $id (restart replica-storage to load it)"
fi

if [ "${1:-}" = "--import-primary" ]; then
  install -m 0640 -g 10001 "${2:?primary reader env file}" "$S/primary-reader.env"
  install -m 0644 "${3:?primary CA certificate}" "$S/primary-ca.crt"
  grep -q '^CA_ARCHIVE_S3_ACCESS_KEY=' "$S/primary-reader.env" || { echo "not an archive reader credential" >&2; exit 2; }
  echo "primary read-only credential and CA imported"
fi

if [ ! -s "$S/ca.key" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1825 \
    -subj "/CN=CYBERAUDIT secondary archive CA" -keyout "$S/ca.key" -out "$S/ca.crt" 2>/dev/null
  echo "secondary CA created"
fi
if [ ! -s "$S/server.key" ] || ! openssl x509 -checkend 2592000 -noout -in "$S/server.crt" >/dev/null 2>&1; then
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=replica-storage" \
    -keyout "$S/server.key" -out "$S/server.csr" 2>/dev/null
  printf 'subjectAltName=DNS:replica-storage\nextendedKeyUsage=serverAuth\n' > "$S/server.ext"
  openssl x509 -req -in "$S/server.csr" -CA "$S/ca.crt" -CAkey "$S/ca.key" -CAcreateserial \
    -days 365 -extfile "$S/server.ext" -out "$S/server.crt" 2>/dev/null
  rm -f "$S/server.csr" "$S/server.ext"
  echo "server certificate issued (365 days)"
fi
for id in admin writer reader; do
  [ -s "$S/replica-$id.env" ] || write_identity "replica-$id" "$id"
done

python3 - "$S" <<'EOF'
import json, sys, pathlib
s = pathlib.Path(sys.argv[1])
def cred(name):
    kv = dict(l.split("=", 1) for l in (s / f"{name}.env").read_text().split())
    return [{"accessKey": kv["REPLICA_ACCESS_KEY"], "secretKey": kv["REPLICA_SECRET_KEY"]}]
B = ["cyberaudit-archive-backups", "cyberaudit-archive-logs"]
acts = lambda *a: [f"{x}:{b}" for b in B for x in a]
cfg = {"identities": [
    {"name": "replica-admin", "credentials": cred("replica-admin"), "actions": acts("Admin", "Read", "List")},
    {"name": "replica-writer", "credentials": cred("replica-writer"), "actions": acts("Write", "Read", "List")},
    {"name": "replica-reader", "credentials": cred("replica-reader"), "actions": acts("Read", "List")},
]}
(s / "s3_config.json").write_text(json.dumps(cfg, indent=1))
EOF
# The store runs as uid 1000 in its container; the replicator as 10001.
chmod 0755 "$S"; chmod 0644 "$S/ca.crt" "$S/server.crt"
chmod 0640 "$S"/*.env "$S/s3_config.json" "$S/server.key"; chmod 0600 "$S/ca.key"
chgrp 1000 "$S/s3_config.json" "$S/server.key" 2>/dev/null || true
chgrp 10001 "$S/replica-writer.env" "$S/replica-reader.env" 2>/dev/null || true
echo "secondary archive key material ready in $S (identities: replica-admin, replica-writer, replica-reader)"
