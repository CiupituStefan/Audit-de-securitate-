#!/usr/bin/env bash
# Starts this installation for real on a throw-away machine and uses it: the images, the
# secrets, the roles, the public edge, launch-check, a backup into a locked archive, the
# loss of the database and of the files, and their restoration. CI only: at the end it
# removes every volume of its project.
#
#   CI=true infra/production/smoke_test.sh      (images built before: build.sh names)
#
# What it cannot show: a public certificate, a real mail supplier, a real S3 supplier, a
# real domain. Those lines of launch-check must be FAIL here, and the test asks for that.
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only on a throw-away CI machine" >&2; exit 2; }
cd "$(dirname "$0")"
[ ! -e .env ] && [ ! -e secrets ] || { echo ".env or secrets exist: this is an installation" >&2; exit 2; }
export COMPOSE_PROJECT_NAME=cyberaudit-smoke COMPOSE_FILE=compose.yml:compose.smoke.yml
D=app.example.test
say() { printf '\n== %s\n' "$*"; }
end() {
  code=$?
  if [ $code -ne 0 ]; then
    say "FAILED: the containers and their last lines"
    docker compose --profile technical ps -a || true
    docker compose --profile technical logs --tail 40 --no-color || true
  fi
  docker compose --profile technical --profile cli --profile restore down -v --remove-orphans > /dev/null 2>&1 || true
  exit $code
}
trap end EXIT

say "settings and secrets"
sed -e "s/^CA_DOMAIN=.*/CA_DOMAIN=$D/" -e "s/^CA_AGENTS_DOMAIN=.*/CA_AGENTS_DOMAIN=agents.example.test/" \
    -e "s/^CA_ACME_EMAIL=.*/CA_ACME_EMAIL=ops@example.test/" -e "s#^CA_ACME_DIRECTORY=.*#CA_ACME_DIRECTORY=https://127.0.0.1:1/directory#" \
    -e "s#^CA_S3_ENDPOINT_URL=.*#CA_S3_ENDPOINT_URL=http://smoke-storage:8333#" -e "s/^CA_S3_REGION=.*/CA_S3_REGION=eu-central-1/" \
    -e "s/^CA_S3_BUCKET=.*/CA_S3_BUCKET=smoke-documents/" \
    -e "s#^CA_ARCHIVE_S3_ENDPOINT=.*#CA_ARCHIVE_S3_ENDPOINT=http://smoke-storage:8333#" -e "s/^CA_ARCHIVE_S3_REGION=.*/CA_ARCHIVE_S3_REGION=eu-west-1/" \
    -e "s/^CA_ARCHIVE_S3_BUCKET=.*/CA_ARCHIVE_S3_BUCKET=smoke-archive/" \
    -e "s/^CA_SMTP_HOST=.*/CA_SMTP_HOST=smoke-mail/" -e "s/^CA_SMTP_PORT=.*/CA_SMTP_PORT=1025/" -e "s/^CA_SMTP_FROM=.*/CA_SMTP_FROM=no-reply@example.test/" \
    -e "s/^OPERATOR_NAME=.*/OPERATOR_NAME=\"Smoke Test SRL\"/" -e "s/^OPERATOR_REGISTRATION=.*/OPERATOR_REGISTRATION=TEST/" \
    -e "s/^OPERATOR_ADDRESS=.*/OPERATOR_ADDRESS=\"Test 1\"/" -e "s/^OPERATOR_EMAIL=.*/OPERATOR_EMAIL=ops@example.test/" \
    production.env.example > .env
echo "CA_VULN_FEEDS_ENABLED=false" >> .env   # nothing outside is asked from here
echo "CA_BACKUP_RUN_AT_START=1" >> .env
sudo ./init-secrets.sh > /dev/null
ak=$(openssl rand -hex 10); sk=$(openssl rand -hex 20); mp=$(openssl rand -hex 16)
fill() { printf '%s\n' "$2" | sudo tee "secrets/$1" > /dev/null; }
# Before the first container: Docker would create a missing mounted file as a directory.
mkdir -p smoke
python3 -c 'import json,sys; print(json.dumps({"identities":[{"name":"smoke","credentials":[{"accessKey":sys.argv[1],"secretKey":sys.argv[2]}],"actions":["Admin","Read","List","Write","Tagging"]}]}))' "$ak" "$sk" > smoke/s3.json
printf 'smoke:%s\n' "$mp" > smoke/mail-auth
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=smoke-mail -addext subjectAltName=DNS:smoke-mail \
  -keyout smoke/mail.key -out smoke/mail.crt 2> /dev/null
chmod 644 smoke/*
say "an empty secret stops the start"
if docker compose run --rm -T --no-deps cli true 2> /tmp/empty.txt; then echo "started with empty secrets"; exit 1; fi
grep -q "is empty" /tmp/empty.txt
for p in s3 backup_s3 archive_s3; do fill ${p}_access_key "$ak"; fill ${p}_secret_key "$sk"; done
fill smtp_username smoke; fill smtp_password "$mp"

say "images of others"
for i in 1 2 3 4; do docker compose pull -q postgres redis clamav edge smoke-storage smoke-mail && break; [ $i = 4 ] && exit 1; sleep $((i * 5)); done

buckets() { docker compose run --rm -T --no-deps -e WHAT="$1" cli python - <<'PY'
import os, time, boto3
s3 = boto3.client("s3", endpoint_url=os.environ["CA_S3_ENDPOINT_URL"], region_name="eu-central-1",
                  aws_access_key_id=os.environ["CA_S3_ACCESS_KEY"], aws_secret_access_key=os.environ["CA_S3_SECRET_KEY"])
docs = os.environ["CA_S3_BUCKET"]
if os.environ["WHAT"] == "create":
    for attempt in range(60):
        try:
            s3.create_bucket(Bucket=docs); break
        except Exception:
            if attempt == 59: raise
            time.sleep(2)
    s3.put_bucket_versioning(Bucket=docs, VersioningConfiguration={"Status": "Enabled"})
    s3.create_bucket(Bucket="smoke-archive", ObjectLockEnabledForBucket=True)
    s3.put_object_lock_configuration(Bucket="smoke-archive", ObjectLockConfiguration={
        "ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}}})
else:  # the files are lost
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=docs):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=docs, Key=v["Key"], VersionId=v["VersionId"])
print(os.environ["WHAT"], "ok")
PY
}
say "the storage of the suppliers"
docker compose up -d smoke-storage smoke-mail
buckets create

ready() {
  for _ in $(seq 100); do
    [ "$(curl -sk --resolve $D:443:127.0.0.1 -o /dev/null -w '%{http_code}' https://$D/api/v1/health/ready)" = 200 ] && return 0
    sleep 3
  done
  echo "the platform does not answer"; return 1
}
say "start"
docker compose --profile technical up -d
ready
for who in one two; do
  docker compose run --rm -T --no-deps -e CA_BOOTSTRAP_PASSWORD="Smoke-$(openssl rand -hex 12)-Zq" cli \
    python -m app.cli create-platform-admin --email "$who@example.com" --name "Smoke $who"
done

say "launch-check"
lines() { docker compose run --rm -T --no-deps cli python -m app.cli launch-check --lang en "$@" > /tmp/launch.txt && return 9; cat /tmp/launch.txt; }
expect() { grep -q "^$1  $2" /tmp/launch.txt || { echo "expected $1: $2"; return 1; }; }
for i in $(seq 30); do lines > /dev/null || true; expect PASS "The antivirus recognises" > /dev/null && break; sleep 10; done
lines --mail-to someone@example.com
for x in "The platform runs in production mode" "The database has the structure" "In the database the application has only" \
         "The protection rules in the database" "The work queue answers" "The background process answers" \
         "Files are written and read" "Files cannot be read without access" "The storage keeps earlier versions" \
         "A file can be erased for good" "The antivirus recognises" \
         "The mail server accepts the sign-in" "The test message was handed over" "The check of the reports" \
         "The independent check of signatures" "Reports are signed with a qualified certificate" \
         "The platform has at least two administrators"; do expect PASS "$x"; done
for x in "The sender has a real address" "The public address exists" "The EU trusted lists"; do expect FAIL "$x"; done

say "the public edge"
web() { curl -sk --resolve $D:443:127.0.0.1 --resolve $D:80:127.0.0.1 "$@"; }
[ "$(web -o /dev/null -w '%{http_code} %{redirect_url}' http://$D/ro)" = "301 https://$D/ro" ]
web -D /tmp/headers.txt -o /dev/null https://$D/ro; grep -qi '^strict-transport-security: max-age=63072000' /tmp/headers.txt
web https://$D/ro/contact > /tmp/contact.html; grep -q "Smoke Test SRL" /tmp/contact.html; ! grep -q 'data-testid="operator-missing"' /tmp/contact.html
web https://$D/ro/privacy > /tmp/privacy.html; grep -q 'data-testid="legal-draft"' /tmp/privacy.html
for port in 5432 6379 8000 3000 3310; do ! (exec 3<> /dev/tcp/127.0.0.1/$port) 2> /dev/null || { echo "port $port is open"; exit 1; }; done

say "the gateway of the scanners"
gw() { curl -sk --resolve agents.example.test:8443:127.0.0.1 -o /dev/null -w '%{http_code}' "$@"; }
[ "$(gw https://agents.example.test:8443/api/v1/auth/login)" = 404 ]
[ "$(gw -X POST https://agents.example.test:8443/api/v1/agent/heartbeat)" = 403 ]
code=$(gw -X POST -H 'content-type: application/json' -d '{}' https://agents.example.test:8443/api/v1/agent/enroll)
[ "$code" = 422 ] || { echo "enroll answered $code"; exit 1; }

say "backup into the locked archive"
b() { docker compose exec -T backup python3 /opt/with_secrets.py -- python3 /backup/s3_tool.py "$@"; }
for _ in $(seq 60); do set=$(b archive-list | tail -1); [ -n "$set" ] && break; sleep 5; done
[ -n "$set" ] || { echo "no set in the archive"; exit 1; }
b archive-verify
journal() {
  for _ in $(seq 40); do
    docker compose exec -T wal-shipper python3 /opt/with_secrets.py -- python3 /backup/wal_ship.py status > /tmp/wal.txt
    cat /tmp/wal.txt; grep -Eq '[0-9A-F]{24}' /tmp/wal.txt && return 0; sleep 5
  done; return 1
}
journal

say "a second set, with the administrators and one file, then everything is lost"
docker compose run --rm -T --no-deps cli python -c '
import uuid; from app.services.storage import get_backend
get_backend().put("organizations/smoke/file", b"kept", retain_until=None)'
sleep 2
docker compose exec -T backup python3 /opt/with_secrets.py -- bash /backup/backup.sh > /dev/null
set=$(b archive-list | tail -1)
docker compose --profile technical down
docker volume rm cyberaudit-smoke_pgdata cyberaudit-smoke_pgwal cyberaudit-smoke_redisdata cyberaudit-smoke_backups > /dev/null
docker compose up -d smoke-storage smoke-mail
for _ in $(seq 30); do b2=$(./restore.sh 2> /dev/null | tail -1) || true; [ "$b2" = "$set" ] && break; sleep 2; done
buckets lose

say "restore $set"
./restore.sh > /tmp/sets.txt; grep -qx "$set" /tmp/sets.txt
./restore.sh "$set"
if ./restore.sh "$set" > /tmp/again.txt 2>&1; then echo "restored over data"; exit 1; fi
grep -q "refusing to overwrite" /tmp/again.txt
docker compose up -d
ready
docker compose run --rm -T --no-deps cli python -m app.cli backup-verify > /dev/null
docker compose run --rm -T --no-deps cli python -c '
from app.services.storage import get_backend
assert get_backend().get("organizations/smoke/file") == b"kept"'
for i in $(seq 30); do lines > /dev/null || true; expect PASS "The antivirus recognises" > /dev/null && break; sleep 10; done
lines
# The signatures: downloaded after the first start, loaded at the latest by the next one.
for x in "The antivirus signatures are recent" "The database has the structure" "The protection rules in the database" "In the database the application has only" "The platform has at least two administrators" "Files are written"; do expect PASS "$x"; done
docker compose exec -T wal-shipper printenv CA_WAL_PREFIX | grep -q '^wal-20'
journal
say "PASS"
