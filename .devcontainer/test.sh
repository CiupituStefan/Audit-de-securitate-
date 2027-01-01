#!/usr/bin/env bash
# CI only, on a throw-away machine: the demonstration starts, people can sign in as they
# would through the address of GitHub, and a second start keeps everything.
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only on a throw-away CI machine" >&2; exit 2; }
cd "$(dirname "$0")/.."
export CODESPACE_NAME=demo-ci
trap 'c=$?; [ $c = 0 ] || { docker compose ps -a; docker compose logs --tail 40 --no-color; }; exit $c' EXIT
started=$SECONDS; .devcontainer/start.sh > /tmp/start.txt; echo "first start: $((SECONDS - started)) s"
[ "$(stat -c %a .env ~/cyberaudit-demo.txt | sort -u)" = 600 ]
git status --porcelain | { ! grep . ; }   # no secret can be committed by mistake
password=$(sed -n 's/^ *Parola (la toate): *//p' ~/cyberaudit-demo.txt)
login() { jq -n --arg e "$2" --arg p "$password" '{email:$e,password:$p}' | curl -s -o /tmp/login.txt -D /tmp/head.txt -w '%{http_code}' \
  -H 'content-type: application/json' -H "origin: $1" --data @- http://localhost:3000/api/v1/auth/login; }
for who in admin@example.com lead.auditor@provider.example.com client.admin@acme.example.com; do
  code=$(login https://demo-ci-3000.app.github.dev $who); [ "$code" = 200 ] || { echo "$who: $code"; exit 1; }
done
grep -i '^set-cookie' /tmp/head.txt | grep -qi '; *secure'
[ "$(login http://localhost:3000 admin@example.com)" = 200 ]
[ "$(login https://other.example.com admin@example.com)" = 403 ]
curl -sf http://localhost:3000/ro > /dev/null; curl -sf http://localhost:8025/ > /dev/null
before=$(sha256sum .env ~/cyberaudit-demo.txt)
docker compose stop > /dev/null 2>&1
.devcontainer/start.sh > /tmp/again.txt
[ "$before" = "$(sha256sum .env ~/cyberaudit-demo.txt)" ]
[ "$(login https://demo-ci-3000.app.github.dev admin@example.com)" = 200 ]
for _ in $(seq 40); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q clamav)")" = healthy ] && break; sleep 10; done
# The presentation audits: the two people of the demonstration see them, the client can
# download the published report, and a second run changes nothing.
started=$SECONDS; .devcontainer/showcase.sh; echo "presentation: $((SECONDS - started)) s"
.devcontainer/showcase.sh | grep 'nu s-a schimbat nimic'
git status --porcelain | { ! grep . ; }
DEMO_PASSWORD=$password python3 .devcontainer/test_showcase.py
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'
docker system df
echo PASS
