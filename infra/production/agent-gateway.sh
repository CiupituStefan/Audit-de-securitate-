#!/bin/sh
# The gateway of the scanners (profile "technical"): the configuration of
# infra/agent-gateway with the public certificate of the edge, the certificate authority
# of the agents and the shared secret from the secret files. Reloads when the public
# certificate is renewed.
set -eu
umask 077
printf 'set $agent_gateway_secret "%s";\n' "$(tr -d '\n' < /run/secrets/agent_gateway_secret)" > /tmp/gateway.conf
sed -e 's#/etc/nginx/tls/server\.crt#/run/edge/edge.crt#' \
    -e 's#/etc/nginx/tls/server\.key#/run/edge/edge.key#' \
    -e 's#/etc/nginx/tls/agent-ca\.crt#/run/secrets/agent_ca_cert#' \
    -e 's#/etc/nginx/secrets/gateway\.conf#/tmp/gateway.conf#' \
    /etc/cyberaudit/agent-gateway.conf > /tmp/nginx.conf
if grep -q '/etc/nginx/tls\|/etc/nginx/secrets/gateway.conf;' /tmp/nginx.conf; then
  echo "agent-gateway: a path of the configuration was not replaced" >&2; exit 1
fi
nginx -c /tmp/nginx.conf -g 'daemon off;' & pid=$!
trap 'kill -QUIT $pid' TERM INT
last=$(sha256sum /run/edge/edge.crt)
while kill -0 $pid 2>/dev/null; do
  sleep 60 & wait $! || true
  now=$(sha256sum /run/edge/edge.crt)
  if [ "$now" != "$last" ]; then nginx -t -q -c /tmp/nginx.conf && nginx -c /tmp/nginx.conf -s reload && last=$now; fi
done
