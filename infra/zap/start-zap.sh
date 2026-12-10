#!/bin/sh
# Sprint 05.1 (risk R4): start OWASP ZAP without its API key ever reaching a log,
# the process command line or the container configuration.
#
# * The key is read from a file (Docker/Compose secret, default /run/secrets/zap_api_key),
#   never from an environment variable or a "-config api.key=..." argument (ZAP logs
#   every -config value and the command line is visible in "docker inspect" / ps).
# * It is handed to ZAP through a "-configfile" in a private tmpfs file, and ZAP's
#   logger org.parosproxy.paros.common.AbstractParam (which logs "Setting config
#   <key> = <value>" for config files too) is raised to WARN in ZAP's log4j2 config,
#   for both the console (container log) and ~/.ZAP/zap.log.
# Verified by tests/zap-log-check.sh (CI): a marker key is absent from docker logs,
# zap.log, the process list and "docker inspect", and the API still refuses requests
# without the key.
set -eu

KEY_FILE="${ZAP_API_KEY_FILE:-/run/secrets/zap_api_key}"
PORT="${ZAP_PORT:-8090}"
HOST="${ZAP_HOST:-0.0.0.0}"
ADDR_NAME="${ZAP_API_ADDR_NAME:-.*}"
ADDR_REGEX="${ZAP_API_ADDR_REGEX:-true}"

if [ ! -r "$KEY_FILE" ]; then
  echo "start-zap: API key file not readable; refusing to start without an API key" >&2
  exit 2
fi
umask 077
RUNTIME_DIR="$(mktemp -d)"
{
  printf 'api.key='
  # first line only, no trailing newline / carriage return
  head -n 1 "$KEY_FILE" | tr -d '\r\n'
  printf '\napi.addrs.addr.name=%s\napi.addrs.addr.regex=%s\n' "$ADDR_NAME" "$ADDR_REGEX"
} > "$RUNTIME_DIR/api.properties"
if ! grep -q '^api.key=..*' "$RUNTIME_DIR/api.properties"; then
  echo "start-zap: empty API key; refusing to start" >&2
  exit 2
fi

ZAP_HOME_DIR="${HOME%/}/.ZAP"
mkdir -p "$ZAP_HOME_DIR"
cat > "$ZAP_HOME_DIR/log4j2.properties" <<'LOG'
name = ZAP Home Config (CYBERAUDIT PRO: config values not logged)
property.filename = ${sys:zap.user.log}/zap.log
appender.console.type = Console
appender.console.name = stdout
appender.console.layout.type = PatternLayout
appender.console.layout.pattern = %r [%t] %-5level %logger{36} - %msg%n
appender.rolling.type = RollingFile
appender.rolling.name = RollingFile
appender.rolling.fileName = ${filename}
appender.rolling.filePattern = ${filename}.%i
appender.rolling.immediateFlush = true
appender.rolling.layout.type = PatternLayout
appender.rolling.layout.pattern = %d [%-5t] %-5p %c{1} - %m%n
appender.rolling.policies.type = Policies
appender.rolling.policies.size.type = SizeBasedTriggeringPolicy
appender.rolling.policies.size.size = 4MB
appender.rolling.strategy.type = DefaultRolloverStrategy
appender.rolling.strategy.max = 3
logger.commonshttpclient.name = org.apache.commons.httpclient
logger.commonshttpclient.level = error
logger.jericho.name = net.htmlparser.jericho
logger.jericho.level = off
logger.paros.name = org.parosproxy.paros
logger.paros.level = info
logger.zap.name = org.zaproxy
logger.zap.level = info
# "Setting config api.key = <value>" is logged at INFO by this class.
logger.configvalues.name = org.parosproxy.paros.common.AbstractParam
logger.configvalues.level = warn
rootLogger.level = info
rootLogger.appenderRef.stdout.ref = stdout
rootLogger.appenderRef.rolling.ref = RollingFile
LOG

exec zap.sh -daemon -silent -host "$HOST" -port "$PORT" -configfile "$RUNTIME_DIR/api.properties" "$@"
