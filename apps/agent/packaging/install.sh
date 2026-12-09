#!/usr/bin/env bash
# CYBERAUDIT PRO agent installer (Linux, systemd). Run as root ONLY for installation:
# the agent itself runs as the unprivileged user "cyberaudit-agent".
#
#   sudo ./install.sh --server https://agents.example.com/api/v1/agent \
#        --token-file /path/to/token [--server-ca /path/to/ca.pem] [--wheel agent.whl]
#
# The registration token is single-use and short-lived. It is read from a file (or
# stdin with --token-file -), never from the command line, and is not stored.
set -euo pipefail

SERVER="" TOKEN_FILE="" SERVER_CA="" WHEEL=""
PREFIX=/opt/cyberaudit-agent STATE=/var/lib/cyberaudit-agent CONF=/etc/cyberaudit-agent
USER_NAME=cyberaudit-agent
here="$(cd "$(dirname "$0")" && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --token-file) TOKEN_FILE="$2"; shift 2 ;;
    --server-ca) SERVER_CA="$2"; shift 2 ;;
    --wheel) WHEEL="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "installation requires root (the agent will not run as root)" >&2; exit 1; }
[[ -n "$SERVER" && -n "$TOKEN_FILE" ]] || { echo "--server and --token-file are required" >&2; exit 2; }
[[ "$SERVER" == https://* ]] || { echo "--server must be https://" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 (>= 3.12) is required" >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' \
  || { echo "python3 >= 3.12 is required" >&2; exit 1; }

id "$USER_NAME" >/dev/null 2>&1 || \
  useradd --system --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
install -d -m 0755 "$PREFIX"
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$STATE"
install -d -m 0750 -o root -g "$USER_NAME" "$CONF"

python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --quiet --upgrade pip
if [[ -n "$WHEEL" ]]; then
  "$PREFIX/venv/bin/pip" install --quiet "$WHEEL"
else
  "$PREFIX/venv/bin/pip" install --quiet "$here/.."
fi

if [[ -n "$SERVER_CA" ]]; then
  install -m 0644 "$SERVER_CA" "$CONF/server-ca.pem"
  CA_ARG=(--server-ca "$CONF/server-ca.pem")
else
  CA_ARG=()
fi
[[ -f "$CONF/agent.env" ]] || install -m 0640 -o root -g "$USER_NAME" /dev/null "$CONF/agent.env"

# Enrol as the agent user: the private key is generated locally and never leaves the host.
if [[ "$TOKEN_FILE" == "-" ]]; then
  runuser -u "$USER_NAME" -- env CA_AGENT_STATE_DIR="$STATE" \
    "$PREFIX/venv/bin/cyberaudit-agent" enroll --server "$SERVER" --mode local \
    --token-file - "${CA_ARG[@]}"
else
  runuser -u "$USER_NAME" -- env CA_AGENT_STATE_DIR="$STATE" \
    "$PREFIX/venv/bin/cyberaudit-agent" enroll --server "$SERVER" --mode local \
    --token-file - "${CA_ARG[@]}" < "$TOKEN_FILE"
fi

install -m 0644 "$here/systemd/cyberaudit-agent.service" /etc/systemd/system/cyberaudit-agent.service
systemctl daemon-reload
systemctl enable --now cyberaudit-agent.service
echo "Agent installed and running. Status: systemctl status cyberaudit-agent"
echo "Delete the token file now if it still exists (the token is already used)."
