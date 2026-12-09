#!/usr/bin/env bash
# Removes the CYBERAUDIT PRO agent and its local identity (private key, certificate,
# state). Ask a platform administrator to REVOKE the agent as well: removing it here
# does not invalidate a copied key, revocation on the platform does.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "requires root" >&2; exit 1; }
systemctl disable --now cyberaudit-agent.service 2>/dev/null || true
rm -f /etc/systemd/system/cyberaudit-agent.service
systemctl daemon-reload
rm -rf /var/lib/cyberaudit-agent /opt/cyberaudit-agent /etc/cyberaudit-agent
id cyberaudit-agent >/dev/null 2>&1 && userdel cyberaudit-agent || true
echo "Agent removed. Revoke it on the platform: Local Agents -> agent -> Revoke."
