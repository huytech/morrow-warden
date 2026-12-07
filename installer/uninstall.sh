#!/usr/bin/env bash
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
systemctl disable --now morrow-warden-agent.service 2>/dev/null || true
rm -f /etc/systemd/system/morrow-warden-agent.service /usr/local/bin/morrow-warden-agent
systemctl daemon-reload
echo "Agent removed. Configuration remains in /etc/morrow-warden for recovery."
