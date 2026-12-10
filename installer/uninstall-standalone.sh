#!/usr/bin/env bash
set -Eeuo pipefail
PURGE=false
[[ "${1:-}" == "--purge" ]] && PURGE=true
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }

systemctl disable --now morrow-warden-agent.service morrow-warden-web.service morrow-warden-control-plane.service morrow-warden-waf-helper.service 2>/dev/null || true
rm -f /etc/systemd/system/morrow-warden-agent.service /etc/systemd/system/morrow-warden-web.service /etc/systemd/system/morrow-warden-control-plane.service /etc/systemd/system/morrow-warden-waf-helper.service
rm -f /usr/local/bin/morrow-warden-agent /usr/local/bin/morrow-warden-control-plane /usr/local/bin/morrow-warden-waf-helper
rm -f /usr/local/sbin/morrow-warden-reset-password /usr/local/sbin/morrow-warden-backup /usr/local/sbin/morrow-warden-uninstall /usr/local/sbin/morrow-warden-waf
if [[ -f /etc/nginx/conf.d/morrow-waf.conf ]]; then
  sed -i 's/^modsecurity on;/modsecurity off;/' /etc/nginx/conf.d/morrow-waf.conf
fi
rm -f /etc/nginx/sites-enabled/morrow-warden.conf /etc/nginx/sites-available/morrow-warden.conf /etc/nginx/conf.d/morrow-web-blacklist.conf
rm -rf /opt/morrow-warden
systemctl daemon-reload
nginx -t >/dev/null 2>&1 && systemctl reload nginx || true

if [[ "$PURGE" == true ]]; then
  rm -rf /etc/morrow-warden /var/lib/morrow-warden
  userdel morrow-warden 2>/dev/null || true
  echo "Morrow Warden and its stored data were removed."
else
  echo "Morrow Warden was removed. Configuration and audit data were preserved."
  echo "Run this script with --purge to remove /etc/morrow-warden and /var/lib/morrow-warden."
fi
