#!/usr/bin/env bash
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
BACKUP_DIR="${MORROW_WARDEN_BACKUP_DIR:-/var/backups/morrow-warden}"
umask 077
mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARCHIVE="${BACKUP_DIR}/morrow-warden-${STAMP}.tar.gz"
items=()
[[ -d /etc/morrow-warden ]] && items+=(etc/morrow-warden)
[[ -d /var/lib/morrow-warden ]] && items+=(var/lib/morrow-warden)
[[ -f /etc/nginx/nginx.conf ]] && items+=(etc/nginx/nginx.conf)
[[ -d /etc/nginx/sites-available ]] && items+=(etc/nginx/sites-available)
[[ -f /etc/nginx/snippets/morrow-waf-error-page.conf ]] && items+=(etc/nginx/snippets/morrow-waf-error-page.conf)
[[ -f /usr/share/morrow-warden/waf/__morrow_waf_blocked.html ]] && items+=(usr/share/morrow-warden/waf/__morrow_waf_blocked.html)
[[ -f /etc/nginx/conf.d/morrow-waf.conf ]] && items+=(etc/nginx/conf.d/morrow-waf.conf)
[[ -f /etc/nginx/conf.d/morrow-web-blacklist.conf ]] && items+=(etc/nginx/conf.d/morrow-web-blacklist.conf)
[[ -d /etc/nginx/modsec ]] && items+=(etc/nginx/modsec)
if (( ${#items[@]} == 0 )); then
  echo "No Morrow Warden data was found to back up." >&2
  exit 1
fi
tar -czf "$ARCHIVE" -C / "${items[@]}"
chmod 0600 "$ARCHIVE"
mapfile -t old < <(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'morrow-warden-*.tar.gz' -printf '%T@ %p\n' | sort -nr | tail -n +11 | cut -d' ' -f2-)
for file in "${old[@]}"; do rm -f -- "$file"; done
echo "$ARCHIVE"
