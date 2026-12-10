#!/usr/bin/env bash
set -Eeuo pipefail

REPOSITORY="${WARDEN_REPOSITORY:-huytech/morrow-warden}"
VERSION="${WARDEN_VERSION:-0.9.1}"
SERVER_IP=""
HTTPS_PORT="8443"
APPLY=false
ADMIN_USERNAME="${WARDEN_ADMIN_USERNAME:-admin}"
ADMIN_PASSWORD="${MORROW_WARDEN_ADMIN_PASSWORD:-}"
ARCHIVE=""

usage() {
  cat <<'EOF'
Usage: install-standalone.sh [--archive FILE.tar.gz] [--ip SERVER_IP] [--port 8443] [--version VERSION] [--apply]

Installs the dashboard, local control plane and agent on one Ubuntu server.
The generated admin password is printed once at the end.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --archive) ARCHIVE="${2:-}"; shift 2 ;;
    --ip) SERVER_IP="${2:-}"; shift 2 ;;
    --port) HTTPS_PORT="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --apply) APPLY=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Run this installer as root." >&2; exit 1; }
[[ "$HTTPS_PORT" =~ ^[0-9]{1,5}$ ]] && (( HTTPS_PORT >= 1024 && HTTPS_PORT <= 65535 )) && (( HTTPS_PORT != 22 )) || { echo "--port must be between 1024 and 65535 and cannot be 22." >&2; exit 1; }
[[ "$ADMIN_USERNAME" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || { echo "WARDEN_ADMIN_USERNAME is invalid." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required." >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required." >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "sha256sum is required." >&2; exit 1; }

if [[ -z "$SERVER_IP" ]]; then
  SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
fi
[[ "$SERVER_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { echo "Could not determine a valid IPv4 address. Pass --ip SERVER_IP." >&2; exit 1; }
IFS=. read -r ip1 ip2 ip3 ip4 <<< "$SERVER_IP"
for octet in "$ip1" "$ip2" "$ip3" "$ip4"; do
  (( 10#$octet >= 0 && 10#$octet <= 255 )) || { echo "--ip must be a valid IPv4 address." >&2; exit 1; }
done

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

ASSET="morrow-warden-standalone_${VERSION}_linux_${ARCH}.tar.gz"
BASE="https://github.com/${REPOSITORY}/releases/download/v${VERSION}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [[ -n "$ARCHIVE" ]]; then
  [[ -f "$ARCHIVE" ]] || { echo "Local archive not found: $ARCHIVE" >&2; exit 1; }
  [[ -f "${ARCHIVE}.sha256" ]] || { echo "Checksum file not found: ${ARCHIVE}.sha256" >&2; exit 1; }
  ASSET="$(basename "$ARCHIVE")"
  cp "$ARCHIVE" "${TMP}/${ASSET}"
  cp "${ARCHIVE}.sha256" "${TMP}/${ASSET}.sha256"
  echo "Verifying local Morrow Warden package..."
else
  echo "Downloading Morrow Warden Standalone v${VERSION}..."
  curl -fsSL --retry 3 "${BASE}/${ASSET}" -o "${TMP}/${ASSET}"
  curl -fsSL --retry 3 "${BASE}/${ASSET}.sha256" -o "${TMP}/${ASSET}.sha256"
fi
(cd "$TMP" && sha256sum -c "${ASSET}.sha256")
tar -xzf "${TMP}/${ASSET}" -C "$TMP"
RELEASE_DIR="${TMP}/morrow-warden-standalone"
[[ -x "${RELEASE_DIR}/morrow-warden-control-plane" && -x "${RELEASE_DIR}/morrow-warden-agent" && -x "${RELEASE_DIR}/runtime/node" && -x "${RELEASE_DIR}/morrow-warden-backup" && -x "${RELEASE_DIR}/morrow-warden-waf" && -x "${RELEASE_DIR}/morrow-warden-waf-helper" && -f "${RELEASE_DIR}/waf-assets/__morrow_waf_blocked.html" && -f "${RELEASE_DIR}/web/server.js" ]] || { echo "Release archive is incomplete." >&2; exit 1; }

if [[ -d /etc/morrow-warden || -d /var/lib/morrow-warden ]]; then
  BACKUP_PATH="$(bash "${RELEASE_DIR}/morrow-warden-backup")"
  echo "Existing installation backed up to ${BACKUP_PATH}."
fi

packages=()
command -v nginx >/dev/null 2>&1 || packages+=(nginx)
command -v nft >/dev/null 2>&1 || packages+=(nftables)
command -v openssl >/dev/null 2>&1 || packages+=(openssl)
command -v python3 >/dev/null 2>&1 || packages+=(python3)
if (( ${#packages[@]} > 0 )); then
  apt-get update -qq --allow-releaseinfo-change --allow-releaseinfo-change-label
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${packages[@]}"
fi
id morrow-warden >/dev/null 2>&1 || useradd --system --home /var/lib/morrow-warden --shell /usr/sbin/nologin morrow-warden
usermod -a -G systemd-journal,adm,www-data morrow-warden 2>/dev/null || true
install -d -o root -g root -m 0755 /opt/morrow-warden /opt/morrow-warden/runtime
install -d -o morrow-warden -g morrow-warden -m 0750 /etc/morrow-warden /var/lib/morrow-warden
install -o root -g root -m 0755 "${RELEASE_DIR}/morrow-warden-control-plane" /usr/local/bin/morrow-warden-control-plane
install -o root -g root -m 0755 "${RELEASE_DIR}/morrow-warden-agent" /usr/local/bin/morrow-warden-agent
install -o root -g root -m 0755 "${RELEASE_DIR}/morrow-warden-waf-helper" /usr/local/bin/morrow-warden-waf-helper
install -d -o root -g root -m 0755 /usr/share/morrow-warden/waf
install -o root -g root -m 0644 "${RELEASE_DIR}/waf-assets/__morrow_waf_blocked.html" /usr/share/morrow-warden/waf/__morrow_waf_blocked.html
install -o root -g root -m 0755 "${RELEASE_DIR}/runtime/node" /opt/morrow-warden/runtime/node
rm -rf /opt/morrow-warden/web.next
cp -a "${RELEASE_DIR}/web" /opt/morrow-warden/web.next
chown -R root:root /opt/morrow-warden/web.next
chmod -R go-w /opt/morrow-warden/web.next
rm -rf /opt/morrow-warden/web
mv /opt/morrow-warden/web.next /opt/morrow-warden/web

CONTROL_ENV=/etc/morrow-warden/control-plane.env
WEB_ENV=/etc/morrow-warden/web.env
AGENT_CONFIG=/etc/morrow-warden/agent.json
if [[ ! -f "$CONTROL_ENV" ]]; then
  ADMIN_TOKEN="$(openssl rand -hex 32)"
  ENROLLMENT_TOKEN="$(openssl rand -hex 32)"
  cat > "$CONTROL_ENV" <<EOF
WARDEN_LISTEN=127.0.0.1:9080
WARDEN_DATA_FILE=/var/lib/morrow-warden/warden.json
WARDEN_ADMIN_TOKEN=${ADMIN_TOKEN}
WARDEN_ENROLLMENT_TOKEN=${ENROLLMENT_TOKEN}
WARDEN_PUBLIC_URL=http://127.0.0.1:9080
WARDEN_PROTECTED_PORTS=22,${HTTPS_PORT}
WARDEN_REPOSITORY=${REPOSITORY}
EOF
else
  ADMIN_TOKEN="$(sed -n 's/^WARDEN_ADMIN_TOKEN=//p' "$CONTROL_ENV" | head -n1)"
  ENROLLMENT_TOKEN="$(sed -n 's/^WARDEN_ENROLLMENT_TOKEN=//p' "$CONTROL_ENV" | head -n1)"
  [[ -n "$ADMIN_TOKEN" && -n "$ENROLLMENT_TOKEN" ]] || { echo "Existing control-plane.env is invalid." >&2; exit 1; }
fi
python3 - "$CONTROL_ENV" "$HTTPS_PORT" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
port = sys.argv[2]
required = {
    "WARDEN_LISTEN": "127.0.0.1:9080",
    "WARDEN_PUBLIC_URL": "http://127.0.0.1:9080",
    "WARDEN_PROTECTED_PORTS": f"22,{port}",
}
seen = set()
updated = []
for line in path.read_text().splitlines():
    key = line.split("=", 1)[0]
    if key in required:
        updated.append(f"{key}={required[key]}")
        seen.add(key)
    else:
        updated.append(line)
for key, value in required.items():
    if key not in seen:
        updated.append(f"{key}={value}")
path.write_text("\n".join(updated) + "\n")
PY
chmod 0600 "$CONTROL_ENV"

if [[ ! -f "$WEB_ENV" || -n "$ADMIN_PASSWORD" ]] || ! grep -q '^WARDEN_ADMIN_PASSWORD_HASH=' "$WEB_ENV" 2>/dev/null || ! grep -q '^WARDEN_SESSION_SECRET=' "$WEB_ENV" 2>/dev/null; then
  [[ -n "$ADMIN_PASSWORD" ]] || ADMIN_PASSWORD="$(openssl rand -hex 10)"
  (( ${#ADMIN_PASSWORD} >= 10 )) || { echo "MORROW_WARDEN_ADMIN_PASSWORD must contain at least 10 characters." >&2; exit 1; }
  PASSWORD_HASH="$(python3 - "$ADMIN_PASSWORD" <<'PY'
import base64, hashlib, os, sys
salt = os.urandom(16)
key = hashlib.scrypt(sys.argv[1].encode(), salt=salt, n=131072, r=8, p=1, dklen=32, maxmem=256 * 1024 * 1024)
b64 = lambda value: base64.urlsafe_b64encode(value).decode().rstrip('=')
print(f"scrypt$131072$8$1${b64(salt)}$32${b64(key)}")
PY
)"
  SESSION_SECRET="$(openssl rand -hex 32)"
  cat > "$WEB_ENV" <<EOF
NODE_ENV=production
NEXT_TELEMETRY_DISABLED=1
HOSTNAME=127.0.0.1
PORT=3090
WARDEN_MODE=standalone
WARDEN_API_URL=http://127.0.0.1:9080
WARDEN_ADMIN_TOKEN=${ADMIN_TOKEN}
WARDEN_ADMIN_USERNAME=${ADMIN_USERNAME}
WARDEN_ADMIN_PASSWORD_HASH=${PASSWORD_HASH}
WARDEN_SESSION_SECRET=${SESSION_SECRET}
WARDEN_SECURE_COOKIE=true
EOF
fi
python3 - "$WEB_ENV" "$ADMIN_TOKEN" "$ADMIN_USERNAME" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
required = {
    "NODE_ENV": "production",
    "NEXT_TELEMETRY_DISABLED": "1",
    "HOSTNAME": "127.0.0.1",
    "PORT": "3090",
    "WARDEN_MODE": "standalone",
    "WARDEN_API_URL": "http://127.0.0.1:9080",
    "WARDEN_ADMIN_TOKEN": sys.argv[2],
    "WARDEN_ADMIN_USERNAME": sys.argv[3],
    "WARDEN_SECURE_COOKIE": "true",
}
seen = set()
updated = []
for line in path.read_text().splitlines():
    key = line.split("=", 1)[0]
    if key in required:
        updated.append(f"{key}={required[key]}")
        seen.add(key)
    else:
        updated.append(line)
for key, value in required.items():
    if key not in seen:
        updated.append(f"{key}={value}")
path.write_text("\n".join(updated) + "\n")
PY
chmod 0600 "$WEB_ENV"

if [[ -f "$AGENT_CONFIG" ]] && ! grep -q '"serverUrl"[[:space:]]*:[[:space:]]*"http://127.0.0.1:9080"' "$AGENT_CONFIG"; then
  cp -a "$AGENT_CONFIG" "${AGENT_CONFIG}.before-standalone-$(date +%Y%m%d%H%M%S)"
  rm -f "$AGENT_CONFIG"
fi
if [[ ! -f "$AGENT_CONFIG" ]]; then
  cat > "$AGENT_CONFIG" <<EOF
{
  "serverUrl": "http://127.0.0.1:9080",
  "enrollmentToken": "${ENROLLMENT_TOKEN}",
  "name": "$(hostname -f 2>/dev/null || hostname)",
  "applyEnabled": ${APPLY},
  "interval": "15s",
  "protectedPorts": [22, ${HTTPS_PORT}]
}
EOF
else
  python3 - "$AGENT_CONFIG" "$APPLY" "$HTTPS_PORT" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
config = json.loads(path.read_text())
if sys.argv[2] == "true":
    config["applyEnabled"] = True
ports = {int(value) for value in config.get("protectedPorts", [])}
ports.update({22, int(sys.argv[3])})
config["protectedPorts"] = sorted(ports)
path.write_text(json.dumps(config, indent=2) + "\n")
PY
fi
chown morrow-warden:morrow-warden "$AGENT_CONFIG"
chmod 0600 "$AGENT_CONFIG"

install -o root -g root -m 0644 "${RELEASE_DIR}/systemd/morrow-warden-control-plane.service" /etc/systemd/system/morrow-warden-control-plane.service
install -o root -g root -m 0644 "${RELEASE_DIR}/systemd/morrow-warden-web.service" /etc/systemd/system/morrow-warden-web.service
install -o root -g root -m 0644 "${RELEASE_DIR}/systemd/morrow-warden-agent.service" /etc/systemd/system/morrow-warden-agent.service
install -o root -g root -m 0644 "${RELEASE_DIR}/systemd/morrow-warden-waf-helper.service" /etc/systemd/system/morrow-warden-waf-helper.service
install -o root -g root -m 0755 "${RELEASE_DIR}/morrow-warden-reset-password" /usr/local/sbin/morrow-warden-reset-password
install -o root -g root -m 0755 "${RELEASE_DIR}/morrow-warden-backup" /usr/local/sbin/morrow-warden-backup
install -o root -g root -m 0755 "${RELEASE_DIR}/morrow-warden-waf" /usr/local/sbin/morrow-warden-waf
install -o root -g root -m 0755 "${RELEASE_DIR}/morrow-warden-uninstall" /usr/local/sbin/morrow-warden-uninstall

CERT_VALID=false
if [[ -f /etc/morrow-warden/tls.key && -f /etc/morrow-warden/tls.crt ]] && openssl x509 -in /etc/morrow-warden/tls.crt -checkip "$SERVER_IP" -noout >/dev/null 2>&1; then
  CERT_VALID=true
fi
if [[ "$CERT_VALID" != true ]]; then
  openssl req -x509 -nodes -newkey rsa:3072 -days 825 \
    -keyout /etc/morrow-warden/tls.key -out /etc/morrow-warden/tls.crt \
    -subj "/CN=${SERVER_IP}" -addext "subjectAltName=IP:${SERVER_IP}" >/dev/null 2>&1
fi
chmod 0600 /etc/morrow-warden/tls.key
chmod 0644 /etc/morrow-warden/tls.crt

cat > /etc/nginx/sites-available/morrow-warden.conf <<EOF
limit_req_zone \$binary_remote_addr zone=morrow_warden_login:10m rate=5r/m;

server {
    listen ${HTTPS_PORT} ssl;
    listen [::]:${HTTPS_PORT} ssl;
    server_name _;

    ssl_certificate /etc/morrow-warden/tls.crt;
    ssl_certificate_key /etc/morrow-warden/tls.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 1m;
    limit_req_status 429;

    location = /api/auth/login {
        limit_req zone=morrow_warden_login burst=4 nodelay;
        proxy_pass http://127.0.0.1:3090;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 30s;
    }

    location / {
        proxy_pass http://127.0.0.1:3090;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 30s;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/morrow-warden.conf /etc/nginx/sites-enabled/morrow-warden.conf
if /usr/local/sbin/morrow-warden-waf prepare; then
  if ! grep -q '^[[:space:]]*modsecurity off;' /etc/nginx/sites-available/morrow-warden.conf; then
    sed -i '/^[[:space:]]*server_name _;/a\    modsecurity off;' /etc/nginx/sites-available/morrow-warden.conf
  fi
else
  echo "Warning: WAF components could not be prepared. Morrow Warden will remain available and Web security will show the setup state." >&2
fi
nginx -t

install -d -o root -g root -m 0700 /var/backups/morrow-warden-web-blacklist
systemctl daemon-reload
systemctl enable morrow-warden-control-plane.service morrow-warden-web.service morrow-warden-agent.service morrow-warden-waf-helper.service >/dev/null
systemctl restart morrow-warden-control-plane.service
systemctl restart morrow-warden-web.service
systemctl restart morrow-warden-waf-helper.service
systemctl restart morrow-warden-agent.service
systemctl reload nginx

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  ufw allow "${HTTPS_PORT}/tcp" comment 'Morrow Warden' >/dev/null
fi

for service in morrow-warden-control-plane morrow-warden-web morrow-warden-agent morrow-warden-waf-helper; do
  systemctl is-active --quiet "$service" || { journalctl -u "$service" -n 40 --no-pager >&2; exit 1; }
done

cat <<EOF

Morrow Warden Standalone is ready.
URL: https://${SERVER_IP}:${HTTPS_PORT}
Username: ${ADMIN_USERNAME}
EOF
if [[ -n "$ADMIN_PASSWORD" ]]; then
  echo "Password: ${ADMIN_PASSWORD}"
  echo "Save this password now. It will not be shown again."
else
  echo "Existing admin password was preserved."
fi
echo "The browser will show a certificate warning because this installation uses a self-signed IP certificate."
ACTUAL_APPLY="$(python3 - "$AGENT_CONFIG" <<'PY'
import json, sys
print("apply" if json.load(open(sys.argv[1])).get("applyEnabled") else "observe-only")
PY
)"
echo "Firewall mode: ${ACTUAL_APPLY}"
echo "Reset password later: sudo morrow-warden-reset-password"
