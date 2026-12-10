#!/usr/bin/env bash
set -Eeuo pipefail

REPOSITORY="${WARDEN_REPOSITORY:-huytech/morrow-warden}"
VERSION="${WARDEN_VERSION:-0.9.0}"
SERVER=""
TOKEN=""
NAME="$(hostname -f 2>/dev/null || hostname)"
APPLY=false

usage() {
  printf '%s\n' "Usage: install.sh --server https://warden.example.com --token TOKEN [--name NAME] [--version VERSION] [--apply]"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --name) NAME="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --apply) APPLY=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Run this installer as root." >&2; exit 1; }
[[ "$SERVER" =~ ^https?://[A-Za-z0-9._:/-]+$ ]] || { echo "--server must be a simple HTTP(S) origin URL." >&2; exit 1; }
[[ "$TOKEN" =~ ^[A-Za-z0-9._-]{16,256}$ ]] || { echo "--token is missing or invalid." >&2; exit 1; }
[[ "$NAME" =~ ^[A-Za-z0-9._[:space:]-]{1,80}$ ]] || { echo "--name contains unsupported characters." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required." >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required." >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "sha256sum is required." >&2; exit 1; }

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

ASSET="morrow-warden-agent_${VERSION}_linux_${ARCH}.tar.gz"
BASE="https://github.com/${REPOSITORY}/releases/download/v${VERSION}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Downloading Morrow Warden agent v${VERSION}..."
curl -fsSL --retry 3 "${BASE}/${ASSET}" -o "${TMP}/${ASSET}"
curl -fsSL --retry 3 "${BASE}/${ASSET}.sha256" -o "${TMP}/${ASSET}.sha256"
(cd "$TMP" && sha256sum -c "${ASSET}.sha256")
tar -xzf "${TMP}/${ASSET}" -C "$TMP"
[[ -x "${TMP}/morrow-warden-agent" ]] || { echo "Release archive is missing the agent binary." >&2; exit 1; }

if ! command -v nft >/dev/null; then
  echo "Installing nftables..."
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables ca-certificates
fi

id morrow-warden >/dev/null 2>&1 || useradd --system --home /var/lib/morrow-warden --shell /usr/sbin/nologin morrow-warden
usermod -a -G systemd-journal,adm,www-data morrow-warden 2>/dev/null || true
install -o root -g root -m 0755 "${TMP}/morrow-warden-agent" /usr/local/bin/morrow-warden-agent
install -d -o morrow-warden -g morrow-warden -m 0750 /etc/morrow-warden /var/lib/morrow-warden

cat > /etc/morrow-warden/agent.json <<EOF
{
  "serverUrl": "${SERVER%/}",
  "enrollmentToken": "${TOKEN}",
  "name": "${NAME}",
  "applyEnabled": ${APPLY},
  "interval": "15s",
  "protectedPorts": [22]
}
EOF
chown morrow-warden:morrow-warden /etc/morrow-warden/agent.json
chmod 0600 /etc/morrow-warden/agent.json

cat > /etc/systemd/system/morrow-warden-agent.service <<'EOF'
[Unit]
Description=Morrow Warden security agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=morrow-warden
Group=morrow-warden
ExecStart=/usr/local/bin/morrow-warden-agent --config /etc/morrow-warden/agent.json
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/etc/morrow-warden /var/lib/morrow-warden
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
LockPersonality=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now morrow-warden-agent.service
sleep 2
systemctl is-active --quiet morrow-warden-agent.service || {
  journalctl -u morrow-warden-agent.service -n 30 --no-pager >&2
  exit 1
}

echo "Morrow Warden agent is installed."
echo "Mode: $([[ "$APPLY" == true ]] && echo apply || echo observe-only)"
