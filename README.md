# Morrow Warden

Morrow Warden is a lightweight server security dashboard. Its default standalone mode installs the dashboard, local Go control plane and agent on one Ubuntu server. The agent reports host posture and executes narrowly scoped nftables actions with explicit expiry or permanent IP blocking.

## Standalone 0.9.0

- Agent enrollment with a deployment token.
- Heartbeats with load, memory, disk, uptime, listening ports and failed systemd services.
- Persistent threat intelligence combining SSH, WAF and WordPress/Nginx signals by source IP.
- Optional Auto Defense with escalating 15-minute to 30-day bans and a repeat-offender blacklist.
- Firewall IP blocks synchronized to Nginx with trusted Cloudflare real-IP restoration, so proxied web requests are denied too.
- Concrete suspicious-process details for executables running from `/tmp`, shared memory or deleted paths.
- Active managed nftables rules with expiry and one-click unblock.
- Host hardening checks for SSH, firewall, disk capacity, reboot state and failed services.
- Dedicated PHP and Next.js security view with active runtime inventory, lifecycle status and PHP-FPM configuration findings.
- Next.js advisory baselines and PHP branch support warnings are evaluated locally without sending telemetry to an external service.
- Automatic ModSecurity 3.0.17 and OWASP CRS 4.31.0 preparation during standalone installation.
- Dedicated `/waf` admin page for enablement, Detection/Blocking mode, per-site coverage, paranoia levels and anomaly thresholds.
- Compatibility tuning for trusted IP/CIDR values, global rule IDs and domain/path/target-specific exclusions without editing CRS source rules.
- Dedicated PHP2Shell controls for known scanner signatures, the upload-progress trigger and PHP response signals.
- Dashboard-driven OWASP CRS update checks and same-major upgrades with official-source pinning, Nginx validation, backup and automatic rollback.
- Web-server site inventory for Nginx, Apache and Caddy, with managed Nginx Observe/Enforce traffic limits, safe anonymous FastCGI cache, per-site cache clearing and rollback.
- OWASP event log with domain, request path, source IP, matched rule IDs and Blocked/Detected outcome.
- Self-contained Morrow Warden block page with incident ID, website and timestamp for CRS-denied requests.
- One-command installation builds a compatible Nginx connector when needed, prepares ModSecurity/CRS and enables the default PHP-only Blocking policy at PL1 with anomaly threshold 5.
- A narrow root helper applies WAF changes through a Unix socket and validates Nginx before reload.
- Observe-only mode by default.
- Managed IPv4 and temporary TCP-port blocks through a dedicated `inet morrow_warden` nftables table.
- Managed nftables expiry from 60 seconds to 30 days, plus explicit permanent IP blocks.
- SSH port 22 protected in the API and agent.
- Durable JSON audit store with atomic writes, fsync and automatic backup recovery.
- Responsive dashboard with an admin login, signed 12-hour session and per-IP login throttling.
- Same-origin API proxy keeps the internal admin token out of the browser.
- One-command standalone Ubuntu installer with SHA-256 verification, self-signed IP TLS and hardened systemd services.
- Separate agent installer remains available for an optional multi-server control plane.

## Local development

Requirements: Go 1.27+, Node.js 24+ and npm.

```powershell
# terminal 1
./scripts/dev.ps1

# terminal 2
./scripts/dev-agent.ps1

# terminal 3
cd web
Copy-Item ../deploy/web.env.example .env.local
npm install
npm run dev
```

Use these local values in `web/.env.local`:

```dotenv
WARDEN_API_URL=http://127.0.0.1:9080
WARDEN_ADMIN_TOKEN=dev-admin-token-change-me
```

Open `http://localhost:3000`.


## Standalone installation by IP

Standalone mode exposes only the HTTPS dashboard through Nginx. The dashboard, control plane and agent communicate over localhost. After a GitHub release is published, install it with:

```bash
curl -fsSL https://raw.githubusercontent.com/huytech/morrow-warden/main/installer/install-standalone.sh \
  | sudo bash -s -- --ip 203.0.113.10
```

Before a GitHub release exists, copy the local archive, its `.sha256` file and `installer/install-standalone.sh` to the server, then run:

```bash
sudo bash install-standalone.sh \
  --archive ./morrow-warden-standalone_0.9.0_linux_amd64.tar.gz \
  --ip 203.0.113.10
```

Add `--apply` only after confirming that SSH and the dashboard are reachable. Without it, the agent reports data and dry-runs queued actions. The installer protects ports 22 and 8443, ships an isolated Node.js runtime under `/opt/morrow-warden`, generates a random admin password, and prints it once. Open `https://203.0.113.10:8443` and accept the first-visit warning for the self-signed IP certificate.

Useful maintenance commands:

```bash
sudo morrow-warden-reset-password
sudo morrow-warden-backup
sudo morrow-warden-waf status
sudo morrow-warden-waf rollback
sudo morrow-warden-uninstall
sudo morrow-warden-uninstall --purge
```

The normal uninstall preserves configuration and audit data. `--purge` removes them.

## Optional remote agent installation

After publishing a GitHub release, the dashboard can generate:

```bash
curl -fsSL https://raw.githubusercontent.com/huytech/morrow-warden/main/installer/install.sh \
  | sudo bash -s -- --server https://warden.example.com --token ONE_TIME_TOKEN
```

Add `--apply` only after observing a server and confirming its management path. Without it, firewall actions are validated and audited but never applied.

## Safety model

Morrow Warden does not replace nftables. It owns one isolated table and accepts only validated IPv4 addresses or TCP ports. IP block entries may be temporary or permanent, port 22 and the current operator IP are protected, and the agent runs with `CAP_NET_ADMIN` rather than unrestricted root.

The durable JSON store is designed for one standalone server or a small private fleet. PostgreSQL remains the planned backend for larger centralized deployments. PostgreSQL, signed single-use enrollment tokens, RBAC and policy approvals are the next production milestones.
