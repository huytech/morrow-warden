# Morrow Warden

Morrow Warden is a lightweight server security control plane. A Go agent reports host posture and executes narrowly scoped, temporary nftables actions. A Next.js dashboard provides fleet visibility, audit events and guarded controls.

## Current MVP

- Agent enrollment with a deployment token.
- Heartbeats with load, memory, uptime, SSH failures, listeners and suspicious executable signals.
- Observe-only mode by default.
- Temporary IPv4 and TCP-port blocks through a dedicated `inet morrow_warden` nftables table.
- Automatic nftables expiry from 60 seconds to 24 hours.
- SSH port 22 protected in the API and agent.
- JSON audit store with atomic writes.
- Responsive dashboard and same-origin API proxy.
- One-command Ubuntu agent installer with SHA-256 verification and systemd sandboxing.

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

## Ubuntu agent installation

After publishing a GitHub release, the dashboard can generate:

```bash
curl -fsSL https://raw.githubusercontent.com/huytech/morrow-warden/main/installer/install.sh \
  | sudo bash -s -- --server https://warden.example.com --token ONE_TIME_TOKEN
```

Add `--apply` only after observing a server and confirming its management path. Without it, firewall actions are validated and audited but never applied.

## Safety model

Morrow Warden does not replace nftables. It owns one isolated table and accepts only validated IPv4 addresses or TCP ports. Block entries have mandatory expiry, port 22 is protected, and the agent runs with `CAP_NET_ADMIN` rather than unrestricted root.

The MVP JSON store is suitable for a small private fleet. PostgreSQL, signed single-use enrollment tokens, RBAC and policy approvals are the next production milestones.
