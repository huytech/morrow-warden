# Architecture

## Standalone topology

The default deployment runs Nginx on HTTPS port 8443, the Next.js dashboard on `127.0.0.1:3090`, the Go control plane on `127.0.0.1:9080`, and one local agent. Only Nginx is reachable from the network. A signed HttpOnly session protects the dashboard and its same-origin API proxy. The agent enrolls and polls entirely over localhost. Fast resource and socket telemetry is refreshed every heartbeat; heavier SSH journal, nftables, systemd and hardening inspection is cached for one minute to limit server load.

The installer generates a self-signed certificate with the selected IPv4 address as a subject alternative name. Browsers still require a one-time trust exception because no public certificate authority signs the certificate. Ports 22 and 8443 are protected in both configuration and the firewall agent.


## Trust boundaries

The control plane stores fleet state and queues validated actions. Agents authenticate with individual bearer tokens. The dashboard never receives the admin token directly; its Next.js route handler proxies authenticated requests to the Go API.

The root-scoped WAF helper listens only on a group-owned Unix socket and accepts a validated WAF configuration schema. It can update Morrow-managed ModSecurity files, run `nginx -t` and reload Nginx; the dashboard and agent do not receive arbitrary root command execution.

The Linux agent defaults to observe-only mode. Apply mode gives the systemd service `CAP_NET_ADMIN` and allows it to manage only the `inet morrow_warden` nftables table. It does not rewrite UFW, distribution rules or another product's chains.

## Data flow

1. An installer enrolls an agent with the deployment token.
2. The control plane returns a unique agent ID and bearer token.
3. The agent stores the credential in `/etc/morrow-warden/agent.json` and sends a heartbeat every 15 seconds.
4. Operators queue validated actions through the dashboard.
5. The agent polls one action, applies or dry-runs it, then reports the result.
6. The agent reports ranked SSH sources, managed firewall rules, suspicious processes, system checks and failed services.
6. The control plane appends enrollment, queue and result events to the audit stream.

## Firewall safety

- Only IPv4 addresses and TCP ports are accepted.
- Port 22 is protected in both API and agent layers.
- Block rules require an expiry between 60 seconds and 24 hours.
- Rules live in an isolated nftables table and use native set timeouts.
- Observe-only is the default installer mode.
- A failed or disconnected agent cannot receive new actions; stale running actions are leased again after two minutes.

## Production roadmap

- PostgreSQL persistence and schema migrations.
- Single-use, expiring enrollment tokens.
- User authentication, RBAC and two-person approval for high-risk actions.
- Signed agent updates and Cosign release verification.
- CrowdSec decisions and log ingestion connectors.
- Policy snapshots, drift detection and tested rollback workflows.
