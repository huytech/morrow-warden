"use client";

import {
  Activity, Ban, Bell, CheckCircle2, ChevronRight, CircleAlert, Clock3,
  Cpu, Database, Gauge, HardDrive, ListFilter, LockKeyhole, Menu, Network,
  RefreshCw, Search, Server, Settings, Shield, ShieldAlert, ShieldCheck, Plus, Copy,
  TerminalSquare, Wifi, X, LogOut,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

type Port = { protocol: string; address: string; port: number; process?: string };
type Agent = {
  id: string; name: string; hostname: string; os: string; kernel: string; arch: string;
  version: string; firewallBackend: string; applyEnabled: boolean; cpuCount: number;
  load1: number; memoryUsedPct: number; uptimeSeconds: number; failedSsh24h: number;
  suspiciousCount: number; openPorts: Port[]; lastSeen: string; firstSeen: string; status: string;
};
type Overview = { totalAgents: number; onlineAgents: number; openPorts: number; failedSsh24h: number; suspiciousSignals: number; averageMemory: number };
type EventItem = { id: string; agentId?: string; severity: string; type: string; message: string; metadata?: Record<string, unknown>; createdAt: string };
type View = "overview" | "agents" | "events";

const emptyOverview: Overview = { totalAgents: 0, onlineAgents: 0, openPorts: 0, failedSsh24h: 0, suspiciousSignals: 0, averageMemory: 0 };

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/api/warden/${path}`, { ...init, headers: { "Content-Type": "application/json", ...(init?.headers || {}) }, cache: "no-store" });
  const payload = await response.json().catch(() => ({}));
  if (response.status === 401) { window.location.assign("/login"); throw new Error("Session expired"); }
  if (!response.ok) throw new Error(payload.error || `Request failed with ${response.status}`);
  return payload as T;
}

function ago(value: string) {
  const seconds = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 1000));
  if (seconds < 10) return "just now";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function duration(seconds: number) {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  return days ? `${days}d ${hours}h` : `${hours}h`;
}

function severityIcon(severity: string) {
  if (severity === "critical") return <ShieldAlert />;
  if (severity === "warning") return <CircleAlert />;
  return <CheckCircle2 />;
}

export function Dashboard({ standalone, username }: { standalone: boolean; username: string }) {
  const [overview, setOverview] = useState(emptyOverview);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [view, setView] = useState<View>("overview");
  const [selected, setSelected] = useState<Agent | null>(null);
  const [actionOpen, setActionOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [mobileNav, setMobileNav] = useState(false);
  const [query, setQuery] = useState("");
  const [installOpen, setInstallOpen] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const [nextOverview, nextAgents, nextEvents] = await Promise.all([
        api<Overview>("overview"), api<Agent[]>("agents"), api<EventItem[]>("events?limit=40"),
      ]);
      setOverview(nextOverview); setAgents(nextAgents); setEvents(nextEvents); setError("");
      setSelected(current => current ? nextAgents.find(agent => agent.id === current.id) || null : current);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Dashboard is unavailable");
    } finally { setLoading(false); }
  }, []);

  useEffect(() => { void refresh(); const timer = setInterval(() => void refresh(), 5000); return () => clearInterval(timer); }, [refresh]);
  useEffect(() => { if (!notice) return; const timer = setTimeout(() => setNotice(""), 3500); return () => clearTimeout(timer); }, [notice]);

  const visibleAgents = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return needle ? agents.filter(agent => `${agent.name} ${agent.hostname} ${agent.os}`.toLowerCase().includes(needle)) : agents;
  }, [agents, query]);

  async function submitAction(input: { type: string; target: string; ttlSeconds: number }) {
    if (!selected || busy) return;
    setBusy(true);
    try {
      await api(`agents/${selected.id}/actions`, { method: "POST", body: JSON.stringify(input) });
      setActionOpen(false); setNotice(selected.applyEnabled ? "Firewall action queued" : "Dry-run action queued for observe-only agent");
      await refresh();
    } catch (reason) { setNotice(reason instanceof Error ? reason.message : "Could not queue action"); }
    finally { setBusy(false); }
  }

  const nav = [
    { id: "overview" as const, label: "Overview", icon: Gauge },
    { id: "agents" as const, label: standalone ? "This server" : "Servers", icon: Server },
    { id: "events" as const, label: "Activity", icon: Activity },
  ];

  async function signOut() {
    await fetch("/api/auth/logout", { method: "POST" });
    window.location.assign("/login");
  }

  return <div className="app-shell">
    <aside className={`sidebar ${mobileNav ? "open" : ""}`}>
      <div className="brand"><span className="brand-mark"><Shield /></span><span><b>Morrow</b> Warden</span></div>
      <nav>
        <p>Workspace</p>
        {nav.map(item => <button key={item.id} className={view === item.id ? "active" : ""} onClick={() => { setView(item.id); setMobileNav(false); }}>
          <item.icon /><span>{item.label}</span>{item.id === "events" && events.length > 0 ? <small>{Math.min(events.length, 99)}</small> : null}
        </button>)}
        <p>System</p>
        <button className="disabled" disabled><ListFilter /><span>Policies</span><em>Next</em></button>
        <button className="disabled" disabled><Settings /><span>Settings</span><em>Next</em></button>
      </nav>
      <div className="sidebar-health"><span><ShieldCheck /></span><div><b>Control plane</b><p>{error ? "Needs attention" : "All systems operational"}</p></div></div>
      <button className="profile" onClick={() => void signOut()} title="Sign out"><span>{username.slice(0, 2).toUpperCase()}</span><div><b>{username}</b><p>Administrator</p></div><LogOut /></button>
    </aside>

    {mobileNav ? <button className="nav-backdrop" aria-label="Close navigation" onClick={() => setMobileNav(false)} /> : null}

    <main>
      <header className="topbar">
        <button className="mobile-menu icon-button" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu /></button>
        <div><p>Security operations</p><h1>{view === "overview" ? (standalone ? "Server overview" : "Fleet overview") : view === "agents" ? (standalone ? "This server" : "Managed servers") : "Activity log"}</h1></div>
        <div className="top-actions">{!standalone ? <><button className="add-button" onClick={() => setInstallOpen(true)}><Plus />Add server</button><button className="icon-button" aria-label="Notifications"><Bell /></button></> : null}<button className="refresh-button" onClick={() => void refresh()} disabled={loading}><RefreshCw className={loading ? "spin" : ""} />Refresh</button></div>
      </header>

      <div className="content">
        {error ? <div className="error-banner"><CircleAlert /><div><b>Control plane unavailable</b><p>{error}</p></div><button onClick={() => void refresh()}>Retry</button></div> : null}
        {view === "overview" ? <>
          <section className="metric-grid">
            <Metric icon={<Server />} label={standalone ? "Server status" : "Online servers"} value={standalone ? (overview.onlineAgents ? "Online" : "Offline") : `${overview.onlineAgents}/${overview.totalAgents}`} detail="Reporting within 45 seconds" tone={standalone && !overview.onlineAgents ? "red" : "green"} />
            <Metric icon={<LockKeyhole />} label="Failed SSH · 24h" value={overview.failedSsh24h.toLocaleString()} detail={standalone ? "On this server" : "Across the managed fleet"} tone="amber" />
            <Metric icon={<Network />} label="Listening ports" value={overview.openPorts.toLocaleString()} detail="Unique listeners reported" tone="blue" />
            <Metric icon={<ShieldAlert />} label="Suspicious signals" value={overview.suspiciousSignals.toLocaleString()} detail="Deleted or temporary executables" tone={overview.suspiciousSignals ? "red" : "green"} />
          </section>

          <section className="overview-grid">
            <div className="panel fleet-panel">
              <div className="panel-heading"><div><p>{standalone ? "Local agent" : "Live inventory"}</p><h2>Server health</h2></div><button onClick={() => setView("agents")}>{standalone ? "Details" : "View all"} <ChevronRight /></button></div>
              <AgentTable agents={agents.slice(0, 6)} onSelect={setSelected} />
            </div>
            <div className="panel activity-panel">
              <div className="panel-heading"><div><p>Audit stream</p><h2>Recent activity</h2></div><span className="live-label"><i />Live</span></div>
              <EventList events={events.slice(0, 8)} agents={agents} />
            </div>
          </section>

          <section className="panel exposure-panel">
            <div className="panel-heading"><div><p>{standalone ? "System posture" : "Fleet posture"}</p><h2>Resource and exposure summary</h2></div><span>Average memory {overview.averageMemory.toFixed(0)}%</span></div>
            <div className="exposure-grid">
              {agents.slice(0, 5).map(agent => <button key={agent.id} onClick={() => setSelected(agent)}>
                <div className="server-line"><span className={`status-dot ${agent.status}`} /><b>{agent.name}</b><small>{agent.firewallBackend}</small></div>
                <div className="bar"><span style={{ width: `${Math.min(100, agent.memoryUsedPct)}%` }} /></div>
                <div className="server-stats"><span><Cpu />{agent.load1.toFixed(2)} load</span><span><HardDrive />{agent.memoryUsedPct.toFixed(0)}% memory</span><span><Wifi />{agent.openPorts.length} ports</span></div>
              </button>)}
              {!agents.length ? <Empty title="No agents enrolled" text="Install the Morrow Warden agent on a server to see its posture here." /> : null}
            </div>
          </section>
        </> : null}

        {view === "agents" ? <section className="panel full-panel">
          <div className="panel-heading agents-heading"><div><p>{standalone ? "Local system" : "Inventory"}</p><h2>{standalone ? "Server details" : "Managed servers"}</h2></div><label className="search"><Search /><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search servers" /></label></div>
          <AgentTable agents={visibleAgents} onSelect={setSelected} />
        </section> : null}

        {view === "events" ? <section className="panel full-panel">
          <div className="panel-heading"><div><p>Immutable audit trail</p><h2>Security and control activity</h2></div><span>{events.length} recent events</span></div>
          <EventList events={events} agents={agents} />
        </section> : null}
      </div>
    </main>

    {selected ? <AgentDrawer agent={selected} onClose={() => setSelected(null)} onAction={() => setActionOpen(true)} /> : null}
    {selected && actionOpen ? <ActionDialog agent={selected} busy={busy} onClose={() => setActionOpen(false)} onSubmit={submitAction} /> : null}
    {installOpen ? <InstallDialog onClose={() => setInstallOpen(false)} /> : null}
    {notice ? <div className="toast"><CheckCircle2 />{notice}</div> : null}
  </div>;
}

function Metric({ icon, label, value, detail, tone }: { icon: React.ReactNode; label: string; value: string; detail: string; tone: string }) {
  return <div className="metric"><span className={`metric-icon ${tone}`}>{icon}</span><div><p>{label}</p><strong>{value}</strong><small>{detail}</small></div></div>;
}

function AgentTable({ agents, onSelect }: { agents: Agent[]; onSelect: (agent: Agent) => void }) {
  if (!agents.length) return <Empty title="No servers found" text="The fleet will appear here as agents enroll and send heartbeats." />;
  return <div className="table-wrap"><table><thead><tr><th>Server</th><th>Status</th><th>Firewall</th><th>Memory</th><th>SSH failures</th><th>Last seen</th><th /></tr></thead><tbody>
    {agents.map(agent => <tr key={agent.id} onClick={() => onSelect(agent)}><td><div className="server-cell"><span><Server /></span><div><b>{agent.name}</b><small>{agent.hostname} · {agent.os}/{agent.arch}</small></div></div></td><td><span className={`status-pill ${agent.status}`}><i />{agent.status}</span></td><td><span className="backend">{agent.firewallBackend || "unknown"}</span></td><td><div className="memory-cell"><span>{agent.memoryUsedPct.toFixed(0)}%</span><div><i style={{ width: `${Math.min(100, agent.memoryUsedPct)}%` }} /></div></div></td><td>{agent.failedSsh24h.toLocaleString()}</td><td>{ago(agent.lastSeen)}</td><td><ChevronRight /></td></tr>)}
  </tbody></table></div>;
}

function EventList({ events, agents }: { events: EventItem[]; agents: Agent[] }) {
  if (!events.length) return <Empty title="No activity yet" text="Enrollment, policy and firewall events will be recorded here." />;
  return <div className="event-list">{events.map(event => <div className={`event ${event.severity}`} key={event.id}><span>{severityIcon(event.severity)}</span><div><b>{event.message}</b><p>{agents.find(agent => agent.id === event.agentId)?.name || "Control plane"} · {ago(event.createdAt)}</p></div></div>)}</div>;
}

function AgentDrawer({ agent, onClose, onAction }: { agent: Agent; onClose: () => void; onAction: () => void }) {
  return <><button className="drawer-backdrop" aria-label="Close server details" onClick={onClose} /><aside className="drawer">
    <header><div><p>Server details</p><h2>{agent.name}</h2></div><button className="icon-button" onClick={onClose} aria-label="Close"><X /></button></header>
    <div className={`mode-banner ${agent.applyEnabled ? "apply" : "observe"}`}><Shield /><div><b>{agent.applyEnabled ? "Apply mode enabled" : "Observe-only mode"}</b><p>{agent.applyEnabled ? "Approved temporary firewall actions can be applied." : "Actions are audited but no firewall changes are made."}</p></div></div>
    <section className="detail-grid"><div><span>Hostname</span><b>{agent.hostname}</b></div><div><span>Operating system</span><b>{agent.os} · {agent.kernel || agent.arch}</b></div><div><span>Agent version</span><b>v{agent.version || "unknown"}</b></div><div><span>Uptime</span><b>{duration(agent.uptimeSeconds)}</b></div><div><span>Memory</span><b>{agent.memoryUsedPct.toFixed(1)}%</b></div><div><span>Load average</span><b>{agent.load1.toFixed(2)}</b></div></section>
    <section className="ports"><div className="section-line"><h3>Listening ports</h3><span>{agent.openPorts.length}</span></div>{agent.openPorts.slice(0, 12).map(port => <div key={`${port.protocol}-${port.port}`}><span>{port.protocol.toUpperCase()}</span><b>{port.port}</b><p>{port.address || "all interfaces"}</p></div>)}{!agent.openPorts.length ? <p className="muted">No listeners reported.</p> : null}</section>
    <footer><button className="secondary" onClick={onClose}>Close</button><button className="primary" onClick={onAction}><Ban />Firewall action</button></footer>
  </aside></>;
}

function ActionDialog({ agent, busy, onClose, onSubmit }: { agent: Agent; busy: boolean; onClose: () => void; onSubmit: (input: { type: string; target: string; ttlSeconds: number }) => void }) {
  const [resource, setResource] = useState<"ip" | "port">("ip");
  const [operation, setOperation] = useState<"block" | "unblock">("block");
  const [target, setTarget] = useState("");
  const [ttl, setTTL] = useState(3600);
  const invalidPort = resource === "port" && target === "22";
  const type = `${operation}_${resource}`;
  return <div className="modal-layer" role="presentation"><div className="modal" role="dialog" aria-modal="true" aria-labelledby="action-title">
    <header><div><p>Temporary managed rule</p><h2 id="action-title">Firewall action</h2></div><button className="icon-button" onClick={onClose} aria-label="Close"><X /></button></header>
    {!agent.applyEnabled ? <div className="dry-run-note"><CircleAlert /><span>This server is observe-only. The action will be validated and audited without changing nftables.</span></div> : null}
    <label>Resource</label><div className="segmented"><button className={resource === "ip" ? "active" : ""} onClick={() => { setResource("ip"); setTarget(""); }}><Network />IP address</button><button className={resource === "port" ? "active" : ""} onClick={() => { setResource("port"); setTarget(""); }}><TerminalSquare />TCP port</button></div>
    <label>Operation</label><div className="segmented"><button className={operation === "block" ? "active" : ""} onClick={() => setOperation("block")}><Ban />Block</button><button className={operation === "unblock" ? "active" : ""} onClick={() => setOperation("unblock")}><ShieldCheck />Unblock</button></div>
    <label htmlFor="target">{resource === "ip" ? "IPv4 address" : "Port number"}</label><input id="target" value={target} onChange={event => setTarget(event.target.value.trim())} placeholder={resource === "ip" ? "203.0.113.10" : "8080"} inputMode={resource === "port" ? "numeric" : "text"} />
    {invalidPort ? <p className="field-error">SSH port 22 is protected and cannot be blocked.</p> : null}
    <label htmlFor="ttl">Automatic expiry</label><select id="ttl" value={ttl} onChange={event => setTTL(Number(event.target.value))} disabled={operation === "unblock"}><option value={300}>5 minutes</option><option value={900}>15 minutes</option><option value={3600}>1 hour</option><option value={21600}>6 hours</option><option value={86400}>24 hours</option></select>
    <div className="safety-note"><Clock3 /><p><b>No permanent lockout.</b> Block rules expire automatically. Port 22 remains protected by the agent.</p></div>
    <footer><button className="secondary" onClick={onClose}>Cancel</button><button className="primary danger" disabled={busy || !target || invalidPort} onClick={() => onSubmit({ type, target, ttlSeconds: operation === "unblock" ? 60 : ttl })}>{busy ? "Queuing…" : agent.applyEnabled ? "Queue action" : "Queue dry run"}</button></footer>
  </div></div>;
}

function InstallDialog({ onClose }: { onClose: () => void }) {
  const [command, setCommand] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    void api<{ command: string }>("install-command").then(result => setCommand(result.command)).catch(reason => setError(reason instanceof Error ? reason.message : "Could not create install command"));
  }, []);
  async function copyCommand() {
    if (!command) return;
    await navigator.clipboard.writeText(command); setCopied(true); setTimeout(() => setCopied(false), 1800);
  }
  return <div className="modal-layer" role="presentation"><div className="modal install-modal" role="dialog" aria-modal="true" aria-labelledby="install-title">
    <header><div><p>Enroll an Ubuntu server</p><h2 id="install-title">Install Morrow Warden</h2></div><button className="icon-button" onClick={onClose} aria-label="Close"><X /></button></header>
    <div className="install-body"><div className="install-steps"><span>1</span><p><b>Open a root shell</b> on the target Ubuntu server.</p><span>2</span><p><b>Run the generated command.</b> The release checksum is verified before installation.</p><span>3</span><p><b>Wait for enrollment.</b> New agents start in observe-only mode.</p></div>
      {error ? <div className="dry-run-note"><CircleAlert /><span>{error}</span></div> : <div className="command-box"><code>{command || "Generating secure install command…"}</code><button onClick={() => void copyCommand()} disabled={!command} aria-label="Copy install command"><Copy />{copied ? "Copied" : "Copy"}</button></div>}
      <div className="safety-note"><ShieldCheck /><p><b>Safe default.</b> The installer does not enable firewall writes. Add <code>--apply</code> only after the server is visible and its management route is confirmed.</p></div>
    </div>
    <footer><button className="secondary" onClick={onClose}>Close</button></footer>
  </div></div>;
}

function Empty({ title, text }: { title: string; text: string }) { return <div className="empty"><span><Database /></span><b>{title}</b><p>{text}</p></div>; }
