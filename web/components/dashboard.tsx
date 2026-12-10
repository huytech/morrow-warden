"use client";

import {
  Activity, Ban, Bell, CheckCircle2, ChevronRight, CircleAlert, CircleCheck,
  CircleX, Clock3, Code2, Copy, Cpu, Database, Flame, Gauge, HardDrive, LockKeyhole,
  LogOut, Menu, Network, Plus, RefreshCw, Search, Server, Shield, ShieldAlert,
  ShieldCheck, TerminalSquare, TriangleAlert, Wifi, Wrench, X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

type Port = { protocol: string; address: string; port: number; process?: string };
type SSHSource = { ip: string; attempts: number };
type SuspiciousProcess = { pid: number; executable: string; reason: string };
type FirewallRule = { kind: "ip" | "port"; target: string; expiresIn?: string; permanent?: boolean };
type ThreatActor = { ip: string; attempts: number; recentAttempts: number; score: number; sources: string[]; categories: string[]; hosts?: string[]; firstSeen: string; lastSeen: string; lastPath?: string; blocked: boolean; blockExpiresIn?: string; permanent?: boolean; banCount: number; autoBlocked?: boolean; blacklisted?: boolean; lastBanAt?: string };
type AutoDefensePolicy = { enabled: boolean };
type SecurityCheck = { id: string; title: string; status: "pass" | "warn" | "fail"; detail: string };
type ServiceStatus = { name: string; state: string; description?: string };
type WebRuntime = { kind: string; version: string; status: "pass" | "warn" | "fail"; detail: string; service?: string; path?: string };
type WAFExclusion = { host: string; path?: string; ruleIds: number[]; target?: string };
type WAFEvent = { id: string; time: string; blocked: boolean; host: string; uri: string; clientIp: string; ruleIds: number[]; messages: string[] };
type WebSitePolicy = { host: string; server: "nginx" | "apache" | "caddy" | "other"; serverVersion?: string; serverActive: boolean; aliases?: string[]; php: boolean; supported: boolean; mode: "off" | "observe" | "enforce"; requestsPerSec: number; burst: number; connections: number; cache: "off" | "5m" | "15m" | "60m"; cacheMaxMb: number; exposeCacheHeader: boolean; updatedAt?: string };
type WAFStatus = { installed: boolean; engine?: string; crs?: string; enabled: boolean; mode?: "detection" | "blocking"; scope?: "all" | "php" | "selected"; sites?: string[]; availableSites?: string[]; paranoiaLevel?: number; inboundThreshold?: number; outboundThreshold?: number; requestBodyLimitMb?: number; responseInspection?: boolean; auditLogging?: boolean; trustedIps?: string[]; excludedRuleIds?: number[]; exclusions?: WAFExclusion[]; blockKnownScanner?: boolean; blockUploadProgress?: boolean; detectPhpLeaks?: boolean; php2shellDirectRules?: boolean; crsLatest?: string; crsUpdateAvailable?: boolean; crsLastChecked?: string; crsUpdateError?: string; updatedAt?: string };
type Agent = {
  id: string; name: string; hostname: string; os: string; kernel: string; arch: string;
  version: string; firewallBackend: string; applyEnabled: boolean; cpuCount: number;
  load1: number; memoryUsedPct: number; diskUsedPct: number; uptimeSeconds: number;
  failedSsh24h: number; suspiciousCount: number; rebootRequired: boolean;
  failedSshSources?: SSHSource[]; suspiciousProcesses?: SuspiciousProcess[];
  firewallRules?: FirewallRule[]; securityChecks?: SecurityCheck[];
  failedServices?: ServiceStatus[]; webRuntimes?: WebRuntime[]; webSecurityChecks?: SecurityCheck[]; waf?: WAFStatus; wafEvents?: WAFEvent[]; threatActors?: ThreatActor[]; autoDefense?: AutoDefensePolicy; webSites?: WebSitePolicy[]; openPorts: Port[]; lastSeen: string;
  firstSeen: string; status: string;
};
type Overview = { totalAgents: number; onlineAgents: number; openPorts: number; failedSsh24h: number; suspiciousSignals: number; averageMemory: number };
type EventItem = { id: string; agentId?: string; severity: string; type: string; message: string; metadata?: Record<string, unknown>; createdAt: string };
type ActionItem = { id: string; agentId: string; type: string; target: string; status: "queued" | "running" };
type DashboardSnapshot = { overview: Overview; agents: Agent[]; events: EventItem[]; actions: ActionItem[] };
export type View = "overview" | "agents" | "threats" | "firewall" | "waf" | "sites" | "web" | "system" | "events";
type ActionInput = { type: string; target: string; ttlSeconds: number };

const emptyOverview: Overview = { totalAgents: 0, onlineAgents: 0, openPorts: 0, failedSsh24h: 0, suspiciousSignals: 0, averageMemory: 0 };
const routes: Record<View, string> = { overview: "/", agents: "/servers", threats: "/threats", firewall: "/firewall", waf: "/waf", sites: "/websites", web: "/web-security", system: "/system", events: "/activity" };
const viewsByPath = Object.fromEntries(Object.entries(routes).map(([view, path]) => [path, view])) as Record<string, View>;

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

function formatExpiry(value: string) {
  return value.replace(/\d+(?:\.\d+)?ms$/, "").replace(/(\d+h)(?=\d)/g, "$1 ").replace(/(\d+m)(?=\d)/g, "$1 ").trim();
}

function severityIcon(severity: string) {
  if (severity === "critical") return <ShieldAlert />;
  if (severity === "warning") return <CircleAlert />;
  return <CheckCircle2 />;
}

function checkIcon(status: SecurityCheck["status"]) {
  if (status === "fail") return <CircleX />;
  if (status === "warn") return <TriangleAlert />;
  return <CircleCheck />;
}

export function Dashboard({ standalone, username, initialView }: { standalone: boolean; username: string; initialView: View }) {
  const [overview, setOverview] = useState(emptyOverview);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [actions, setActions] = useState<ActionItem[]>([]);
  const [view, setView] = useState<View>(initialView);
  const [selected, setSelected] = useState<Agent | null>(null);
  const [actionAgent, setActionAgent] = useState<Agent | null>(null);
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
      const snapshot = await api<DashboardSnapshot>("dashboard");
      setOverview(snapshot.overview); setAgents(snapshot.agents); setEvents(snapshot.events); setActions(snapshot.actions || []); setError("");
      setSelected(current => current ? snapshot.agents.find(agent => agent.id === current.id) || null : current);
      setActionAgent(current => current ? snapshot.agents.find(agent => agent.id === current.id) || null : current);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Dashboard is unavailable");
    } finally { setLoading(false); }
  }, []);

  useEffect(() => { setView(initialView); }, [initialView]);
  useEffect(() => {
    const restoreView = () => {
      const next = viewsByPath[window.location.pathname];
      if (next) setView(next);
      setMobileNav(false);
    };
    window.addEventListener("popstate", restoreView);
    return () => window.removeEventListener("popstate", restoreView);
  }, []);
  useEffect(() => { void refresh(); const timer = setInterval(() => void refresh(), 10000); return () => clearInterval(timer); }, [refresh]);
  useEffect(() => { if (!notice) return; const timer = setTimeout(() => setNotice(""), 3500); return () => clearTimeout(timer); }, [notice]);

  const visibleAgents = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return needle ? agents.filter(agent => `${agent.name} ${agent.hostname} ${agent.os}`.toLowerCase().includes(needle)) : agents;
  }, [agents, query]);
  const primary = agents[0];

  async function queueAction(agent: Agent, input: ActionInput) {
    if (busy) return;
    setBusy(true);
    try {
      const action = await api<ActionItem>(`agents/${agent.id}/actions`, { method: "POST", body: JSON.stringify(input) });
      setActions(current => [...current.filter(item => item.id !== action.id), action]);
      setActionOpen(false);
      setNotice(input.type === "configure_waf" ? "WAF configuration queued" : input.type === "check_crs_update" ? "CRS update check queued" : input.type === "upgrade_crs" ? "CRS upgrade queued" : input.type === "configure_nginx_site" ? "Nginx site policy queued" : input.type === "clear_nginx_site_cache" ? "Cache clear queued" : agent.applyEnabled ? "Firewall action queued" : "Dry run queued; apply mode is disabled");
      await refresh();
    } catch (reason) { setNotice(reason instanceof Error ? reason.message : "Could not queue action"); }
    finally { setBusy(false); }
  }

  async function configureAutoDefense(agent: Agent, enabled: boolean) {
    if (busy) return;
    setBusy(true);
    try {
      await api<AutoDefensePolicy>(`agents/${agent.id}/auto-defense`, { method: "POST", body: JSON.stringify({ enabled }) });
      setNotice(enabled ? "Auto Defense enabled" : "Auto Defense disabled");
      await refresh();
    } catch (reason) { setNotice(reason instanceof Error ? reason.message : "Could not update Auto Defense"); }
    finally { setBusy(false); }
  }

  function openAction(agent: Agent) {
    setActionAgent(agent); setActionOpen(true);
  }

  const nav = [
    { id: "overview" as const, label: "Overview", icon: Gauge },
    ...(!standalone ? [{ id: "agents" as const, label: "Servers", icon: Server }] : []),
    { id: "threats" as const, label: "Threats", icon: ShieldAlert, count: overview.failedSsh24h + overview.suspiciousSignals },
    { id: "firewall" as const, label: "Firewall", icon: Flame, count: primary?.firewallRules?.length || 0 },
    { id: "waf" as const, label: "Web WAF", icon: ShieldCheck },
    { id: "sites" as const, label: "Websites", icon: Network },
    { id: "web" as const, label: "Web security", icon: Code2, count: (primary?.webRuntimes?.filter(runtime => runtime.status !== "pass").length || 0) + (primary?.webSecurityChecks?.filter(check => check.status !== "pass").length || 0) },
    { id: "system" as const, label: "System", icon: Cpu },
    { id: "events" as const, label: "Activity", icon: Activity, count: events.length },
  ];

  function navigate(next: View) {
    setView(next);
    setMobileNav(false);
    if (window.location.pathname !== routes[next]) window.history.pushState({}, "", routes[next]);
  }

  async function signOut() {
    await fetch("/api/auth/logout", { method: "POST" });
    window.location.assign("/login");
  }

  const title: Record<View, string> = {
    overview: standalone ? "Server overview" : "Fleet overview",
    agents: standalone ? "This server" : "Managed servers",
    threats: "Threat intelligence",
    firewall: "Firewall controls",
    waf: "Web application firewall",
    sites: "Website traffic and cache",
    web: "PHP and Next.js security",
    system: "System posture",
    events: "Activity log",
  };

  return <div className="app-shell">
    <aside className={`sidebar ${mobileNav ? "open" : ""}`}>
      <div className="brand"><span className="brand-mark"><Shield /></span><span><b>Morrow</b> Warden</span></div>
      <nav>
        <p>Operations</p>
        {nav.map(item => <button key={item.id} className={view === item.id ? "active" : ""} onClick={() => navigate(item.id)}>
          <item.icon /><span>{item.label}</span>{item.count ? <small>{Math.min(item.count, 99)}</small> : null}
        </button>)}
      </nav>
      <div className="sidebar-health"><span><ShieldCheck /></span><div><b>Control plane</b><p>{error ? "Needs attention" : "All systems operational"}</p></div></div>
      <button className="profile" onClick={() => void signOut()} title="Sign out"><span>{username.slice(0, 2).toUpperCase()}</span><div><b>{username}</b><p>Administrator</p></div><LogOut /></button>
    </aside>

    {mobileNav ? <button className="nav-backdrop" aria-label="Close navigation" onClick={() => setMobileNav(false)} /> : null}

    <main>
      <header className="topbar">
        <button className="mobile-menu icon-button" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu /></button>
        <div><p>Security operations</p><h1>{title[view]}</h1></div>
        <div className="top-actions">{!standalone ? <><button className="add-button" onClick={() => setInstallOpen(true)}><Plus />Add server</button><button className="icon-button" aria-label="Notifications"><Bell /></button></> : null}<button className="refresh-button" onClick={() => void refresh()} disabled={loading}><RefreshCw className={loading ? "spin" : ""} />Refresh</button></div>
      </header>

      <div className="content">
        {error ? <div className="error-banner"><CircleAlert /><div><b>Control plane unavailable</b><p>{error}</p></div><button onClick={() => void refresh()}>Retry</button></div> : null}
        {view === "overview" ? <OverviewPage overview={overview} agents={agents} events={events} standalone={standalone} onView={navigate} onSelect={setSelected} /> : null}
        {view === "agents" ? <AgentsPage agents={visibleAgents} query={query} setQuery={setQuery} onSelect={setSelected} /> : null}
        {view === "threats" ? <ThreatsPage agent={primary} actions={actions} busy={busy} onBlock={(ip, ttlSeconds) => primary && void queueAction(primary, { type: "block_ip", target: ip, ttlSeconds })} onAutoDefense={enabled => primary && void configureAutoDefense(primary, enabled)} /> : null}
        {view === "firewall" ? <FirewallPage agent={primary} busy={busy} onNewRule={() => primary && openAction(primary)} onUnblock={rule => primary && void queueAction(primary, { type: `unblock_${rule.kind}`, target: rule.target, ttlSeconds: 60 })} /> : null}
        {view === "waf" ? <WAFPage agent={primary} busy={busy} pendingPolicy={actions.some(action => action.type === "configure_waf")} pendingCheck={actions.some(action => action.type === "check_crs_update")} pendingUpgrade={actions.some(action => action.type === "upgrade_crs")} onConfigure={config => primary && void queueAction(primary, { type: "configure_waf", target: JSON.stringify(config), ttlSeconds: 60 })} onMaintenance={type => primary && void queueAction(primary, { type, target: "", ttlSeconds: 60 })} /> : null}
        {view === "sites" ? <WebSitesPage agent={primary} busy={busy} actions={actions} onConfigure={policy => primary && void queueAction(primary, { type: "configure_nginx_site", target: JSON.stringify(policy), ttlSeconds: 60 })} onClear={host => primary && void queueAction(primary, { type: "clear_nginx_site_cache", target: host, ttlSeconds: 60 })} /> : null}
        {view === "web" ? <WebSecurityPage agent={primary} /> : null}
        {view === "system" ? <SystemPage agent={primary} /> : null}
        {view === "events" ? <EventsPage events={events} agents={agents} /> : null}
      </div>
    </main>

    {selected ? <AgentDrawer agent={selected} onClose={() => setSelected(null)} onAction={() => openAction(selected)} /> : null}
    {actionAgent && actionOpen ? <ActionDialog agent={actionAgent} busy={busy} onClose={() => setActionOpen(false)} onSubmit={input => void queueAction(actionAgent, input)} /> : null}
    {installOpen ? <InstallDialog onClose={() => setInstallOpen(false)} /> : null}
    {notice ? <div className="toast"><CheckCircle2 />{notice}</div> : null}
  </div>;
}

function OverviewPage({ overview, agents, events, standalone, onView, onSelect }: { overview: Overview; agents: Agent[]; events: EventItem[]; standalone: boolean; onView: (view: View) => void; onSelect: (agent: Agent) => void }) {
  return <>
    <section className="metric-grid">
      <Metric icon={<Server />} label={standalone ? "Server status" : "Online servers"} value={standalone ? (overview.onlineAgents ? "Online" : "Offline") : `${overview.onlineAgents}/${overview.totalAgents}`} detail="Reporting within 45 seconds" tone={standalone && !overview.onlineAgents ? "red" : "green"} />
      <Metric icon={<LockKeyhole />} label="Failed SSH / 24h" value={overview.failedSsh24h.toLocaleString()} detail={standalone ? "On this server" : "Across the managed fleet"} tone="amber" />
      <Metric icon={<Network />} label="Listening ports" value={overview.openPorts.toLocaleString()} detail="Unique listeners reported" tone="blue" />
      <Metric icon={<ShieldAlert />} label="Suspicious signals" value={overview.suspiciousSignals.toLocaleString()} detail="Deleted or temporary executables" tone={overview.suspiciousSignals ? "red" : "green"} />
    </section>
    <section className="overview-grid">
      <div className="panel fleet-panel">
        <div className="panel-heading"><div><p>{standalone ? "This machine" : "Live inventory"}</p><h2>{standalone ? "Local server health" : "Server health"}</h2></div><button onClick={() => onView(standalone ? "system" : "agents")}>{standalone ? "System posture" : "View all"} <ChevronRight /></button></div>
        {standalone ? <StandaloneHealth agent={agents[0]} /> : <AgentTable agents={agents.slice(0, 6)} onSelect={onSelect} />}
      </div>
      <div className="panel activity-panel">
        <div className="panel-heading"><div><p>Audit stream</p><h2>Recent activity</h2></div><span className="live-label"><i />Live</span></div>
        <EventList events={events.slice(0, 8)} agents={agents} />
      </div>
    </section>
    {standalone ? <WebStackSummary agent={agents[0]} onView={() => onView("sites")} /> : null}
    <section className="panel exposure-panel">
      <div className="panel-heading"><div><p>{standalone ? "System posture" : "Fleet posture"}</p><h2>Resource and exposure summary</h2></div><span>Average memory {overview.averageMemory.toFixed(0)}%</span></div>
      {standalone ? <StandaloneRuntime agent={agents[0]} /> : <div className="exposure-grid">
        {agents.slice(0, 5).map(agent => <button key={agent.id} onClick={() => onSelect(agent)}>
          <div className="server-line"><span className={`status-dot ${agent.status}`} /><b>{agent.name}</b><small>{agent.firewallBackend}</small></div>
          <div className="bar"><span style={{ width: `${Math.min(100, agent.memoryUsedPct)}%` }} /></div>
          <div className="server-stats"><span><Cpu />{agent.load1.toFixed(2)} load</span><span><HardDrive />{agent.memoryUsedPct.toFixed(0)}% memory</span><span><Wifi />{agent.openPorts.length} ports</span></div>
        </button>)}
        {!agents.length ? <Empty title="No agents enrolled" text="Install the Morrow Warden agent to see live posture." /> : null}
      </div>}
    </section>
  </>;
}

function WebStackSummary({ agent, onView }: { agent?: Agent; onView: () => void }) {
  if (!agent) return null;
  const sites = agent.webSites || [];
  const servers = Array.from(new Map(sites.map(site => [`${site.server}-${site.serverVersion || ""}`, { name: site.server, version: site.serverVersion, active: site.serverActive, count: sites.filter(item => item.server === site.server && item.serverVersion === site.serverVersion).length }])).values());
  const runtimes = agent.webRuntimes || [];
  const php = runtimes.filter(runtime => runtime.kind === "PHP-FPM");
  const next = runtimes.filter(runtime => runtime.kind === "Next.js");
  return <section className="panel web-stack-panel"><div className="panel-heading"><div><p>Server inventory</p><h2>Web stack running on this machine</h2></div><button onClick={onView}>Manage websites <ChevronRight /></button></div><div className="web-stack-grid">
    <div><span><Server /></span><p>Web servers</p><b>{servers.length ? servers.map(server => `${server.name}${server.version ? ` ${server.version}` : ""}${server.active ? "" : " (stopped)"}`).join(" · ") : "None detected"}</b><small>{sites.length} configured websites{servers.length ? ` · ${servers.map(server => `${server.count} ${server.name}`).join(" · ")}` : ""}</small></div>
    <div><span><Code2 /></span><p>Application runtimes</p><b>{php.length} PHP pools · {next.length} Next.js</b><small>{Array.from(new Set(runtimes.map(runtime => `${runtime.kind} ${runtime.version}`))).join(" · ") || "No active web runtime"}</small></div>
    <div><span><ShieldCheck /></span><p>Protection</p><b>{agent.waf?.enabled ? `ModSecurity ${agent.waf.engine || ""} · CRS ${agent.waf.crs || ""}` : "WAF disabled"}</b><small>{agent.firewallBackend || "No firewall"} · {agent.applyEnabled ? "apply mode" : "observe mode"}</small></div>
    <div><span><Cpu /></span><p>Host</p><b>{agent.os} · {agent.cpuCount} CPU</b><small>{agent.kernel || agent.arch} · uptime {duration(agent.uptimeSeconds)}</small></div>
  </div></section>;
}

function StandaloneHealth({ agent }: { agent?: Agent }) {
  if (!agent) return <Empty title="Local agent is starting" text="Telemetry will appear after the first heartbeat." />;
  return <div className="standalone-health">
    <div><span>Status</span><b><i className={`status-dot ${agent.status}`} />{agent.status}</b></div>
    <div><span>Hostname</span><b>{agent.hostname}</b></div>
    <div><span>Agent</span><b>v{agent.version || "unknown"}</b></div>
    <div><span>Firewall</span><b>{agent.firewallBackend || "unknown"} / {agent.applyEnabled ? "apply" : "observe"}</b></div>
    <div><span>Uptime</span><b>{duration(agent.uptimeSeconds)}</b></div>
    <div><span>Last heartbeat</span><b>{ago(agent.lastSeen)}</b></div>
  </div>;
}

function StandaloneRuntime({ agent }: { agent?: Agent }) {
  if (!agent) return <Empty title="Waiting for telemetry" text="The local agent has not reported runtime metrics yet." />;
  const values = [
    { icon: Cpu, label: "Load", value: agent.load1.toFixed(2) },
    { icon: HardDrive, label: "Memory", value: `${agent.memoryUsedPct.toFixed(0)}%` },
    { icon: Database, label: "Disk", value: `${(agent.diskUsedPct || 0).toFixed(0)}%` },
    { icon: Wifi, label: "Listening ports", value: String(agent.openPorts.length) },
  ];
  return <div className="standalone-runtime">{values.map(item => <div key={item.label}><span><item.icon /></span><p>{item.label}</p><b>{item.value}</b></div>)}</div>;
}

function AgentsPage({ agents, query, setQuery, onSelect }: { agents: Agent[]; query: string; setQuery: (value: string) => void; onSelect: (agent: Agent) => void }) {
  return <section className="panel full-panel"><div className="panel-heading agents-heading"><div><p>Inventory</p><h2>Managed servers</h2></div><label className="search"><Search /><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search servers" /></label></div><AgentTable agents={agents} onSelect={onSelect} /></section>;
}

function ThreatsPage({ agent, actions, busy, onBlock, onAutoDefense }: { agent?: Agent; actions: ActionItem[]; busy: boolean; onBlock: (ip: string, ttlSeconds: number) => void; onAutoDefense: (enabled: boolean) => void }) {
  const [page, setPage] = useState(1);
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<"all" | "blacklist">("all");
  if (!agent) return <section className="panel full-panel"><Empty title="No server data" text="Wait for the local agent to enroll and report security telemetry." /></section>;
  const fallbackActors: ThreatActor[] = (agent.failedSshSources || []).map(source => ({ ip: source.ip, attempts: source.attempts, recentAttempts: source.attempts, score: Math.min(100, source.attempts * 2), sources: ["ssh"], categories: ["ssh_bruteforce"], firstSeen: agent.lastSeen, lastSeen: agent.lastSeen, blocked: false, banCount: 0 }));
  const actors = agent.threatActors?.length ? agent.threatActors : fallbackActors;
  const processes = agent.suspiciousProcesses || [];
  const rules = new Map((agent.firewallRules || []).filter(rule => rule.kind === "ip").map(rule => [rule.target, rule]));
  const pendingIPs = new Set(actions.filter(action => action.agentId === agent.id && action.type === "block_ip" && (action.status === "queued" || action.status === "running")).map(action => action.target));
  const needle = query.trim().toLowerCase();
  const filtered = actors.filter(actor => (mode === "all" || actor.blacklisted) && (!needle || `${actor.ip} ${actor.sources.join(" ")} ${actor.categories.join(" ")} ${(actor.hosts || []).join(" ")} ${actor.lastPath || ""}`.toLowerCase().includes(needle)));
  const blacklistCount = actors.filter(actor => actor.blacklisted).length;
  const pageSize = 12;
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const current = Math.min(page, pages);
  const visible = filtered.slice((current - 1) * pageSize, current * pageSize);
  return <div className="page-stack">
    <section className={`auto-defense-banner ${agent.autoDefense?.enabled ? "enabled" : "disabled"}`}><ShieldCheck /><div><b>Auto Defense {agent.autoDefense?.enabled ? "is active" : "is off"}</b><p>Repeated attacks are blocked for 15 minutes, then 1 hour, 6 hours, 24 hours, 7 days and 30 days. Three bans place an IP on the blacklist.</p></div><button className={agent.autoDefense?.enabled ? "secondary" : "primary"} disabled={busy} onClick={() => onAutoDefense(!agent.autoDefense?.enabled)}>{agent.autoDefense?.enabled ? "Disable" : "Enable Auto Defense"}</button></section>
    <section className="panel threat-main">
      <div className="panel-heading threat-heading"><div><p>SSH, WAF and web application signals</p><h2>Observed hostile IPs</h2></div><div className="threat-tools"><div className="log-filter"><button className={mode === "all" ? "active" : ""} onClick={() => { setMode("all"); setPage(1); }}>All</button><button className={mode === "blacklist" ? "active" : ""} onClick={() => { setMode("blacklist"); setPage(1); }}>Blacklist {blacklistCount}</button></div><label className="search"><Search /><input value={query} onChange={event => { setQuery(event.target.value); setPage(1); }} placeholder="IP, website or attack type" /></label></div></div>
      {filtered.length ? <><div className="table-wrap threat-table"><table><thead><tr><th>Source IP</th><th>Observed activity</th><th>Attempts</th><th>Bans</th><th>Last seen</th><th>Risk</th><th>Response</th></tr></thead><tbody>{visible.map(actor => {
        const rule = rules.get(actor.ip);
        const blocked = actor.blocked || Boolean(rule);
        const pending = pendingIPs.has(actor.ip);
        return <tr key={actor.ip}><td><b className="mono-value">{actor.ip}</b><small>{actor.sources.join(" / ")}{actor.blacklisted ? " / Blacklist" : ""}</small></td><td><div className="threat-tags">{actor.categories.slice(0, 3).map(category => <span key={category}>{threatLabel(category)}</span>)}</div><small title={actor.lastPath || ""}>{(actor.hosts || []).slice(0, 2).join(" / ") || actor.lastPath || "Server authentication"}</small></td><td><b className="attempt-total">{actor.attempts.toLocaleString()}</b><small>Current 10m window: {(actor.recentAttempts || 0).toLocaleString()}</small></td><td><span className={actor.blacklisted ? "ban-count blacklisted" : "ban-count"}>{actor.banCount || 0}</span></td><td>{ago(actor.lastSeen)}</td><td><span className={`risk-score ${actor.score >= 70 ? "critical" : actor.score >= 30 ? "high" : "medium"}`}>{actor.score}</span></td><td>{blocked ? <button className="table-action blocked-action" disabled><ShieldCheck />{actor.autoBlocked ? "Auto / " : ""}{actor.permanent || rule?.permanent ? "Permanent" : formatExpiry(actor.blockExpiresIn || rule?.expiresIn || "Blocked")}</button> : pending ? <button className="table-action pending-action" disabled><Clock3 />Pending</button> : <ThreatBlockControl busy={busy} onBlock={ttl => onBlock(actor.ip, ttl)} />}</td></tr>;
      })}</tbody></table></div><Pagination page={current} pages={pages} onPage={setPage} /></> : <Empty title={mode === "blacklist" ? "Blacklist is empty" : "No matching threat sources"} text={mode === "blacklist" ? "IPs appear here after three successful bans." : "Morrow has not observed matching SSH, WAF or WordPress attack signals."} />}
    </section>
    <section className="panel">
      <div className="panel-heading"><div><p>Runtime inspection</p><h2>Suspicious processes</h2></div><span>{processes.length}</span></div>
      {processes.length ? <div className="signal-list">{processes.map(process => <div className="signal" key={process.pid}><span className="signal-icon critical"><ShieldAlert /></span><div><b>PID {process.pid}</b><p>{process.reason}</p><code>{process.executable}</code></div></div>)}</div> : <Empty title="No suspicious processes" text="No executables running from temporary, shared-memory or deleted paths." />}
    </section>
  </div>;
}

function ThreatBlockControl({ busy, onBlock }: { busy: boolean; onBlock: (ttl: number) => void }) {
  const [ttl, setTTL] = useState(86400);
  return <div className="threat-block-control"><select aria-label="Block duration" value={ttl} onChange={event => setTTL(Number(event.target.value))}><option value={3600}>1 hour</option><option value={86400}>24 hours</option><option value={604800}>7 days</option><option value={2592000}>30 days</option><option value={0}>Permanent</option></select><button className="table-action danger-text" disabled={busy} onClick={() => onBlock(ttl)}><Ban />Block</button></div>;
}

function threatLabel(category: string) {
  const labels: Record<string, string> = { ssh_bruteforce: "SSH brute force", wordpress_login: "WordPress login", wordpress_xmlrpc: "XML-RPC abuse", wordpress_user_enum: "User enumeration", sensitive_file_probe: "Sensitive file probe", webshell_probe: "Webshell probe", waf_exploit: "WAF exploit", waf_scan: "Scanner" };
  return labels[category] || category.replaceAll("_", " ");
}

function FirewallPage({ agent, busy, onNewRule, onUnblock }: { agent?: Agent; busy: boolean; onNewRule: () => void; onUnblock: (rule: FirewallRule) => void }) {
  if (!agent) return <section className="panel full-panel"><Empty title="No firewall telemetry" text="Wait for the local agent to report its firewall state." /></section>;
  const rules = agent.firewallRules || [];
  return <div className="page-stack">
    <section className={`mode-banner standalone-mode ${agent.applyEnabled ? "apply" : "observe"}`}><Shield /><div><b>{agent.applyEnabled ? "Apply mode is enabled" : "Observe-only mode"}</b><p>{agent.applyEnabled ? "Managed nftables rules can be created and removed from this dashboard." : "Actions are validated and audited but do not modify nftables until apply mode is enabled."}</p></div><button className="primary" onClick={onNewRule}><Plus />New rule</button></section>
    <section className="panel full-panel compact-panel">
      <div className="panel-heading"><div><p>Managed nftables table</p><h2>Active managed rules</h2></div><span>{rules.length} active</span></div>
      {rules.length ? <div className="table-wrap"><table><thead><tr><th>Resource</th><th>Target</th><th>Expires</th><th>Action</th></tr></thead><tbody>{rules.map(rule => <tr key={`${rule.kind}-${rule.target}`}><td><span className="backend">{rule.kind === "ip" ? "IPv4" : "TCP port"}</span></td><td><b className="mono-value">{rule.target}</b></td><td>{rule.permanent ? "Permanent" : formatExpiry(rule.expiresIn || "pending refresh")}</td><td><button className="table-action" disabled={busy} onClick={() => onUnblock(rule)}><ShieldCheck />Unblock</button></td></tr>)}</tbody></table></div> : <Empty title="No active managed rules" text="Temporary and permanent blocks created by Morrow Warden will appear here." />}
    </section>
    <div className="safety-note wide-note"><ShieldCheck /><p><b>Management lockout protection.</b> SSH port 22 and the configured dashboard port are rejected by both the control plane and the agent. IP blocks may be temporary or permanent and are synchronized to Nginx for trusted Cloudflare traffic. Current operator and management ports remain protected.</p></div>
  </div>;
}

function WebSitesPage({ agent, busy, actions, onConfigure, onClear }: { agent?: Agent; busy: boolean; actions: ActionItem[]; onConfigure: (policy: WebSitePolicy) => void; onClear: (host: string) => void }) {
  const sites = agent?.webSites || [];
  const [query, setQuery] = useState("");
  const [selectedHost, setSelectedHost] = useState("");
  const selected = sites.find(site => site.host === selectedHost) || sites[0];
  const [draft, setDraft] = useState<WebSitePolicy | null>(null);
  useEffect(() => { if (selected) { setSelectedHost(selected.host); setDraft({ ...selected }); } }, [selected?.host, selected?.updatedAt]);
  if (!agent) return <section className="panel full-panel"><Empty title="No website inventory" text="Wait for the local agent to inspect enabled web-server sites." /></section>;
  const visible = sites.filter(site => `${site.host} ${(site.aliases || []).join(" ")}`.toLowerCase().includes(query.trim().toLowerCase()));
  const pendingPolicy = actions.some(action => action.type === "configure_nginx_site" && (!draft || action.target.includes(`\"host\":\"${draft.host}\"`)));
  const pendingClear = actions.some(action => action.type === "clear_nginx_site_cache" && action.target === draft?.host);
  const setNumber = (key: "requestsPerSec" | "burst" | "connections" | "cacheMaxMb", value: string) => setDraft(current => current ? { ...current, [key]: Number(value) || 0 } : current);
  return <div className="page-stack">
    <section className="web-security-banner"><Network /><div><b>Per-site web server controls</b><p>Nginx policies are validated and rolled back automatically. Apache and other servers remain visible as detection-only until their adapter is enabled.</p></div><span>{sites.filter(site => site.mode !== "off" || site.cache !== "off").length} managed</span></section>
    <div className="nginx-sites-layout">
      <section className="panel nginx-site-list"><div className="panel-heading"><div><p>Enabled PHP sites</p><h2>Websites</h2></div><span>{sites.length}</span></div><label className="search nginx-site-search"><Search /><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search domains" /></label><div className="nginx-site-items">{visible.map(site => <button key={site.host} className={selected?.host === site.host ? "active" : ""} onClick={() => setSelectedHost(site.host)}><span className={`site-dot ${site.mode}`}/><div><b>{site.host}</b><small>{site.mode === "off" ? `${site.server}${site.serverVersion ? ` ${site.serverVersion}` : ""} · traffic limits off` : `${site.server}${site.serverVersion ? ` ${site.serverVersion}` : ""} · ${site.mode} · ${site.requestsPerSec} r/s`}{site.cache !== "off" ? ` · cache ${site.cache}` : ""}</small></div><ChevronRight /></button>)}</div></section>
      {draft ? <section className="panel nginx-policy-editor"><div className="panel-heading"><div><p>Website policy</p><h2>{draft.host}</h2></div><span>{draft.server === "nginx" && draft.supported ? "Nginx managed" : `${draft.server} · detection only`}</span></div><div className="nginx-policy-body">
        {(draft.aliases || []).length ? <p className="site-aliases">Aliases: {(draft.aliases || []).join(", ")}</p> : null}
        <div className="nginx-policy-section"><div><b>Traffic protection</b><p>Observe records limit decisions without rejecting requests. Enforce returns HTTP 429. Sites behind a proxy should configure trusted real client IPs first.</p></div><WAFChoice label="Mode" values={["Off", "Observe", "Enforce"]} active={draft.mode[0].toUpperCase()+draft.mode.slice(1)} onChange={value => setDraft(current => current ? { ...current, mode: value.toLowerCase() as WebSitePolicy["mode"] } : current)} /><div className="nginx-number-grid"><label><span>Requests / second</span><input type="number" min="1" max="1000" value={draft.requestsPerSec} onChange={event => setNumber("requestsPerSec",event.target.value)} /></label><label><span>Burst</span><input type="number" min="0" max="5000" value={draft.burst} onChange={event => setNumber("burst",event.target.value)} /></label><label><span>Connections / IP</span><input type="number" min="1" max="1000" value={draft.connections} onChange={event => setNumber("connections",event.target.value)} /></label></div></div>
        <div className="nginx-policy-section"><div><b>Anonymous page cache</b><p>Only public GET/HEAD responses are cached. Admin, login, API, query strings, sessions, authenticated users and responses setting cookies bypass cache.</p></div><WAFChoice label="Cache lifetime" values={["Off", "5m", "15m", "60m"]} active={draft.cache === "off" ? "Off" : draft.cache} onChange={value => setDraft(current => current ? { ...current, cache: value.toLowerCase() as WebSitePolicy["cache"] } : current)} /><div className="nginx-number-grid single"><label><span>Maximum disk / MB</span><input type="number" min="64" max="4096" value={draft.cacheMaxMb} onChange={event => setNumber("cacheMaxMb",event.target.value)} /></label></div>{draft.cache !== "off" ? <WAFChoice label="Expose X-Morrow-Cache header" values={["Off", "On"]} active={draft.exposeCacheHeader ? "On" : "Off"} onChange={value => setDraft(current => current ? { ...current, exposeCacheHeader: value === "On" } : current)} /> : null}</div>
      </div><div className="nginx-policy-actions"><button disabled={busy || pendingClear || draft.server !== "nginx"} onClick={() => onClear(draft.host)}><RefreshCw className={pendingClear ? "spin" : ""}/>{pendingClear ? "Clearing..." : "Clear cache"}</button><button className="primary" disabled={busy || pendingPolicy || !draft.supported || draft.server !== "nginx"} onClick={() => onConfigure(draft)}><ShieldCheck />{pendingPolicy ? "Applying..." : "Apply site policy"}</button></div></section> : <section className="panel"><Empty title="No PHP websites found" text="Morrow Warden found no compatible Nginx PHP virtual hosts." /></section>}
    </div>
  </div>;
}

function WAFPage({ agent, busy, pendingPolicy, pendingCheck, pendingUpgrade, onConfigure, onMaintenance }: { agent?: Agent; busy: boolean; pendingPolicy: boolean; pendingCheck: boolean; pendingUpgrade: boolean; onConfigure: (config: Record<string, unknown>) => void; onMaintenance: (type: "check_crs_update" | "upgrade_crs") => void }) {
  const waf = agent?.waf;
  const [enabled, setEnabled] = useState(false);
  const [mode, setMode] = useState<"detection" | "blocking">("detection");
  const [scope, setScope] = useState<"all" | "php" | "selected">("all");
  const [selectedSites, setSelectedSites] = useState<string[]>([]);
  const [paranoiaLevel, setParanoiaLevel] = useState(1);
  const [inboundThreshold, setInboundThreshold] = useState(5);
  const [outboundThreshold, setOutboundThreshold] = useState(4);
  const [requestBodyLimitMb, setRequestBodyLimitMb] = useState(128);
  const [responseInspection, setResponseInspection] = useState(false);
  const [auditLogging, setAuditLogging] = useState(true);
  const [blockKnownScanner, setBlockKnownScanner] = useState(true);
  const [blockUploadProgress, setBlockUploadProgress] = useState(true);
  const [detectPHPLeaks, setDetectPHPLeaks] = useState(true);
  const [trustedIPs, setTrustedIPs] = useState("");
  const [excludedIDs, setExcludedIDs] = useState("");
  const [exclusions, setExclusions] = useState<WAFExclusion[]>([]);
  const [siteQuery, setSiteQuery] = useState("");
  const [newHost, setNewHost] = useState("*");
  const [newPath, setNewPath] = useState("");
  const [newRules, setNewRules] = useState("");
  const [newTarget, setNewTarget] = useState("");
  const [logQuery, setLogQuery] = useState("");
  const [logMode, setLogMode] = useState<"all" | "blocked" | "detected">("all");
  const [logPage, setLogPage] = useState(1);
  useEffect(() => {
    if (!waf) return;
    setEnabled(waf.enabled); setMode(waf.mode || "detection"); setScope(waf.scope || "all"); setSelectedSites(waf.sites || []);
    setParanoiaLevel(waf.paranoiaLevel || 1); setInboundThreshold(waf.inboundThreshold || 5); setOutboundThreshold(waf.outboundThreshold || 4);
    setRequestBodyLimitMb(waf.requestBodyLimitMb || 128); setResponseInspection(Boolean(waf.responseInspection)); setAuditLogging(waf.auditLogging !== false);
    setBlockKnownScanner(waf.blockKnownScanner !== false); setBlockUploadProgress(waf.blockUploadProgress !== false); setDetectPHPLeaks(waf.detectPhpLeaks !== false);
    setTrustedIPs((waf.trustedIps || []).join(", ")); setExcludedIDs((waf.excludedRuleIds || []).join(", ")); setExclusions(waf.exclusions || []);
  }, [waf?.updatedAt, waf?.installed]);
  if (!agent) return <section className="panel full-panel"><Empty title="No WAF telemetry" text="Wait for the local agent to report ModSecurity status." /></section>;
  const availableSites = waf?.availableSites || [];
  const visibleSites = availableSites.filter(host => host.toLowerCase().includes(siteQuery.trim().toLowerCase()));
  const logNeedle = logQuery.trim().toLowerCase();
  const filteredLogs = (agent.wafEvents || []).filter(event => (logMode === "all" || (logMode === "blocked" ? event.blocked : !event.blocked)) && (!logNeedle || `${event.host} ${event.uri} ${event.clientIp} ${event.ruleIds.join(" ")} ${event.messages.join(" ")}`.toLowerCase().includes(logNeedle)));
  const logPages = Math.max(1, Math.ceil(filteredLogs.length / 15));
  const currentLogPage = Math.min(logPage, logPages);
  const visibleLogs = filteredLogs.slice((currentLogPage - 1) * 15, currentLogPage * 15);
  const parseList = (value: string) => value.split(/[,\s]+/).map(item => item.trim()).filter(Boolean);
  const parseIDs = (value: string) => parseList(value).map(Number).filter(value => Number.isInteger(value) && value > 0);
  function addExclusion() {
    const ruleIds = parseIDs(newRules);
    if (!ruleIds.length) return;
    setExclusions(current => [...current, { host: newHost.trim() || "*", path: newPath.trim() || undefined, ruleIds, target: newTarget.trim() || undefined }]);
    setNewPath(""); setNewRules(""); setNewTarget("");
  }
  function apply() {
    const sites = scope === "all" ? [] : scope === "php" ? availableSites : selectedSites;
    onConfigure({ enabled, mode, scope, sites, paranoiaLevel, inboundThreshold, outboundThreshold, requestBodyLimitMb, responseInspection, auditLogging, trustedIps: parseList(trustedIPs), excludedRuleIds: parseIDs(excludedIDs), exclusions, blockKnownScanner, blockUploadProgress, detectPhpLeaks: detectPHPLeaks });
  }
  return <div className="page-stack">
    <section className="web-security-banner"><ShieldCheck /><div><b>OWASP Core Rule Set policy</b><p>Configure coverage, sensitivity and compatibility exclusions. Nginx validation and rollback run before every reload.</p></div><span className={`waf-state ${waf?.enabled ? "enabled" : "disabled"}`}>{waf?.installed ? (waf.enabled ? `${waf.mode} active` : "disabled") : "preparing"}</span></section>
    <section className="panel"><div className="panel-heading"><div><p>Global policy</p><h2>Protection and inspection</h2></div><span>{waf?.engine ? `ModSecurity ${waf.engine} / CRS ${waf.crs}` : "Components unavailable"}</span></div>
      <div className="waf-controls expanded">
        <WAFChoice label="Protection" values={["Disabled", "Enabled"]} active={enabled ? "Enabled" : "Disabled"} onChange={value => setEnabled(value === "Enabled")} />
        <WAFChoice label="Mode" values={["Detection", "Blocking"]} active={mode === "blocking" ? "Blocking" : "Detection"} onChange={value => setMode(value.toLowerCase() as "detection" | "blocking")} />
        <WAFChoice label="Coverage" values={["All", "PHP", "Selected"]} active={scope === "all" ? "All" : scope === "php" ? "PHP" : "Selected"} onChange={value => setScope(value.toLowerCase() as "all" | "php" | "selected")} />
        <WAFChoice label="Response inspection" values={["Off", "On"]} active={responseInspection ? "On" : "Off"} onChange={value => setResponseInspection(value === "On")} />
        <WAFNumbers label="Paranoia level" values={[1,2,3,4]} active={paranoiaLevel} onChange={setParanoiaLevel} />
        <WAFNumbers label="Inbound threshold" values={[5,10,15,25]} active={inboundThreshold} onChange={setInboundThreshold} />
        <WAFNumbers label="Outbound threshold" values={[4,5,10,15]} active={outboundThreshold} onChange={setOutboundThreshold} />
        <WAFNumbers label="Body limit / MB" values={[8,32,64,128]} active={requestBodyLimitMb} onChange={setRequestBodyLimitMb} />
        <WAFChoice label="Audit log" values={["Off", "On"]} active={auditLogging ? "On" : "Off"} onChange={value => setAuditLogging(value === "On")} />
      </div>
    </section>
    {scope === "selected" ? <section className="panel"><div className="panel-heading"><div><p>Site coverage</p><h2>Select protected websites</h2></div><label className="search"><Search /><input value={siteQuery} onChange={event => setSiteQuery(event.target.value)} placeholder="Search domains" /></label></div><div className="site-policy-grid">{visibleSites.map(host => <button key={host} className={selectedSites.includes(host) ? "selected" : ""} onClick={() => setSelectedSites(current => current.includes(host) ? current.filter(item => item !== host) : [...current, host])}><span>{selectedSites.includes(host) ? <CircleCheck /> : <span />}</span><b>{host}</b></button>)}</div></section> : null}
    <section className="panel php2shell-panel"><div className="panel-heading"><div><p>PHP2Shell defense</p><h2>Exploit-specific controls</h2></div><span>Layered request and response rules</span></div>
      <div className="waf-controls php2shell-controls">
        <WAFChoice label="Known scanner signature / 913100" values={["Off", "On"]} active={blockKnownScanner ? "On" : "Off"} onChange={value => setBlockKnownScanner(value === "On")} />
        <WAFChoice label="Upload progress field / Morrow" values={["Off", "On"]} active={blockUploadProgress ? "On" : "Off"} onChange={value => setBlockUploadProgress(value === "On")} />
        <WAFChoice label="PHP response signals / 953100" values={["Off", "On"]} active={detectPHPLeaks ? "On" : "Off"} onChange={value => setDetectPHPLeaks(value === "On")} />
      </div>
      <div className="waf-capability-row"><span className={waf?.php2shellDirectRules ? "ready" : "waiting"}><ShieldCheck />{waf?.php2shellDirectRules ? "Direct PHP2Shell request rules available" : "Direct request rules are not included in this CRS release"}</span><span className={responseInspection ? "ready" : "waiting"}><Activity />Response rules {responseInspection ? "active" : "need response inspection"}</span></div>
    </section>
    <section className="panel crs-maintenance"><div className="panel-heading"><div><p>Rule engine maintenance</p><h2>OWASP CRS updates</h2></div><span>Installed {waf?.crs || "unknown"}</span></div>
      <div className="crs-update-layout"><div><b>{waf?.crsUpdateAvailable ? `CRS ${waf.crsLatest} is available` : waf?.crsLastChecked ? "Rules are up to date" : "Update status has not been checked"}</b><p>{waf?.crsUpdateError || (waf?.crsLastChecked ? `Checked ${ago(waf.crsLastChecked)}. Upgrade validates Nginx and rolls back automatically on failure.` : "Checks use the official OWASP Core Rule Set repository. Only same-major stable releases can be installed automatically.")}</p></div><div className="crs-update-actions"><button disabled={busy || pendingCheck || pendingUpgrade} onClick={() => onMaintenance("check_crs_update")}><RefreshCw className={pendingCheck ? "spin" : ""} />{pendingCheck ? "Checking..." : "Check updates"}</button><button className="primary" disabled={busy || pendingCheck || pendingUpgrade || !waf?.crsUpdateAvailable} onClick={() => onMaintenance("upgrade_crs")}><ShieldCheck />{pendingUpgrade ? "Upgrading..." : `Upgrade${waf?.crsLatest ? ` to ${waf.crsLatest}` : " CRS"}`}</button></div></div>
    </section>
    <section className="panel"><div className="panel-heading"><div><p>Compatibility</p><h2>Trusted sources and global exclusions</h2></div><span>Use only for verified false positives</span></div><div className="waf-text-grid"><label><span>Trusted IP or CIDR</span><input value={trustedIPs} onChange={event => setTrustedIPs(event.target.value)} placeholder="203.0.113.10, 10.0.0.0/8" /></label><label><span>Globally excluded rule IDs</span><input value={excludedIDs} onChange={event => setExcludedIDs(event.target.value)} placeholder="941100, 942100" /></label></div></section>
    <section className="panel"><div className="panel-heading"><div><p>Fine-grained tuning</p><h2>Website rule exclusions</h2></div><span>{exclusions.length} exclusions</span></div><div className="exclusion-editor"><input value={newHost} onChange={event => setNewHost(event.target.value)} placeholder="Domain or *" /><input value={newPath} onChange={event => setNewPath(event.target.value)} placeholder="Path prefix, e.g. /api/search" /><input value={newRules} onChange={event => setNewRules(event.target.value)} placeholder="Rule IDs" /><input value={newTarget} onChange={event => setNewTarget(event.target.value)} placeholder="Optional target, e.g. ARGS:q" /><button onClick={addExclusion}>Add exclusion</button></div>{exclusions.length ? <div className="exclusion-list">{exclusions.map((item,index) => <div key={`${item.host}-${item.path}-${index}`}><div><b>{item.host}{item.path || ""}</b><p>Rules {item.ruleIds.join(", ")}{item.target ? ` / target ${item.target}` : ""}</p></div><button onClick={() => setExclusions(current => current.filter((_,itemIndex) => itemIndex !== index))}><X />Remove</button></div>)}</div> : <Empty title="No fine-grained exclusions" text="Add an exclusion only after confirming a legitimate request is blocked by a specific CRS rule." />}</section>
    <section className="panel"><div className="panel-heading waf-log-heading"><div><p>OWASP CRS audit</p><h2>Detected and blocked requests</h2></div><div className="waf-log-tools"><label className="search"><Search /><input value={logQuery} onChange={event => { setLogQuery(event.target.value); setLogPage(1); }} placeholder="Domain, path, IP or rule" /></label><div className="log-filter">{(["all","blocked","detected"] as const).map(value => <button key={value} className={logMode === value ? "active" : ""} onClick={() => { setLogMode(value); setLogPage(1); }}>{value}</button>)}</div></div></div>{visibleLogs.length ? <><div className="table-wrap waf-log-table"><table><colgroup><col className="waf-col-time" /><col className="waf-col-request" /><col className="waf-col-source" /><col className="waf-col-rules" /><col className="waf-col-result" /></colgroup><thead><tr><th>Time</th><th>Website / request</th><th>Source</th><th>Rules</th><th>Result</th></tr></thead><tbody>{visibleLogs.map(event => { const message = event.messages[0] || "OWASP CRS rule matched"; const uri = event.uri || "/"; return <tr key={event.id}><td><span className="log-time">{new Date(event.time).toLocaleString()}</span></td><td><b title={event.host || "unknown host"}>{event.host || "unknown host"}</b><small title={uri}>{uri}</small><p title={message}>{message}</p></td><td><code title={event.clientIp || "unknown"}>{event.clientIp || "unknown"}</code></td><td><span className="rule-ids" title={event.ruleIds.join(", ")}>{event.ruleIds.length ? event.ruleIds.join(", ") : "score"}</span></td><td><span className={`waf-result ${event.blocked ? "blocked" : "detected"}`}>{event.blocked ? "Blocked" : "Detected"}</span></td></tr>; })}</tbody></table></div><Pagination page={currentLogPage} pages={logPages} onPage={setLogPage} /></> : <Empty title="No matching OWASP events" text="Detected and blocked requests will appear here after the agent reads the ModSecurity audit stream." />}</section>
    <section className="waf-apply-bar"><div><b>{enabled ? `${mode} mode / ${scope} scope` : "WAF disabled"}</b><p>Changes are queued through the agent and applied by the root-scoped helper.</p></div><button className="primary" disabled={busy || pendingPolicy || !waf?.installed} onClick={apply}>{busy || pendingPolicy ? "Applying..." : "Apply WAF policy"}</button></section>
  </div>;
}

function WAFChoice({ label, values, active, onChange }: { label: string; values: string[]; active: string; onChange: (value: string) => void }) { return <div className="waf-control"><label>{label}</label><div className={`segmented compact columns-${values.length}`}>{values.map(value => <button key={value} className={active === value ? "active" : ""} onClick={() => onChange(value)}>{value}</button>)}</div></div>; }
function WAFNumbers({ label, values, active, onChange }: { label: string; values: number[]; active: number; onChange: (value: number) => void }) { return <div className="waf-control"><label>{label}</label><div className="level-buttons">{values.map(value => <button key={value} className={active === value ? "active" : ""} onClick={() => onChange(value)}>{value}</button>)}</div></div>; }

function WebSecurityPage({ agent }: { agent?: Agent }) {
  if (!agent) return <section className="panel full-panel"><Empty title="No web runtime telemetry" text="Wait for the Linux agent to inspect PHP-FPM and Next.js." /></section>;
  const runtimes = agent.webRuntimes || [];
  const checks = agent.webSecurityChecks || [];
  const attention = runtimes.filter(runtime => runtime.status !== "pass").length + checks.filter(check => check.status !== "pass").length;
  return <div className="page-stack">
    <section className="web-security-banner"><Code2 /><div><b>PHP and Next.js runtime monitoring</b><p>Morrow Warden inventories active runtimes and risky settings without modifying application files.</p></div><span>{attention} need attention</span></section>
    <section className="panel"><div className="panel-heading"><div><p>Active application runtimes</p><h2>PHP and Next.js versions</h2></div><span>{runtimes.length} detected</span></div>{runtimes.length ? <div className="runtime-grid">{runtimes.map(runtime => <div className={`runtime-card ${runtime.status}`} key={`${runtime.kind}-${runtime.service}-${runtime.version}`}><span>{runtime.kind === "PHP-FPM" ? "PHP" : "NEXT"}</span><div><p>{runtime.kind}</p><h3>{runtime.version}</h3><small>{runtime.service || runtime.path}</small></div><div className="runtime-state">{checkIcon(runtime.status)}<b>{runtime.status === "pass" ? "Patched baseline" : runtime.status === "fail" ? "Action required" : "Review"}</b></div><p className="runtime-detail">{runtime.detail}</p></div>)}</div> : <Empty title="No PHP-FPM or Next.js runtime detected" text="The agent found no active supported web runtime process." />}</section>
    <section className="panel"><div className="panel-heading"><div><p>Configuration review</p><h2>Web runtime hardening</h2></div><span>{checks.filter(check => check.status !== "pass").length} findings</span></div>{checks.length ? <div className="check-grid">{checks.map(check => <div className={`check-card ${check.status}`} key={check.id}><span>{checkIcon(check.status)}</span><div><b>{check.title}</b><p>{check.detail}</p></div></div>)}</div> : <Empty title="Checks are pending" text="Web hardening findings will appear after the next slow telemetry cycle." />}</section>
  </div>;
}

function SystemPage({ agent }: { agent?: Agent }) {
  const [portPage, setPortPage] = useState(1);
  const [servicePage, setServicePage] = useState(1);
  if (!agent) return <section className="panel full-panel"><Empty title="No system telemetry" text="Wait for the local agent to report system posture." /></section>;
  const checks = agent.securityChecks || [];
  const services = agent.failedServices || [];
  const portPageSize = 10, servicePageSize = 8;
  const portPages = Math.max(1, Math.ceil(agent.openPorts.length / portPageSize));
  const servicePages = Math.max(1, Math.ceil(services.length / servicePageSize));
  const currentPortPage = Math.min(portPage, portPages);
  const currentServicePage = Math.min(servicePage, servicePages);
  const visiblePorts = agent.openPorts.slice((currentPortPage - 1) * portPageSize, currentPortPage * portPageSize);
  const visibleServices = services.slice((currentServicePage - 1) * servicePageSize, currentServicePage * servicePageSize);
  return <div className="page-stack">
    <section className="system-metrics">
      <Metric icon={<Cpu />} label="Load average" value={agent.load1.toFixed(2)} detail={`${agent.cpuCount} CPU cores`} tone="blue" />
      <Metric icon={<HardDrive />} label="Memory used" value={`${agent.memoryUsedPct.toFixed(0)}%`} detail="Current utilization" tone={agent.memoryUsedPct >= 90 ? "red" : "green"} />
      <Metric icon={<Database />} label="Disk used" value={`${(agent.diskUsedPct || 0).toFixed(0)}%`} detail="Root filesystem" tone={agent.diskUsedPct >= 90 ? "red" : "amber"} />
      <Metric icon={<Clock3 />} label="Uptime" value={duration(agent.uptimeSeconds)} detail={agent.rebootRequired ? "Reboot required" : "No reboot pending"} tone={agent.rebootRequired ? "amber" : "green"} />
    </section>
    <section className="panel">
      <div className="panel-heading"><div><p>Host hardening</p><h2>Security checks</h2></div><span>{checks.filter(check => check.status !== "pass").length} need attention</span></div>
      {checks.length ? <div className="check-grid">{checks.map(check => <div className={`check-card ${check.status}`} key={check.id}><span>{checkIcon(check.status)}</span><div><b>{check.title}</b><p>{check.detail}</p></div></div>)}</div> : <Empty title="Checks are pending" text="The upgraded Linux agent will report hardening checks on its next heartbeat." />}
    </section>
    <section className="system-columns">
      <div className="panel"><div className="panel-heading"><div><p>Network exposure</p><h2>Listening ports</h2></div><span>{agent.openPorts.length}</span></div>{agent.openPorts.length ? <><div className="compact-list">{visiblePorts.map(port => <div key={`${port.protocol}-${port.port}`}><span className="backend">{port.protocol.toUpperCase()}</span><b>{port.port}</b><p>{port.address || "all interfaces"}</p><small>{port.process || "process unavailable"}</small></div>)}</div><Pagination page={currentPortPage} pages={portPages} onPage={setPortPage} /></> : <Empty title="No listeners reported" text="The agent did not report any listening sockets." />}</div>
      <div className="panel"><div className="panel-heading"><div><p>Service health</p><h2>Failed systemd services</h2></div><span>{services.length}</span></div>{services.length ? <><div className="signal-list">{visibleServices.map(service => <div className="signal" key={service.name}><span className="signal-icon critical"><Wrench /></span><div><b>{service.name}</b><p>{service.state}</p><small>{service.description}</small></div></div>)}</div><Pagination page={currentServicePage} pages={servicePages} onPage={setServicePage} /></> : <Empty title="All services healthy" text="No failed systemd services were reported." />}</div>
    </section>
  </div>;
}

function EventsPage({ events, agents }: { events: EventItem[]; agents: Agent[] }) {
  const [page, setPage] = useState(1);
  const pageSize = 15;
  const pages = Math.max(1, Math.ceil(events.length / pageSize));
  const current = Math.min(page, pages);
  const visible = events.slice((current - 1) * pageSize, current * pageSize);
  return <section className="panel full-panel"><div className="panel-heading"><div><p>Immutable audit trail</p><h2>Security and control activity</h2></div><span>{events.length} recent events</span></div><EventList events={visible} agents={agents} /><Pagination page={current} pages={pages} onPage={setPage} /></section>;
}

function Pagination({ page, pages, onPage }: { page: number; pages: number; onPage: (page: number) => void }) {
  if (pages <= 1) return null;
  const start = Math.max(1, Math.min(page - 2, pages - 4));
  const end = Math.min(pages, start + 4);
  const numbers = Array.from({ length: end - start + 1 }, (_, index) => start + index);
  return <nav className="pagination" aria-label="Pagination">
    <button disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
    <div>{numbers.map(number => <button key={number} className={number === page ? "active" : ""} onClick={() => onPage(number)} aria-current={number === page ? "page" : undefined}>{number}</button>)}</div>
    <span>Page {page} / {pages}</span>
    <button disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
  </nav>;
}

function Metric({ icon, label, value, detail, tone }: { icon: React.ReactNode; label: string; value: string; detail: string; tone: string }) {
  return <div className="metric"><span className={`metric-icon ${tone}`}>{icon}</span><div><p>{label}</p><strong>{value}</strong><small>{detail}</small></div></div>;
}

function AgentTable({ agents, onSelect }: { agents: Agent[]; onSelect: (agent: Agent) => void }) {
  if (!agents.length) return <Empty title="No servers found" text="Agents appear here after enrollment and their first heartbeat." />;
  return <div className="table-wrap agent-table"><table><thead><tr><th>Server</th><th>Status</th><th>Firewall</th><th>Memory</th><th>SSH failures</th><th>Last seen</th><th /></tr></thead><tbody>
    {agents.map(agent => <tr key={agent.id} onClick={() => onSelect(agent)}><td><div className="server-cell"><span><Server /></span><div><b>{agent.name}</b><small>{agent.hostname} / {agent.os}/{agent.arch}</small></div></div></td><td><span className={`status-pill ${agent.status}`}><i />{agent.status}</span></td><td><span className="backend">{agent.firewallBackend || "unknown"}</span></td><td><div className="memory-cell"><span>{agent.memoryUsedPct.toFixed(0)}%</span><div><i style={{ width: `${Math.min(100, agent.memoryUsedPct)}%` }} /></div></div></td><td>{agent.failedSsh24h.toLocaleString()}</td><td>{ago(agent.lastSeen)}</td><td><ChevronRight /></td></tr>)}
  </tbody></table></div>;
}

function EventList({ events, agents }: { events: EventItem[]; agents: Agent[] }) {
  if (!events.length) return <Empty title="No activity yet" text="Enrollment, authentication, threat and firewall events will be recorded here." />;
  return <div className="event-list">{events.map(event => {
    const subject = typeof event.metadata?.ip === "string" ? event.metadata.ip : typeof event.metadata?.target === "string" ? event.metadata.target : "";
    return <div className={`event ${event.severity}`} key={event.id}><span>{severityIcon(event.severity)}</span><div><b>{event.message}</b><p>{subject ? `${subject} / ` : ""}{agents.find(agent => agent.id === event.agentId)?.name || "Control plane"} / {ago(event.createdAt)}</p></div></div>;
  })}</div>;
}

function AgentDrawer({ agent, onClose, onAction }: { agent: Agent; onClose: () => void; onAction: () => void }) {
  return <><button className="drawer-backdrop" aria-label="Close server details" onClick={onClose} /><aside className="drawer">
    <header><div><p>Server details</p><h2>{agent.name}</h2></div><button className="icon-button" onClick={onClose} aria-label="Close"><X /></button></header>
    <div className={`mode-banner ${agent.applyEnabled ? "apply" : "observe"}`}><Shield /><div><b>{agent.applyEnabled ? "Apply mode enabled" : "Observe-only mode"}</b><p>{agent.applyEnabled ? "Approved firewall actions can be applied." : "Actions are audited but no firewall changes are made."}</p></div></div>
    <section className="detail-grid"><div><span>Hostname</span><b>{agent.hostname}</b></div><div><span>Operating system</span><b>{agent.os} / {agent.kernel || agent.arch}</b></div><div><span>Agent version</span><b>v{agent.version || "unknown"}</b></div><div><span>Uptime</span><b>{duration(agent.uptimeSeconds)}</b></div><div><span>Memory</span><b>{agent.memoryUsedPct.toFixed(1)}%</b></div><div><span>Disk</span><b>{(agent.diskUsedPct || 0).toFixed(1)}%</b></div></section>
    <section className="ports"><div className="section-line"><h3>Listening ports</h3><span>{agent.openPorts.length}</span></div>{agent.openPorts.slice(0, 12).map(port => <div key={`${port.protocol}-${port.port}`}><span>{port.protocol.toUpperCase()}</span><b>{port.port}</b><p>{port.address || "all interfaces"}</p></div>)}{!agent.openPorts.length ? <p className="muted">No listeners reported.</p> : null}</section>
    <footer><button className="secondary" onClick={onClose}>Close</button><button className="primary" onClick={onAction}><Ban />Firewall action</button></footer>
  </aside></>;
}

function ActionDialog({ agent, busy, onClose, onSubmit }: { agent: Agent; busy: boolean; onClose: () => void; onSubmit: (input: ActionInput) => void }) {
  const [resource, setResource] = useState<"ip" | "port">("ip");
  const [operation, setOperation] = useState<"block" | "unblock">("block");
  const [target, setTarget] = useState("");
  const [ttl, setTTL] = useState(3600);
  const invalidPort = resource === "port" && target === "22";
  const type = `${operation}_${resource}`;
  return <div className="modal-layer" role="presentation"><div className="modal" role="dialog" aria-modal="true" aria-labelledby="action-title">
    <header><div><p>Managed firewall rule</p><h2 id="action-title">Firewall action</h2></div><button className="icon-button" onClick={onClose} aria-label="Close"><X /></button></header>
    {!agent.applyEnabled ? <div className="dry-run-note"><CircleAlert /><span>This server is observe-only. The action will be validated and audited without changing nftables.</span></div> : null}
    <label>Resource</label><div className="segmented"><button className={resource === "ip" ? "active" : ""} onClick={() => { setResource("ip"); setTarget(""); }}><Network />IP address</button><button className={resource === "port" ? "active" : ""} onClick={() => { setResource("port"); setTarget(""); if (ttl === 0) setTTL(3600); }}><TerminalSquare />TCP port</button></div>
    <label>Operation</label><div className="segmented"><button className={operation === "block" ? "active" : ""} onClick={() => setOperation("block")}><Ban />Block</button><button className={operation === "unblock" ? "active" : ""} onClick={() => setOperation("unblock")}><ShieldCheck />Unblock</button></div>
    <label htmlFor="target">{resource === "ip" ? "IPv4 address" : "Port number"}</label><input id="target" value={target} onChange={event => setTarget(event.target.value.trim())} placeholder={resource === "ip" ? "203.0.113.10" : "8080"} inputMode={resource === "port" ? "numeric" : "text"} />
    {invalidPort ? <p className="field-error">SSH port 22 is protected and cannot be blocked.</p> : null}
    <label htmlFor="ttl">Block duration</label><select id="ttl" value={ttl} onChange={event => setTTL(Number(event.target.value))} disabled={operation === "unblock"}><option value={300}>5 minutes</option><option value={900}>15 minutes</option><option value={3600}>1 hour</option><option value={21600}>6 hours</option><option value={86400}>24 hours</option><option value={604800}>7 days</option><option value={2592000}>30 days</option>{resource === "ip" ? <option value={0}>Permanent</option> : null}</select>
    <div className="safety-note"><Clock3 /><p><b>Lockout protection.</b> The current operator IP, local addresses and management ports cannot be blocked.</p></div>
    <footer><button className="secondary" onClick={onClose}>Cancel</button><button className="primary danger" disabled={busy || !target || invalidPort} onClick={() => onSubmit({ type, target, ttlSeconds: operation === "unblock" ? 60 : ttl })}>{busy ? "Queuing..." : agent.applyEnabled ? "Queue action" : "Queue dry run"}</button></footer>
  </div></div>;
}

function InstallDialog({ onClose }: { onClose: () => void }) {
  const [command, setCommand] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  useEffect(() => { void api<{ command: string }>("install-command").then(result => setCommand(result.command)).catch(reason => setError(reason instanceof Error ? reason.message : "Could not create install command")); }, []);
  async function copyCommand() { if (!command) return; await navigator.clipboard.writeText(command); setCopied(true); setTimeout(() => setCopied(false), 1800); }
  return <div className="modal-layer" role="presentation"><div className="modal install-modal" role="dialog" aria-modal="true" aria-labelledby="install-title">
    <header><div><p>Enroll an Ubuntu server</p><h2 id="install-title">Install Morrow Warden</h2></div><button className="icon-button" onClick={onClose} aria-label="Close"><X /></button></header>
    <div className="install-body"><div className="install-steps"><span>1</span><p><b>Open a root shell</b> on the target Ubuntu server.</p><span>2</span><p><b>Run the generated command.</b> The release checksum is verified before installation.</p><span>3</span><p><b>Wait for enrollment.</b> New agents start in observe-only mode.</p></div>
      {error ? <div className="dry-run-note"><CircleAlert /><span>{error}</span></div> : <div className="command-box"><code>{command || "Generating secure install command..."}</code><button onClick={() => void copyCommand()} disabled={!command} aria-label="Copy install command"><Copy />{copied ? "Copied" : "Copy"}</button></div>}
      <div className="safety-note"><ShieldCheck /><p><b>Safe default.</b> Add <code>--apply</code> only after the management route is confirmed.</p></div>
    </div><footer><button className="secondary" onClick={onClose}>Close</button></footer>
  </div></div>;
}

function Empty({ title, text }: { title: string; text: string }) { return <div className="empty"><span><Database /></span><b>{title}</b><p>{text}</p></div>; }
