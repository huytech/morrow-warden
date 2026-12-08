package model

import "time"

const Version = "0.8.1"

type Port struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Process  string `json:"process,omitempty"`
}

type SSHSource struct {
	IP       string `json:"ip"`
	Attempts int    `json:"attempts"`
}

type SuspiciousProcess struct {
	PID        int    `json:"pid"`
	Executable string `json:"executable"`
	Reason     string `json:"reason"`
}

type FirewallRule struct {
	Kind      string `json:"kind"`
	Target    string `json:"target"`
	ExpiresIn string `json:"expiresIn,omitempty"`
	Permanent bool   `json:"permanent,omitempty"`
}

type ThreatSignal struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	IP       string    `json:"ip"`
	Source   string    `json:"source"`
	Category string    `json:"category"`
	Host     string    `json:"host,omitempty"`
	Path     string    `json:"path,omitempty"`
	Count    int       `json:"count,omitempty"`
}

type ThreatActor struct {
	IP               string         `json:"ip"`
	Attempts         int            `json:"attempts"`
	RecentAttempts   int            `json:"recentAttempts"`
	RecentByCategory map[string]int `json:"recentByCategory,omitempty"`
	Score            int            `json:"score"`
	Sources          []string       `json:"sources"`
	Categories       []string       `json:"categories"`
	Hosts            []string       `json:"hosts,omitempty"`
	FirstSeen        time.Time      `json:"firstSeen"`
	LastSeen         time.Time      `json:"lastSeen"`
	WindowStartedAt  time.Time      `json:"windowStartedAt,omitempty"`
	LastPath         string         `json:"lastPath,omitempty"`
	Blocked          bool           `json:"blocked"`
	BlockExpiresIn   string         `json:"blockExpiresIn,omitempty"`
	Permanent        bool           `json:"permanent,omitempty"`
	BanCount         int            `json:"banCount"`
	AutoBlocked      bool           `json:"autoBlocked,omitempty"`
	Blacklisted      bool           `json:"blacklisted,omitempty"`
	LastBanAt        *time.Time     `json:"lastBanAt,omitempty"`
}

type AutoDefensePolicy struct {
	Enabled bool `json:"enabled"`
}

type SecurityCheck struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type WAFExclusion struct {
	Host    string `json:"host"`
	Path    string `json:"path,omitempty"`
	RuleIDs []int  `json:"ruleIds"`
	Target  string `json:"target,omitempty"`
}

type WAFConfig struct {
	Enabled             bool           `json:"enabled"`
	Mode                string         `json:"mode"`
	Scope               string         `json:"scope"`
	Sites               []string       `json:"sites,omitempty"`
	ParanoiaLevel       int            `json:"paranoiaLevel"`
	InboundThreshold    int            `json:"inboundThreshold"`
	OutboundThreshold   int            `json:"outboundThreshold"`
	RequestBodyLimitMB  int            `json:"requestBodyLimitMb"`
	ResponseInspection  bool           `json:"responseInspection"`
	AuditLogging        bool           `json:"auditLogging"`
	TrustedIPs          []string       `json:"trustedIps,omitempty"`
	ExcludedRuleIDs     []int          `json:"excludedRuleIds,omitempty"`
	Exclusions          []WAFExclusion `json:"exclusions,omitempty"`
	BlockKnownScanner   bool           `json:"blockKnownScanner"`
	BlockUploadProgress bool           `json:"blockUploadProgress"`
	DetectPHPLeaks      bool           `json:"detectPhpLeaks"`
}

type WAFStatus struct {
	Installed            bool           `json:"installed"`
	Engine               string         `json:"engine,omitempty"`
	CRS                  string         `json:"crs,omitempty"`
	Enabled              bool           `json:"enabled"`
	Mode                 string         `json:"mode,omitempty"`
	Scope                string         `json:"scope,omitempty"`
	Sites                []string       `json:"sites,omitempty"`
	AvailableSites       []string       `json:"availableSites,omitempty"`
	ParanoiaLevel        int            `json:"paranoiaLevel,omitempty"`
	InboundThreshold     int            `json:"inboundThreshold,omitempty"`
	OutboundThreshold    int            `json:"outboundThreshold,omitempty"`
	RequestBodyLimitMB   int            `json:"requestBodyLimitMb,omitempty"`
	ResponseInspection   bool           `json:"responseInspection"`
	AuditLogging         bool           `json:"auditLogging"`
	TrustedIPs           []string       `json:"trustedIps,omitempty"`
	ExcludedRuleIDs      []int          `json:"excludedRuleIds,omitempty"`
	Exclusions           []WAFExclusion `json:"exclusions,omitempty"`
	BlockKnownScanner    bool           `json:"blockKnownScanner"`
	BlockUploadProgress  bool           `json:"blockUploadProgress"`
	DetectPHPLeaks       bool           `json:"detectPhpLeaks"`
	PHP2ShellDirectRules bool           `json:"php2shellDirectRules"`
	CRSLatest            string         `json:"crsLatest,omitempty"`
	CRSUpdateAvailable   bool           `json:"crsUpdateAvailable"`
	CRSLastChecked       time.Time      `json:"crsLastChecked,omitempty"`
	CRSUpdateError       string         `json:"crsUpdateError,omitempty"`
	UpdatedAt            time.Time      `json:"updatedAt,omitempty"`
}

type WAFEvent struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Blocked  bool      `json:"blocked"`
	Host     string    `json:"host"`
	URI      string    `json:"uri"`
	ClientIP string    `json:"clientIp"`
	RuleIDs  []int     `json:"ruleIds"`
	Messages []string  `json:"messages"`
}

type WebRuntime struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
	Service string `json:"service,omitempty"`
	Path    string `json:"path,omitempty"`
}

type WebSitePolicy struct {
	Host              string    `json:"host"`
	Server            string    `json:"server"`
	ServerVersion     string    `json:"serverVersion,omitempty"`
	ServerActive      bool      `json:"serverActive"`
	Aliases           []string  `json:"aliases,omitempty"`
	PHP               bool      `json:"php"`
	Supported         bool      `json:"supported"`
	Mode              string    `json:"mode"`
	RequestsPerSec    int       `json:"requestsPerSec"`
	Burst             int       `json:"burst"`
	Connections       int       `json:"connections"`
	Cache             string    `json:"cache"`
	CacheMaxMB        int       `json:"cacheMaxMb"`
	ExposeCacheHeader bool      `json:"exposeCacheHeader"`
	UpdatedAt         time.Time `json:"updatedAt,omitempty"`
}

type ServiceStatus struct {
	Name        string `json:"name"`
	State       string `json:"state"`
	Description string `json:"description,omitempty"`
}

type Agent struct {
	ID                  string              `json:"id"`
	Name                string              `json:"name"`
	Hostname            string              `json:"hostname"`
	OS                  string              `json:"os"`
	Kernel              string              `json:"kernel"`
	Arch                string              `json:"arch"`
	Version             string              `json:"version"`
	FirewallBackend     string              `json:"firewallBackend"`
	ApplyEnabled        bool                `json:"applyEnabled"`
	CPUCount            int                 `json:"cpuCount"`
	Load1               float64             `json:"load1"`
	MemoryUsedPct       float64             `json:"memoryUsedPct"`
	UptimeSeconds       int64               `json:"uptimeSeconds"`
	FailedSSH24h        int                 `json:"failedSsh24h"`
	SuspiciousCount     int                 `json:"suspiciousCount"`
	DiskUsedPct         float64             `json:"diskUsedPct"`
	RebootRequired      bool                `json:"rebootRequired"`
	FailedSSHSources    []SSHSource         `json:"failedSshSources"`
	SuspiciousProcesses []SuspiciousProcess `json:"suspiciousProcesses"`
	FirewallRules       []FirewallRule      `json:"firewallRules"`
	SecurityChecks      []SecurityCheck     `json:"securityChecks"`
	FailedServices      []ServiceStatus     `json:"failedServices"`
	WebRuntimes         []WebRuntime        `json:"webRuntimes"`
	WebSecurityChecks   []SecurityCheck     `json:"webSecurityChecks"`
	WAF                 *WAFStatus          `json:"waf,omitempty"`
	WAFEvents           []WAFEvent          `json:"wafEvents"`
	ThreatActors        []ThreatActor       `json:"threatActors"`
	AutoDefense         AutoDefensePolicy   `json:"autoDefense"`
	WebSites            []WebSitePolicy     `json:"webSites"`
	OpenPorts           []Port              `json:"openPorts"`
	LastSeen            time.Time           `json:"lastSeen"`
	FirstSeen           time.Time           `json:"firstSeen"`
	Status              string              `json:"status"`
}

type Heartbeat struct {
	Name                string              `json:"name"`
	Hostname            string              `json:"hostname"`
	OS                  string              `json:"os"`
	Kernel              string              `json:"kernel"`
	Arch                string              `json:"arch"`
	Version             string              `json:"version"`
	FirewallBackend     string              `json:"firewallBackend"`
	ApplyEnabled        bool                `json:"applyEnabled"`
	CPUCount            int                 `json:"cpuCount"`
	Load1               float64             `json:"load1"`
	MemoryUsedPct       float64             `json:"memoryUsedPct"`
	UptimeSeconds       int64               `json:"uptimeSeconds"`
	FailedSSH24h        int                 `json:"failedSsh24h"`
	SuspiciousCount     int                 `json:"suspiciousCount"`
	DiskUsedPct         float64             `json:"diskUsedPct"`
	RebootRequired      bool                `json:"rebootRequired"`
	FailedSSHSources    []SSHSource         `json:"failedSshSources"`
	SuspiciousProcesses []SuspiciousProcess `json:"suspiciousProcesses"`
	FirewallRules       []FirewallRule      `json:"firewallRules"`
	SecurityChecks      []SecurityCheck     `json:"securityChecks"`
	FailedServices      []ServiceStatus     `json:"failedServices"`
	WebRuntimes         []WebRuntime        `json:"webRuntimes"`
	WebSecurityChecks   []SecurityCheck     `json:"webSecurityChecks"`
	WAF                 *WAFStatus          `json:"waf,omitempty"`
	WAFEvents           []WAFEvent          `json:"wafEvents"`
	ThreatSignals       []ThreatSignal      `json:"threatSignals"`
	WebSites            []WebSitePolicy     `json:"webSites"`
	OpenPorts           []Port              `json:"openPorts"`
}

type Action struct {
	ID         string     `json:"id"`
	AgentID    string     `json:"agentId"`
	Type       string     `json:"type"`
	Target     string     `json:"target"`
	TTLSeconds int        `json:"ttlSeconds"`
	Automated  bool       `json:"automated,omitempty"`
	Status     string     `json:"status"`
	Message    string     `json:"message,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
}

type Event struct {
	ID        string         `json:"id"`
	AgentID   string         `json:"agentId,omitempty"`
	Severity  string         `json:"severity"`
	Type      string         `json:"type"`
	Message   string         `json:"message"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	CreatedAt time.Time      `json:"createdAt"`
}

type Overview struct {
	TotalAgents       int     `json:"totalAgents"`
	OnlineAgents      int     `json:"onlineAgents"`
	OpenPorts         int     `json:"openPorts"`
	FailedSSH24h      int     `json:"failedSsh24h"`
	SuspiciousSignals int     `json:"suspiciousSignals"`
	AverageMemory     float64 `json:"averageMemory"`
}

type EnrollRequest struct {
	Token    string `json:"token"`
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
}

type EnrollResponse struct {
	AgentID    string `json:"agentId"`
	AgentToken string `json:"agentToken"`
	Version    string `json:"version"`
}

type ActionRequest struct {
	Type       string `json:"type"`
	Target     string `json:"target"`
	TTLSeconds int    `json:"ttlSeconds"`
}

type ActionResult struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

type AuthEventRequest struct {
	Success  bool   `json:"success"`
	IP       string `json:"ip"`
	Username string `json:"username"`
}
