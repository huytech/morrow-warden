package model

import "time"

const Version = "0.1.0"

type Port struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Process  string `json:"process,omitempty"`
}

type Agent struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Hostname        string    `json:"hostname"`
	OS              string    `json:"os"`
	Kernel          string    `json:"kernel"`
	Arch            string    `json:"arch"`
	Version         string    `json:"version"`
	FirewallBackend string    `json:"firewallBackend"`
	ApplyEnabled    bool      `json:"applyEnabled"`
	CPUCount        int       `json:"cpuCount"`
	Load1           float64   `json:"load1"`
	MemoryUsedPct   float64   `json:"memoryUsedPct"`
	UptimeSeconds   int64     `json:"uptimeSeconds"`
	FailedSSH24h    int       `json:"failedSsh24h"`
	SuspiciousCount int       `json:"suspiciousCount"`
	OpenPorts       []Port    `json:"openPorts"`
	LastSeen        time.Time `json:"lastSeen"`
	FirstSeen       time.Time `json:"firstSeen"`
	Status          string    `json:"status"`
}

type Heartbeat struct {
	Name            string  `json:"name"`
	Hostname        string  `json:"hostname"`
	OS              string  `json:"os"`
	Kernel          string  `json:"kernel"`
	Arch            string  `json:"arch"`
	Version         string  `json:"version"`
	FirewallBackend string  `json:"firewallBackend"`
	ApplyEnabled    bool    `json:"applyEnabled"`
	CPUCount        int     `json:"cpuCount"`
	Load1           float64 `json:"load1"`
	MemoryUsedPct   float64 `json:"memoryUsedPct"`
	UptimeSeconds   int64   `json:"uptimeSeconds"`
	FailedSSH24h    int     `json:"failedSsh24h"`
	SuspiciousCount int     `json:"suspiciousCount"`
	OpenPorts       []Port  `json:"openPorts"`
}

type Action struct {
	ID         string     `json:"id"`
	AgentID    string     `json:"agentId"`
	Type       string     `json:"type"`
	Target     string     `json:"target"`
	TTLSeconds int        `json:"ttlSeconds"`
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
