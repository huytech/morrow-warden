package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
)

type snapshot struct {
	Agents  map[string]model.Agent  `json:"agents"`
	Tokens  map[string]string       `json:"tokens"`
	Actions map[string]model.Action `json:"actions"`
	Events  []model.Event           `json:"events"`
}

var (
	ErrActionAlreadyActive = errors.New("matching firewall rule is already active")
	ErrActionPending       = errors.New("matching firewall action is already pending")
)

type Store struct {
	mu   sync.RWMutex
	path string
	data snapshot
}

func New(path string) (*Store, error) {
	s := &Store{path: path, data: snapshot{Agents: map[string]model.Agent{}, Tokens: map[string]string{}, Actions: map[string]model.Action{}}}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		backup, backupErr := os.ReadFile(path + ".bak")
		if backupErr != nil || json.Unmarshal(backup, &s.data) != nil {
			return nil, err
		}
	}
	if s.data.Agents == nil {
		s.data.Agents = map[string]model.Agent{}
	}
	if s.data.Tokens == nil {
		s.data.Tokens = map[string]string{}
	}
	if s.data.Actions == nil {
		s.data.Actions = map[string]model.Action{}
	}
	return s, nil
}

func token(bytes int) string {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		panic(err)
	}
	return hex.EncodeToString(value)
}

func (s *Store) persistLocked() error {
	if s.path == "" {
		return nil
	}
	directory := filepath.Dir(s.path)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".next"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	backupNext := s.path + ".bak.next"
	_ = os.Remove(backupNext)
	if err := os.Link(s.path, backupNext); err == nil {
		_ = os.Rename(backupNext, s.path+".bak")
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if dir, err := os.Open(directory); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func (s *Store) Enroll(name, hostname string) (model.Agent, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	agent := model.Agent{ID: "agt_" + token(8), Name: name, Hostname: hostname, Status: "online", FirstSeen: now, LastSeen: now}
	agentToken := "wrd_" + token(24)
	s.data.Agents[agent.ID] = agent
	s.data.Tokens[agentToken] = agent.ID
	s.addEventLocked(model.Event{AgentID: agent.ID, Severity: "info", Type: "agent.enrolled", Message: "Agent enrolled"})
	return agent, agentToken, s.persistLocked()
}

func (s *Store) AgentForToken(value string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.data.Tokens[value]
	return id, ok
}

func (s *Store) Heartbeat(id string, hb model.Heartbeat) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	agent, ok := s.data.Agents[id]
	if !ok {
		return os.ErrNotExist
	}
	hadHeartbeat := agent.Version != ""
	previousSSH, previousSuspicious, previousFailedServices := agent.FailedSSH24h, agent.SuspiciousCount, len(agent.FailedServices)
	previousWebFailures := webFailureCount(agent.WebRuntimes, agent.WebSecurityChecks)
	agent.Name, agent.Hostname, agent.OS, agent.Kernel, agent.Arch = hb.Name, hb.Hostname, hb.OS, hb.Kernel, hb.Arch
	agent.Version, agent.FirewallBackend, agent.ApplyEnabled = hb.Version, hb.FirewallBackend, hb.ApplyEnabled
	agent.CPUCount, agent.Load1, agent.MemoryUsedPct, agent.UptimeSeconds = hb.CPUCount, hb.Load1, hb.MemoryUsedPct, hb.UptimeSeconds
	agent.FailedSSH24h, agent.SuspiciousCount, agent.OpenPorts = hb.FailedSSH24h, hb.SuspiciousCount, hb.OpenPorts
	agent.DiskUsedPct, agent.RebootRequired = hb.DiskUsedPct, hb.RebootRequired
	agent.FailedSSHSources, agent.SuspiciousProcesses = hb.FailedSSHSources, hb.SuspiciousProcesses
	agent.FirewallRules, agent.SecurityChecks, agent.FailedServices = hb.FirewallRules, hb.SecurityChecks, hb.FailedServices
	agent.WebRuntimes, agent.WebSecurityChecks, agent.WAF, agent.WAFEvents = hb.WebRuntimes, hb.WebSecurityChecks, hb.WAF, hb.WAFEvents
	agent.WebSites = hb.WebSites
	agent.LastSeen, agent.Status = time.Now().UTC(), "online"
	s.data.Agents[id] = agent
	if hadHeartbeat && hb.FailedSSH24h >= previousSSH+10 {
		s.addEventLocked(model.Event{AgentID: id, Severity: "warning", Type: "threat.ssh_spike", Message: "SSH attack activity increased", Metadata: map[string]any{"attempts24h": hb.FailedSSH24h, "increase": hb.FailedSSH24h - previousSSH}})
	}
	if hb.SuspiciousCount > previousSuspicious {
		s.addEventLocked(model.Event{AgentID: id, Severity: "critical", Type: "threat.suspicious_process", Message: "Suspicious process detected", Metadata: map[string]any{"count": hb.SuspiciousCount}})
	}
	if len(hb.FailedServices) > 0 && previousFailedServices == 0 {
		s.addEventLocked(model.Event{AgentID: id, Severity: "critical", Type: "system.failed_service", Message: "Systemd service failure detected", Metadata: map[string]any{"count": len(hb.FailedServices)}})
	}
	if current := webFailureCount(hb.WebRuntimes, hb.WebSecurityChecks); hadHeartbeat && current > previousWebFailures {
		s.addEventLocked(model.Event{AgentID: id, Severity: "critical", Type: "web.runtime_risk", Message: "Web runtime security risk detected", Metadata: map[string]any{"findings": current}})
	}
	return s.persistLocked()
}

func webFailureCount(runtimes []model.WebRuntime, checks []model.SecurityCheck) int {
	count := 0
	for _, runtime := range runtimes {
		if runtime.Status == "fail" {
			count++
		}
	}
	for _, check := range checks {
		if check.Status == "fail" {
			count++
		}
	}
	return count
}

func (s *Store) Agents() []model.Agent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().UTC()
	values := make([]model.Agent, 0, len(s.data.Agents))
	for _, agent := range s.data.Agents {
		if now.Sub(agent.LastSeen) > 45*time.Second {
			agent.Status = "offline"
		}
		values = append(values, agent)
	}
	sort.Slice(values, func(i, j int) bool { return values[i].Name < values[j].Name })
	return values
}

func (s *Store) Overview() model.Overview {
	agents := s.Agents()
	result := model.Overview{TotalAgents: len(agents)}
	for _, agent := range agents {
		if agent.Status == "online" {
			result.OnlineAgents++
		}
		result.OpenPorts += len(agent.OpenPorts)
		result.FailedSSH24h += agent.FailedSSH24h
		result.SuspiciousSignals += agent.SuspiciousCount
		result.AverageMemory += agent.MemoryUsedPct
	}
	if len(agents) > 0 {
		result.AverageMemory /= float64(len(agents))
	}
	return result
}

func (s *Store) AddAction(agentID string, req model.ActionRequest) (model.Action, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	agent, ok := s.data.Agents[agentID]
	if !ok {
		return model.Action{}, os.ErrNotExist
	}
	if req.Type == "block_ip" || req.Type == "block_port" {
		kind := "ip"
		if req.Type == "block_port" {
			kind = "port"
		}
		for _, rule := range agent.FirewallRules {
			if rule.Kind == kind && rule.Target == req.Target {
				return model.Action{}, ErrActionAlreadyActive
			}
		}
	}
	for _, existing := range s.data.Actions {
		sameAction := existing.Type == req.Type && (existing.Target == req.Target || req.Type == "configure_waf")
		if existing.AgentID == agentID && sameAction && (existing.Status == "queued" || existing.Status == "running") {
			return model.Action{}, ErrActionPending
		}
	}
	action := model.Action{ID: "act_" + token(8), AgentID: agentID, Type: req.Type, Target: req.Target, TTLSeconds: req.TTLSeconds, Status: "queued", CreatedAt: time.Now().UTC()}
	s.data.Actions[action.ID] = action
	s.addEventLocked(model.Event{AgentID: agentID, Severity: "warning", Type: "action.queued", Message: req.Type + " queued", Metadata: map[string]any{"target": req.Target, "ttlSeconds": req.TTLSeconds}})
	return action, s.persistLocked()
}

func (s *Store) PendingActions() []model.Action {
	s.mu.RLock()
	defer s.mu.RUnlock()
	values := make([]model.Action, 0)
	for _, action := range s.data.Actions {
		if action.Status == "queued" || action.Status == "running" {
			values = append(values, action)
		}
	}
	sort.Slice(values, func(i, j int) bool { return values[i].CreatedAt.Before(values[j].CreatedAt) })
	return values
}

func (s *Store) NextAction(agentID string) *model.Action {
	s.mu.Lock()
	defer s.mu.Unlock()
	var selected *model.Action
	for _, value := range s.data.Actions {
		stale := value.Status == "running" && value.StartedAt != nil && time.Since(*value.StartedAt) > 2*time.Minute
		if value.AgentID != agentID || (value.Status != "queued" && !stale) {
			continue
		}
		copy := value
		if selected == nil || copy.CreatedAt.Before(selected.CreatedAt) {
			selected = &copy
		}
	}
	if selected == nil {
		return nil
	}
	now := time.Now().UTC()
	selected.Status = "running"
	selected.StartedAt = &now
	s.data.Actions[selected.ID] = *selected
	_ = s.persistLocked()
	return selected
}

func (s *Store) CompleteAction(agentID, actionID string, result model.ActionResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	action, ok := s.data.Actions[actionID]
	if !ok || action.AgentID != agentID {
		return os.ErrNotExist
	}
	if result.Status != "completed" && result.Status != "failed" {
		return errors.New("invalid action status")
	}
	now := time.Now().UTC()
	action.Status, action.Message, action.FinishedAt = result.Status, result.Message, &now
	s.data.Actions[actionID] = action
	severity := "info"
	if result.Status == "failed" {
		severity = "critical"
	}
	s.addEventLocked(model.Event{AgentID: agentID, Severity: severity, Type: "action." + result.Status, Message: action.Type + " " + result.Status, Metadata: map[string]any{"target": action.Target, "detail": result.Message}})
	return s.persistLocked()
}

func (s *Store) Events(limit int) []model.Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	start := len(s.data.Events) - limit
	if start < 0 {
		start = 0
	}
	values := append([]model.Event(nil), s.data.Events[start:]...)
	for i, j := 0, len(values)-1; i < j; i, j = i+1, j-1 {
		values[i], values[j] = values[j], values[i]
	}
	return values
}

func (s *Store) addEventLocked(event model.Event) {
	event.ID, event.CreatedAt = "evt_"+token(8), time.Now().UTC()
	s.data.Events = append(s.data.Events, event)
	if len(s.data.Events) > 2000 {
		s.data.Events = append([]model.Event(nil), s.data.Events[len(s.data.Events)-2000:]...)
	}
}

func (s *Store) RecordEvent(event model.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addEventLocked(event)
	return s.persistLocked()
}
