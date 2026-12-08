package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
)

type snapshot struct {
	Agents              map[string]model.Agent                  `json:"agents"`
	Tokens              map[string]string                       `json:"tokens"`
	Actions             map[string]model.Action                 `json:"actions"`
	Events              []model.Event                           `json:"events"`
	Threats             map[string]map[string]model.ThreatActor `json:"threats,omitempty"`
	ThreatSeen          map[string]map[string]time.Time         `json:"threatSeen,omitempty"`
	SSHThreatCounters   map[string]map[string]int               `json:"sshThreatCounters,omitempty"`
	AutoDefensePolicies map[string]model.AutoDefensePolicy      `json:"autoDefensePolicies,omitempty"`
	TrustedOperatorIPs  map[string]time.Time                    `json:"trustedOperatorIps,omitempty"`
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
	s := &Store{path: path, data: snapshot{Agents: map[string]model.Agent{}, Tokens: map[string]string{}, Actions: map[string]model.Action{}, Threats: map[string]map[string]model.ThreatActor{}, ThreatSeen: map[string]map[string]time.Time{}, SSHThreatCounters: map[string]map[string]int{}, AutoDefensePolicies: map[string]model.AutoDefensePolicy{}, TrustedOperatorIPs: map[string]time.Time{}}}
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
	if s.data.Threats == nil {
		s.data.Threats = map[string]map[string]model.ThreatActor{}
	}
	if s.data.ThreatSeen == nil {
		s.data.ThreatSeen = map[string]map[string]time.Time{}
	}
	if s.data.SSHThreatCounters == nil {
		s.data.SSHThreatCounters = map[string]map[string]int{}
	}
	if s.data.AutoDefensePolicies == nil {
		s.data.AutoDefensePolicies = map[string]model.AutoDefensePolicy{}
	}
	if s.data.TrustedOperatorIPs == nil {
		s.data.TrustedOperatorIPs = map[string]time.Time{}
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
	agent.FirewallRules, agent.SecurityChecks, agent.FailedServices = s.overlayManagedFirewallRulesLocked(id, hb.FirewallRules), hb.SecurityChecks, hb.FailedServices
	hb.FirewallRules = agent.FirewallRules
	agent.WebRuntimes, agent.WebSecurityChecks, agent.WAF, agent.WAFEvents = hb.WebRuntimes, hb.WebSecurityChecks, hb.WAF, hb.WAFEvents
	agent.WebSites = hb.WebSites
	s.updateThreatsLocked(id, &agent, hb)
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

func (s *Store) overlayManagedFirewallRulesLocked(agentID string, reported []model.FirewallRule) []model.FirewallRule {
	values := append([]model.FirewallRule(nil), reported...)
	latest := map[string]model.Action{}
	for _, action := range s.data.Actions {
		if action.AgentID != agentID || action.Status != "completed" || action.FinishedAt == nil {
			continue
		}
		if action.Type != "block_ip" && action.Type != "unblock_ip" && action.Type != "block_port" && action.Type != "unblock_port" {
			continue
		}
		key := strings.TrimPrefix(strings.TrimPrefix(action.Type, "block_"), "unblock_") + ":" + action.Target
		if current, ok := latest[key]; !ok || current.FinishedAt.Before(*action.FinishedAt) || (current.FinishedAt.Equal(*action.FinishedAt) && strings.HasPrefix(action.Type, "unblock_")) {
			latest[key] = action
		}
	}
	now := time.Now().UTC()
	for _, action := range latest {
		kind := strings.TrimPrefix(strings.TrimPrefix(action.Type, "block_"), "unblock_")
		if strings.HasPrefix(action.Type, "unblock_") {
			filtered := values[:0]
			for _, rule := range values {
				if rule.Kind != kind || rule.Target != action.Target {
					filtered = append(filtered, rule)
				}
			}
			values = filtered
			continue
		}
		reported := false
		for _, rule := range values {
			if rule.Kind == kind && rule.Target == action.Target {
				reported = true
				break
			}
		}
		if reported {
			continue
		}
		permanent := action.TTLSeconds == 0
		if !permanent && action.FinishedAt.Add(time.Duration(action.TTLSeconds)*time.Second).Before(now) {
			continue
		}
		expires := "refreshing"
		if permanent {
			expires = ""
		}
		values = append(values, model.FirewallRule{Kind: kind, Target: action.Target, ExpiresIn: expires, Permanent: permanent})
	}
	return values
}

func (s *Store) updateThreatsLocked(agentID string, agent *model.Agent, hb model.Heartbeat) {
	actors := s.data.Threats[agentID]
	if actors == nil {
		actors = map[string]model.ThreatActor{}
		s.data.Threats[agentID] = actors
	}
	seen := s.data.ThreatSeen[agentID]
	if seen == nil {
		seen = map[string]time.Time{}
		s.data.ThreatSeen[agentID] = seen
	}
	counters := s.data.SSHThreatCounters[agentID]
	if counters == nil {
		counters = map[string]int{}
		s.data.SSHThreatCounters[agentID] = counters
	}
	now := time.Now().UTC()
	agent.AutoDefense = s.data.AutoDefensePolicies[agentID]
	for _, source := range hb.FailedSSHSources {
		previous := counters[source.IP]
		delta := source.Attempts - previous
		if delta < 0 {
			delta = source.Attempts
		}
		if delta > 0 {
			mergeThreatActor(actors, model.ThreatSignal{Time: now, IP: source.IP, Source: "ssh", Category: "ssh_bruteforce", Count: delta})
		}
		counters[source.IP] = source.Attempts
	}
	for _, event := range hb.WAFEvents {
		id := "waf:" + event.ID
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = event.Time
		mergeThreatActor(actors, model.ThreatSignal{ID: id, Time: event.Time, IP: event.ClientIP, Source: "waf", Category: classifyWAFThreat(event), Host: event.Host, Path: event.URI, Count: 1})
	}
	for _, signal := range hb.ThreatSignals {
		if signal.ID == "" {
			continue
		}
		if _, ok := seen[signal.ID]; ok {
			continue
		}
		seen[signal.ID] = signal.Time
		mergeThreatActor(actors, signal)
	}
	cutoff := now.Add(-30 * 24 * time.Hour)
	for id, when := range seen {
		if when.Before(cutoff) {
			delete(seen, id)
		}
	}
	blocked := map[string]model.FirewallRule{}
	for _, rule := range hb.FirewallRules {
		if rule.Kind == "ip" {
			blocked[rule.Target] = rule
		}
	}
	values := make([]model.ThreatActor, 0, len(actors))
	for ip, actor := range actors {
		rule, ok := blocked[ip]
		actor.Blocked, actor.BlockExpiresIn, actor.Permanent = ok, rule.ExpiresIn, rule.Permanent
		if !ok {
			actor.AutoBlocked = false
		}
		actors[ip] = actor
	}
	if agent.AutoDefense.Enabled && agent.ApplyEnabled {
		s.evaluateAutoDefenseLocked(agentID, actors, blocked, now)
	}
	for _, actor := range actors {
		values = append(values, actor)
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].Blocked != values[j].Blocked {
			return values[i].Blocked
		}
		if values[i].Score != values[j].Score {
			return values[i].Score > values[j].Score
		}
		return values[i].LastSeen.After(values[j].LastSeen)
	})
	if len(values) > 250 {
		values = values[:250]
	}
	agent.ThreatActors = values
}

func mergeThreatActor(actors map[string]model.ThreatActor, signal model.ThreatSignal) {
	if signal.IP == "" {
		return
	}
	count := signal.Count
	if count < 1 {
		count = 1
	}
	when := signal.Time
	if when.IsZero() {
		when = time.Now().UTC()
	}
	actor := actors[signal.IP]
	if actor.IP == "" {
		actor.IP, actor.FirstSeen = signal.IP, when
	}
	if actor.FirstSeen.IsZero() || when.Before(actor.FirstSeen) {
		actor.FirstSeen = when
	}
	if actor.LastSeen.IsZero() || when.After(actor.LastSeen) {
		actor.LastSeen = when
		actor.LastPath = signal.Path
	}
	if actor.WindowStartedAt.IsZero() || when.Sub(actor.WindowStartedAt) >= 10*time.Minute || when.Before(actor.WindowStartedAt) {
		actor.WindowStartedAt, actor.RecentAttempts, actor.RecentByCategory = when, 0, map[string]int{}
	}
	actor.Attempts += count
	actor.RecentAttempts += count
	if actor.RecentByCategory == nil {
		actor.RecentByCategory = map[string]int{}
	}
	actor.RecentByCategory[signal.Category] += count
	actor.Score += threatWeight(signal.Category) * count
	if actor.Score > 100 {
		actor.Score = 100
	}
	actor.Sources = appendUnique(actor.Sources, signal.Source)
	actor.Categories = appendUnique(actor.Categories, signal.Category)
	actor.Hosts = appendUnique(actor.Hosts, signal.Host)
	actors[signal.IP] = actor
}

func (s *Store) evaluateAutoDefenseLocked(agentID string, actors map[string]model.ThreatActor, blocked map[string]model.FirewallRule, now time.Time) {
	for ip, actor := range actors {
		if _, ok := blocked[ip]; ok || s.operatorTrustedLocked(ip, now) || !autoDefenseTriggered(actor) || s.firewallActionPendingLocked(agentID, ip) {
			continue
		}
		ttl := progressiveBanTTL(actor.BanCount)
		action := model.Action{ID: "act_" + token(8), AgentID: agentID, Type: "block_ip", Target: ip, TTLSeconds: ttl, Automated: true, Status: "queued", CreatedAt: now}
		s.data.Actions[action.ID] = action
		actor.RecentAttempts, actor.RecentByCategory, actor.WindowStartedAt = 0, map[string]int{}, now
		actors[ip] = actor
		s.addEventLocked(model.Event{AgentID: agentID, Severity: "warning", Type: "threat.auto_block_queued", Message: "Automatic IP block queued", Metadata: map[string]any{"target": ip, "ttlSeconds": ttl, "banCount": actor.BanCount, "categories": actor.Categories}})
	}
}

func (s *Store) operatorTrustedLocked(ip string, now time.Time) bool {
	seen, ok := s.data.TrustedOperatorIPs[ip]
	return ok && now.Sub(seen) < 30*24*time.Hour
}

func (s *Store) firewallActionPendingLocked(agentID, ip string) bool {
	for _, action := range s.data.Actions {
		if action.AgentID == agentID && action.Target == ip && action.Type == "block_ip" && (action.Status == "queued" || action.Status == "running") {
			return true
		}
	}
	return false
}

func autoDefenseTriggered(actor model.ThreatActor) bool {
	for category, attempts := range actor.RecentByCategory {
		if attempts >= autoDefenseThreshold(category) {
			return true
		}
	}
	return false
}

func autoDefenseThreshold(category string) int {
	switch category {
	case "webshell_probe":
		return 1
	case "sensitive_file_probe":
		return 3
	case "waf_exploit", "wordpress_user_enum":
		return 5
	case "wordpress_login":
		return 10
	case "wordpress_xmlrpc":
		return 15
	case "ssh_bruteforce", "waf_scan":
		return 20
	default:
		return 20
	}
}

func progressiveBanTTL(previousBans int) int {
	values := []int{900, 3600, 21600, 86400, 604800, 2592000}
	if previousBans < 0 {
		previousBans = 0
	}
	if previousBans >= len(values) {
		return values[len(values)-1]
	}
	return values[previousBans]
}

func appendUnique(values []string, value string) []string {
	if value == "" {
		return values
	}
	for _, current := range values {
		if current == value {
			return values
		}
	}
	values = append(values, value)
	sort.Strings(values)
	return values
}

func threatWeight(category string) int {
	switch category {
	case "webshell_probe":
		return 12
	case "sensitive_file_probe":
		return 8
	case "wordpress_login", "wordpress_xmlrpc", "wordpress_user_enum":
		return 4
	case "waf_exploit":
		return 6
	default:
		return 2
	}
}

func classifyWAFThreat(event model.WAFEvent) string {
	value := strings.ToLower(event.URI + " " + strings.Join(event.Messages, " "))
	switch {
	case strings.Contains(value, "shell") || strings.Contains(value, "cache.php") || strings.Contains(value, "wso.php"):
		return "webshell_probe"
	case strings.Contains(value, ".env") || strings.Contains(value, ".git") || strings.Contains(value, "phpinfo") || strings.Contains(value, "wp-config"):
		return "sensitive_file_probe"
	case len(event.RuleIDs) > 0:
		return "waf_exploit"
	default:
		return "waf_scan"
	}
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

func (s *Store) SetAutoDefense(agentID string, policy model.AutoDefensePolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	agent, ok := s.data.Agents[agentID]
	if !ok {
		return os.ErrNotExist
	}
	s.data.AutoDefensePolicies[agentID] = policy
	agent.AutoDefense = policy
	s.data.Agents[agentID] = agent
	s.addEventLocked(model.Event{AgentID: agentID, Severity: "info", Type: "threat.auto_defense_configured", Message: "Automatic threat blocking updated", Metadata: map[string]any{"enabled": policy.Enabled}})
	return s.persistLocked()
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
	if result.Status == "completed" {
		s.applyCompletedFirewallActionLocked(action)
	}
	severity := "info"
	if result.Status == "failed" {
		severity = "critical"
	}
	s.addEventLocked(model.Event{AgentID: agentID, Severity: severity, Type: "action." + result.Status, Message: action.Type + " " + result.Status, Metadata: map[string]any{"target": action.Target, "detail": result.Message}})
	return s.persistLocked()
}

func (s *Store) applyCompletedFirewallActionLocked(action model.Action) {
	agent, ok := s.data.Agents[action.AgentID]
	if !ok {
		return
	}
	kind := ""
	switch action.Type {
	case "block_ip", "unblock_ip":
		kind = "ip"
	case "block_port", "unblock_port":
		kind = "port"
	default:
		return
	}
	filtered := make([]model.FirewallRule, 0, len(agent.FirewallRules)+1)
	for _, rule := range agent.FirewallRules {
		if rule.Kind != kind || rule.Target != action.Target {
			filtered = append(filtered, rule)
		}
	}
	blocked := strings.HasPrefix(action.Type, "block_")
	if blocked {
		expires := "refreshing"
		if action.TTLSeconds == 0 {
			expires = ""
		}
		filtered = append(filtered, model.FirewallRule{Kind: kind, Target: action.Target, ExpiresIn: expires, Permanent: action.TTLSeconds == 0})
	}
	agent.FirewallRules = filtered
	for index := range agent.ThreatActors {
		if agent.ThreatActors[index].IP != action.Target {
			continue
		}
		actor := &agent.ThreatActors[index]
		actor.Blocked, actor.Permanent, actor.AutoBlocked = blocked, action.TTLSeconds == 0 && blocked, action.Automated && blocked
		actor.BlockExpiresIn = ""
		if blocked {
			actor.BanCount++
			actor.Blacklisted = actor.BanCount >= 3
			now := time.Now().UTC()
			actor.LastBanAt = &now
			if !actor.Permanent {
				actor.BlockExpiresIn = "refreshing"
			}
		}
		if actorMap := s.data.Threats[action.AgentID]; actorMap != nil {
			actorMap[action.Target] = *actor
		}
	}
	s.data.Agents[action.AgentID] = agent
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
	if event.Type == "auth.login_succeeded" {
		if ip, ok := event.Metadata["ip"].(string); ok && strings.TrimSpace(ip) != "" {
			s.data.TrustedOperatorIPs[strings.TrimSpace(ip)] = time.Now().UTC()
		}
	}
	s.addEventLocked(event)
	return s.persistLocked()
}
