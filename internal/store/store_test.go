package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
)

func TestEnrollmentHeartbeatAndAction(t *testing.T) {
	s, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	agent, token, err := s.Enroll("Local server", "host-1")
	if err != nil || token == "" {
		t.Fatalf("enroll: %v", err)
	}
	if id, ok := s.AgentForToken(token); !ok || id != agent.ID {
		t.Fatal("token lookup failed")
	}
	if err := s.Heartbeat(agent.ID, model.Heartbeat{Name: "Local server", Hostname: "host-1", MemoryUsedPct: 42, OpenPorts: []model.Port{{Protocol: "tcp", Port: 443}}}); err != nil {
		t.Fatal(err)
	}
	if got := s.Overview(); got.OnlineAgents != 1 || got.OpenPorts != 1 {
		t.Fatalf("overview: %+v", got)
	}
	action, err := s.AddAction(agent.ID, model.ActionRequest{Type: "block_ip", Target: "192.0.2.1", TTLSeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	next := s.NextAction(agent.ID)
	if next == nil || next.ID != action.ID || next.Status != "running" {
		t.Fatalf("next action: %+v", next)
	}
	if err := s.CompleteAction(agent.ID, action.ID, model.ActionResult{Status: "completed", Message: "ok"}); err != nil {
		t.Fatal(err)
	}
	if len(s.Events(10)) < 3 {
		t.Fatal("expected audit events")
	}
}

func TestHeartbeatCreatesSecurityEventsOnNewSignals(t *testing.T) {
	s, _ := New("")
	agent, _, _ := s.Enroll("Server", "host")
	if err := s.Heartbeat(agent.ID, model.Heartbeat{Name: "Server", Hostname: "host", Version: "0.2.0", FailedSSH24h: 2}); err != nil {
		t.Fatal(err)
	}
	if err := s.Heartbeat(agent.ID, model.Heartbeat{Name: "Server", Hostname: "host", Version: "0.2.0", FailedSSH24h: 15, SuspiciousCount: 1, FailedServices: []model.ServiceStatus{{Name: "nginx.service", State: "failed"}}, WebRuntimes: []model.WebRuntime{{Kind: "PHP-FPM", Version: "7.4.33", Status: "fail"}}}); err != nil {
		t.Fatal(err)
	}
	events := s.Events(20)
	seen := map[string]bool{}
	for _, event := range events {
		seen[event.Type] = true
	}
	for _, kind := range []string{"threat.ssh_spike", "threat.suspicious_process", "system.failed_service", "web.runtime_risk"} {
		if !seen[kind] {
			t.Fatalf("missing event %s: %#v", kind, events)
		}
	}
}

func TestStoreRecoversFromBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "warden.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	agent, _, err := s.Enroll("Server", "host")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Heartbeat(agent.ID, model.Heartbeat{Name: "Server", Hostname: "host", Version: "0.2.0"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered.Agents()) != 1 {
		t.Fatalf("backup recovery lost agent: %#v", recovered.Agents())
	}
}

func TestAddActionRejectsDuplicatePendingAndActiveRules(t *testing.T) {
	s, _ := New("")
	agent, _, _ := s.Enroll("Server", "host")
	req := model.ActionRequest{Type: "block_ip", Target: "192.0.2.44", TTLSeconds: 300}
	if _, err := s.AddAction(agent.ID, req); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAction(agent.ID, req); !errors.Is(err, ErrActionPending) {
		t.Fatalf("expected pending conflict, got %v", err)
	}
	if len(s.PendingActions()) != 1 {
		t.Fatalf("expected one pending action, got %#v", s.PendingActions())
	}

	active, _, _ := s.Enroll("Active server", "active-host")
	if err := s.Heartbeat(active.ID, model.Heartbeat{Name: "Active server", Hostname: "active-host", FirewallRules: []model.FirewallRule{{Kind: "ip", Target: req.Target}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAction(active.ID, req); !errors.Is(err, ErrActionAlreadyActive) {
		t.Fatalf("expected active conflict, got %v", err)
	}
}

func TestHeartbeatAggregatesAndDeduplicatesThreatActors(t *testing.T) {
	s, _ := New("")
	agent, _, _ := s.Enroll("Server", "host")
	when := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	hb := model.Heartbeat{
		Name: "Server", Hostname: "host",
		FailedSSHSources: []model.SSHSource{{IP: "198.51.100.10", Attempts: 4}},
		ThreatSignals:    []model.ThreatSignal{{ID: "nginx:test", Time: when, IP: "198.51.100.10", Source: "nginx", Category: "wordpress_login", Host: "example.com", Path: "/wp-login.php"}},
		WAFEvents:        []model.WAFEvent{{ID: "waf-test", Time: when, ClientIP: "203.0.113.8", Host: "example.com", URI: "/.env", Blocked: true}},
	}
	if err := s.Heartbeat(agent.ID, hb); err != nil {
		t.Fatal(err)
	}
	if err := s.Heartbeat(agent.ID, hb); err != nil {
		t.Fatal(err)
	}
	agents := s.Agents()
	if len(agents) != 1 || len(agents[0].ThreatActors) != 2 {
		t.Fatalf("unexpected actors: %#v", agents)
	}
	var login model.ThreatActor
	for _, actor := range agents[0].ThreatActors {
		if actor.IP == "198.51.100.10" {
			login = actor
		}
	}
	if login.Attempts != 5 || len(login.Categories) != 2 {
		t.Fatalf("signal was not deduplicated: %#v", login)
	}

	hb.FirewallRules = []model.FirewallRule{{Kind: "ip", Target: "198.51.100.10", Permanent: true}}
	if err := s.Heartbeat(agent.ID, hb); err != nil {
		t.Fatal(err)
	}
	for _, actor := range s.Agents()[0].ThreatActors {
		if actor.IP == "198.51.100.10" && (!actor.Blocked || !actor.Permanent) {
			t.Fatalf("block state missing: %#v", actor)
		}
	}
}

func TestCompletedFirewallActionUpdatesAgentImmediately(t *testing.T) {
	s, _ := New("")
	agent, _, _ := s.Enroll("Server", "host")
	if err := s.Heartbeat(agent.ID, model.Heartbeat{Name: "Server", Hostname: "host", ThreatSignals: []model.ThreatSignal{{ID: "one", IP: "198.51.100.20", Source: "nginx", Category: "wordpress_login"}}}); err != nil {
		t.Fatal(err)
	}
	action, err := s.AddAction(agent.ID, model.ActionRequest{Type: "block_ip", Target: "198.51.100.20", TTLSeconds: 0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteAction(agent.ID, action.ID, model.ActionResult{Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	got := s.Agents()[0]
	if len(got.FirewallRules) != 1 || !got.FirewallRules[0].Permanent || !got.ThreatActors[0].Blocked {
		t.Fatalf("block was not reflected immediately: %#v", got)
	}
	if err := s.Heartbeat(agent.ID, model.Heartbeat{Name: "Server", Hostname: "host", FirewallRules: []model.FirewallRule{{Kind: "ip", Target: "198.51.100.20", ExpiresIn: "9m30s"}}}); err != nil {
		t.Fatal(err)
	}
	if expiry := s.Agents()[0].FirewallRules[0].ExpiresIn; expiry != "9m30s" {
		t.Fatalf("reported nft expiry was replaced: %s", expiry)
	}
}

func TestAutoDefenseEscalatesAndBlacklistsRepeatOffender(t *testing.T) {
	s, _ := New("")
	agent, _, _ := s.Enroll("Server", "host")
	if err := s.SetAutoDefense(agent.ID, model.AutoDefensePolicy{Enabled: true}); err != nil {
		t.Fatal(err)
	}

	for cycle, expectedTTL := range []int{900, 3600, 21600} {
		signal := model.ThreatSignal{ID: fmt.Sprintf("login-%d", cycle), Time: time.Now().UTC(), IP: "198.51.100.77", Source: "nginx", Category: "wordpress_login", Count: 10}
		if err := s.Heartbeat(agent.ID, model.Heartbeat{Name: "Server", Hostname: "host", ApplyEnabled: true, ThreatSignals: []model.ThreatSignal{signal}}); err != nil {
			t.Fatal(err)
		}
		action := s.NextAction(agent.ID)
		if action == nil || !action.Automated || action.TTLSeconds != expectedTTL {
			t.Fatalf("cycle %d action: %#v", cycle, action)
		}
		if err := s.CompleteAction(agent.ID, action.ID, model.ActionResult{Status: "completed"}); err != nil {
			t.Fatal(err)
		}
		if cycle < 2 {
			unblock, err := s.AddAction(agent.ID, model.ActionRequest{Type: "unblock_ip", Target: signal.IP, TTLSeconds: 60})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.CompleteAction(agent.ID, unblock.ID, model.ActionResult{Status: "completed"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	actors := s.Agents()[0].ThreatActors
	if len(actors) != 1 || actors[0].BanCount != 3 || !actors[0].Blacklisted {
		t.Fatalf("repeat offender was not blacklisted: %#v", actors)
	}
}

func TestAutoDefenseProtectsRecentOperatorIP(t *testing.T) {
	s, _ := New("")
	agent, _, _ := s.Enroll("Server", "host")
	if err := s.SetAutoDefense(agent.ID, model.AutoDefensePolicy{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordEvent(model.Event{Type: "auth.login_succeeded", Metadata: map[string]any{"ip": "198.51.100.88"}}); err != nil {
		t.Fatal(err)
	}
	signal := model.ThreatSignal{ID: "operator-noise", Time: time.Now().UTC(), IP: "198.51.100.88", Source: "nginx", Category: "wordpress_login", Count: 50}
	if err := s.Heartbeat(agent.ID, model.Heartbeat{Name: "Server", Hostname: "host", ApplyEnabled: true, ThreatSignals: []model.ThreatSignal{signal}}); err != nil {
		t.Fatal(err)
	}
	if action := s.NextAction(agent.ID); action != nil {
		t.Fatalf("trusted operator was auto-blocked: %#v", action)
	}
}
