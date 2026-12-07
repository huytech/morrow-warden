package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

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
