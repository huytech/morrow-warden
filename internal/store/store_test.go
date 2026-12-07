package store

import (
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
