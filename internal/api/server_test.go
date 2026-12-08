package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/huytech/morrow-warden/internal/model"
	"github.com/huytech/morrow-warden/internal/store"
)

func TestEnrollmentAndProtectedEndpoints(t *testing.T) {
	data, _ := store.New("")
	server, err := New(Config{AdminToken: "admin-token-123456", EnrollmentToken: "enroll-token-123456"}, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(model.EnrollRequest{Token: "enroll-token-123456", Name: "Server", Hostname: "host"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("enroll status %d: %s", rec.Code, rec.Body.String())
	}
	var enrolled model.EnrollResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &enrolled)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(`{"name":"Server","hostname":"host"}`))
	req.Header.Set("Authorization", "Bearer "+enrolled.AgentToken)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("heartbeat status %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/agents", nil)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("expected protected endpoint, got %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/agents", nil)
	req.Header.Set("X-Admin-Token", "admin-token-123456")
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("agents status %d", rec.Code)
	}
}

func TestActionValidationProtectsSSH(t *testing.T) {
	if err := validateAction(model.ActionRequest{Type: "block_port", Target: "22", TTLSeconds: 300}, 22); err == nil {
		t.Fatal("port 22 must be protected")
	}
	if err := validateAction(model.ActionRequest{Type: "block_ip", Target: "not-an-ip", TTLSeconds: 300}, 22); err == nil {
		t.Fatal("invalid IP accepted")
	}
	if err := validateAction(model.ActionRequest{Type: "block_ip", Target: "192.0.2.5", TTLSeconds: 300}, 22); err != nil {
		t.Fatal(err)
	}
	if err := validateAction(model.ActionRequest{Type: "block_ip", Target: "192.0.2.5", TTLSeconds: 0}, 22); err != nil {
		t.Fatalf("permanent IP block rejected: %v", err)
	}
	if err := validateAction(model.ActionRequest{Type: "block_port", Target: "8080", TTLSeconds: 0}, 22); err == nil {
		t.Fatal("permanent port block must remain unsupported")
	}
	if err := validateAction(model.ActionRequest{Type: "block_ip", Target: "127.0.0.1", TTLSeconds: 300}, 22); err == nil {
		t.Fatal("loopback address must be protected")
	}
	if err := validateAction(model.ActionRequest{Type: "block_port", Target: "8443", TTLSeconds: 300}, 22, 8443); err == nil {
		t.Fatal("dashboard port must be protected")
	}
}

func TestInstallCommandUsesConfiguredPublicURL(t *testing.T) {
	data, _ := store.New("")
	server, err := New(Config{AdminToken: "admin-token-123456", EnrollmentToken: "enroll-token-123456", PublicURL: "https://warden.example.com", Repository: "huytech/morrow-warden"}, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/install-command", nil)
	req.Header.Set("X-Admin-Token", "admin-token-123456")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte("--server https://warden.example.com")) {
		t.Fatalf("install command: %d %s", rec.Code, rec.Body.String())
	}
}

func TestActionProtectsCurrentOperatorIP(t *testing.T) {
	data, _ := store.New("")
	agent, _, _ := data.Enroll("Server", "host")
	server, err := New(Config{AdminToken: "admin-token-123456", EnrollmentToken: "enroll-token-123456"}, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.NewBufferString(`{"type":"block_ip","target":"203.0.113.25","ttlSeconds":300}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agent.ID+"/actions", body)
	req.Header.Set("X-Admin-Token", "admin-token-123456")
	req.Header.Set("X-Operator-IP", "203.0.113.25")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte("current operator IP")) {
		t.Fatalf("operator protection: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAuthenticationEventIsAudited(t *testing.T) {
	data, _ := store.New("")
	server, err := New(Config{AdminToken: "admin-token-123456", EnrollmentToken: "enroll-token-123456"}, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth-events", bytes.NewBufferString(`{"success":false,"ip":"203.0.113.7","username":"admin"}`))
	req.Header.Set("X-Admin-Token", "admin-token-123456")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("auth event status %d: %s", rec.Code, rec.Body.String())
	}
	events := data.Events(5)
	if len(events) != 1 || events[0].Type != "auth.login_failed" {
		t.Fatalf("unexpected events: %#v", events)
	}
}

func TestDashboardSnapshot(t *testing.T) {
	data, _ := store.New("")
	_, _, _ = data.Enroll("Server", "host")
	server, err := New(Config{AdminToken: "admin-token-123456", EnrollmentToken: "enroll-token-123456"}, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil)
	req.Header.Set("X-Admin-Token", "admin-token-123456")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"overview"`)) || !bytes.Contains(rec.Body.Bytes(), []byte(`"agents"`)) {
		t.Fatalf("dashboard snapshot: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDuplicateActionReturnsConflict(t *testing.T) {
	data, _ := store.New("")
	agent, _, _ := data.Enroll("Server", "host")
	server, err := New(Config{AdminToken: "admin-token-123456", EnrollmentToken: "enroll-token-123456"}, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agent.ID+"/actions", bytes.NewBufferString(`{"type":"block_ip","target":"192.0.2.55","ttlSeconds":300}`))
		req.Header.Set("X-Admin-Token", "admin-token-123456")
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := request(); rec.Code != http.StatusAccepted {
		t.Fatalf("first action: %d %s", rec.Code, rec.Body.String())
	}
	if rec := request(); rec.Code != http.StatusConflict || !bytes.Contains(rec.Body.Bytes(), []byte("already pending")) {
		t.Fatalf("duplicate action: %d %s", rec.Code, rec.Body.String())
	}
}

func TestWAFActionValidation(t *testing.T) {
	valid, _ := json.Marshal(model.WAFConfig{Enabled: true, Mode: "blocking", Scope: "all", ParanoiaLevel: 1, InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimitMB: 128})
	if err := validateAction(model.ActionRequest{Type: "configure_waf", Target: string(valid), TTLSeconds: 60}, 22); err != nil {
		t.Fatal(err)
	}
	invalid, _ := json.Marshal(model.WAFConfig{Enabled: true, Mode: "blocking", Scope: "all", ParanoiaLevel: 5, InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimitMB: 128})
	if err := validateAction(model.ActionRequest{Type: "configure_waf", Target: string(invalid), TTLSeconds: 60}, 22); err == nil {
		t.Fatal("invalid WAF configuration was accepted")
	}
}

func TestCRSMaintenanceActionValidation(t *testing.T) {
	for _, actionType := range []string{"check_crs_update", "upgrade_crs"} {
		if err := validateAction(model.ActionRequest{Type: actionType, TTLSeconds: 60}, 22); err != nil {
			t.Fatalf("%s rejected: %v", actionType, err)
		}
		if err := validateAction(model.ActionRequest{Type: actionType, Target: "4.99.0", TTLSeconds: 60}, 22); err == nil {
			t.Fatalf("%s accepted an operator-controlled target", actionType)
		}
	}
}

func TestNginxSiteActionValidation(t *testing.T) {
	policy := model.WebSitePolicy{Host: "example.com", Mode: "observe", RequestsPerSec: 10, Burst: 20, Connections: 20, Cache: "5m", CacheMaxMB: 256}
	raw, _ := json.Marshal(policy)
	if err := validateAction(model.ActionRequest{Type: "configure_nginx_site", Target: string(raw), TTLSeconds: 60}, 22); err != nil {
		t.Fatal(err)
	}
	if err := validateAction(model.ActionRequest{Type: "clear_nginx_site_cache", Target: "example.com", TTLSeconds: 60}, 22); err != nil {
		t.Fatal(err)
	}
	policy.Cache = "bad"
	raw, _ = json.Marshal(policy)
	if err := validateAction(model.ActionRequest{Type: "configure_nginx_site", Target: string(raw), TTLSeconds: 60}, 22); err == nil {
		t.Fatal("invalid cache policy accepted")
	}
}

func TestConfigureAutoDefense(t *testing.T) {
	data, _ := store.New("")
	agent, _, _ := data.Enroll("Server", "host")
	server, _ := New(Config{AdminToken: "admin-token-123456", EnrollmentToken: "enroll-token-123456"}, data, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agent.ID+"/auto-defense", bytes.NewBufferString(`{"enabled":true}`))
	req.Header.Set("X-Admin-Token", "admin-token-123456")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !data.Agents()[0].AutoDefense.Enabled {
		t.Fatalf("auto defense: %d %s", rec.Code, rec.Body.String())
	}
}
