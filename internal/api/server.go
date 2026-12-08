package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
	"github.com/huytech/morrow-warden/internal/nginxsite"
	"github.com/huytech/morrow-warden/internal/store"
	"github.com/huytech/morrow-warden/internal/waf"
)

type Config struct {
	AdminToken      string
	EnrollmentToken string
	WebOrigin       string
	PublicURL       string
	Repository      string
	ProtectedPorts  []int
}

type Server struct {
	config Config
	store  *store.Store
	log    *slog.Logger
	mux    *http.ServeMux
}

func New(config Config, data *store.Store, logger *slog.Logger) (*Server, error) {
	if len(config.AdminToken) < 16 || len(config.EnrollmentToken) < 16 {
		return nil, errors.New("admin and enrollment tokens must contain at least 16 characters")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if len(config.ProtectedPorts) == 0 {
		config.ProtectedPorts = []int{22}
	}
	s := &Server{config: config, store: data, log: logger, mux: http.NewServeMux()}
	s.routes()
	return s, nil
}

func (s *Server) Handler() http.Handler {
	return s.securityHeaders(s.cors(s.accessLog(s.mux)))
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "ok", "version": model.Version})
	})
	s.mux.HandleFunc("POST /api/v1/enroll", s.enroll)
	s.mux.HandleFunc("POST /api/v1/agent/heartbeat", s.agent(s.heartbeat))
	s.mux.HandleFunc("GET /api/v1/agent/actions", s.agent(s.nextAction))
	s.mux.HandleFunc("POST /api/v1/agent/actions/{id}/result", s.agent(s.actionResult))
	s.mux.HandleFunc("GET /api/v1/overview", s.admin(s.overview))
	s.mux.HandleFunc("GET /api/v1/dashboard", s.admin(s.dashboard))
	s.mux.HandleFunc("GET /api/v1/agents", s.admin(s.agents))
	s.mux.HandleFunc("GET /api/v1/events", s.admin(s.events))
	s.mux.HandleFunc("GET /api/v1/install-command", s.admin(s.installCommand))
	s.mux.HandleFunc("POST /api/v1/auth-events", s.admin(s.authEvent))
	s.mux.HandleFunc("POST /api/v1/agents/{id}/actions", s.admin(s.addAction))
	s.mux.HandleFunc("POST /api/v1/agents/{id}/auto-defense", s.admin(s.configureAutoDefense))
}

func secureEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func bearer(r *http.Request) string {
	value := r.Header.Get("Authorization")
	if strings.HasPrefix(value, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(value, "Bearer "))
	}
	return ""
}

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !secureEqual(r.Header.Get("X-Admin-Token"), s.config.AdminToken) {
			writeError(w, 401, "admin authentication required")
			return
		}
		next(w, r)
	}
}

type agentHandler func(http.ResponseWriter, *http.Request, string)

func (s *Server) agent(next agentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.store.AgentForToken(bearer(r))
		if !ok {
			writeError(w, 401, "agent authentication required")
			return
		}
		next(w, r, id)
	}
}

func decode(r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	return nil
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var req model.EnrollRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, "invalid enrollment request")
		return
	}
	if !secureEqual(req.Token, s.config.EnrollmentToken) {
		writeError(w, 403, "invalid enrollment token")
		return
	}
	req.Name, req.Hostname = strings.TrimSpace(req.Name), strings.TrimSpace(req.Hostname)
	if req.Hostname == "" {
		writeError(w, 400, "hostname is required")
		return
	}
	if req.Name == "" {
		req.Name = req.Hostname
	}
	if len(req.Name) > 80 || len(req.Hostname) > 255 {
		writeError(w, 400, "agent identity is too long")
		return
	}
	agent, token, err := s.store.Enroll(req.Name, req.Hostname)
	if err != nil {
		writeError(w, 500, "could not persist enrollment")
		return
	}
	writeJSON(w, 201, model.EnrollResponse{AgentID: agent.ID, AgentToken: token, Version: model.Version})
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request, agentID string) {
	var hb model.Heartbeat
	if err := decode(r, &hb); err != nil {
		writeError(w, 400, "invalid heartbeat")
		return
	}
	if err := s.store.Heartbeat(agentID, hb); err != nil {
		writeError(w, 404, "agent not found")
		return
	}
	writeJSON(w, 200, map[string]any{"accepted": true, "serverTime": time.Now().UTC()})
}

func (s *Server) nextAction(w http.ResponseWriter, _ *http.Request, agentID string) {
	action := s.store.NextAction(agentID)
	if action == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, 200, action)
}

func (s *Server) actionResult(w http.ResponseWriter, r *http.Request, agentID string) {
	var result model.ActionResult
	if err := decode(r, &result); err != nil {
		writeError(w, 400, "invalid action result")
		return
	}
	if err := s.store.CompleteAction(agentID, r.PathValue("id"), result); err != nil {
		writeError(w, 404, "action not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"accepted": true})
}

func (s *Server) overview(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.store.Overview())
}

func (s *Server) dashboard(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"overview": s.store.Overview(), "agents": s.store.Agents(), "events": s.store.Events(80), "actions": s.store.PendingActions()})
}
func (s *Server) agents(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, s.store.Agents()) }

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, s.store.Events(limit))
}

func (s *Server) authEvent(w http.ResponseWriter, r *http.Request) {
	var req model.AuthEventRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, "invalid authentication event")
		return
	}
	req.IP, req.Username = strings.TrimSpace(req.IP), strings.TrimSpace(req.Username)
	if len(req.IP) > 64 || len(req.Username) > 80 {
		writeError(w, 400, "authentication event is too long")
		return
	}
	severity, eventType, message := "warning", "auth.login_failed", "Admin sign-in failed"
	if req.Success {
		severity, eventType, message = "info", "auth.login_succeeded", "Admin signed in"
	}
	if err := s.store.RecordEvent(model.Event{Severity: severity, Type: eventType, Message: message, Metadata: map[string]any{"ip": req.IP, "username": req.Username}}); err != nil {
		writeError(w, 500, "could not persist authentication event")
		return
	}
	writeJSON(w, 202, map[string]bool{"accepted": true})
}

func (s *Server) installCommand(w http.ResponseWriter, _ *http.Request) {
	publicURL := strings.TrimRight(s.config.PublicURL, "/")
	if publicURL == "" {
		writeError(w, 503, "public URL is not configured")
		return
	}
	repository := s.config.Repository
	if repository == "" {
		repository = "huytech/morrow-warden"
	}
	command := fmt.Sprintf("curl -fsSL https://raw.githubusercontent.com/%s/main/installer/install.sh | sudo bash -s -- --server %s --token %s --version %s", repository, publicURL, s.config.EnrollmentToken, model.Version)
	writeJSON(w, 200, map[string]string{"command": command, "version": model.Version})
}

func validateAction(req model.ActionRequest, protectedPorts ...int) error {
	if req.Type == "configure_waf" {
		if len(req.Target) > 2048 {
			return errors.New("WAF configuration is too large")
		}
		var config model.WAFConfig
		decoder := json.NewDecoder(strings.NewReader(req.Target))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&config) != nil {
			return errors.New("invalid WAF configuration")
		}
		return waf.Validate(config)
	}
	if req.Type == "configure_nginx_site" {
		if len(req.Target) > 2048 {
			return errors.New("Nginx site policy is too large")
		}
		var policy model.WebSitePolicy
		decoder := json.NewDecoder(strings.NewReader(req.Target))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&policy) != nil {
			return errors.New("invalid Nginx site policy")
		}
		return nginxsite.Validate(policy)
	}
	if req.Type == "clear_nginx_site_cache" {
		return nginxsite.Validate(nginxsite.Default(strings.TrimSpace(req.Target)))
	}
	if req.Type == "check_crs_update" || req.Type == "upgrade_crs" {
		if strings.TrimSpace(req.Target) != "" {
			return errors.New("CRS maintenance actions do not accept a target")
		}
		return nil
	}
	if req.Type == "block_ip" && req.TTLSeconds == 0 {
		// Permanent IP blocks are allowed; operator and local-address protections still apply.
	} else if req.TTLSeconds < 60 || req.TTLSeconds > 2592000 {
		return errors.New("TTL must be between 60 seconds and 30 days, or 0 for a permanent IP block")
	}
	switch req.Type {
	case "block_ip", "unblock_ip":
		ip := net.ParseIP(req.Target)
		if ip == nil || ip.To4() == nil {
			return errors.New("target must be an IPv4 address")
		}
		if !ip.IsGlobalUnicast() {
			return errors.New("loopback, multicast and unspecified addresses are protected")
		}
	case "block_port", "unblock_port":
		port, err := strconv.Atoi(req.Target)
		if err != nil || port < 1 || port > 65535 {
			return errors.New("target must be a TCP port")
		}
		for _, protected := range protectedPorts {
			if port == protected {
				return fmt.Errorf("port %d is protected", port)
			}
		}
	default:
		return errors.New("unsupported action type")
	}
	return nil
}

func (s *Server) configureAutoDefense(w http.ResponseWriter, r *http.Request) {
	var policy model.AutoDefensePolicy
	if err := decode(r, &policy); err != nil {
		writeError(w, 400, "invalid auto defense policy")
		return
	}
	if err := s.store.SetAutoDefense(r.PathValue("id"), policy); err != nil {
		writeError(w, 404, "agent not found")
		return
	}
	writeJSON(w, 200, policy)
}

func (s *Server) addAction(w http.ResponseWriter, r *http.Request) {
	var req model.ActionRequest
	if err := decode(r, &req); err != nil {
		writeError(w, 400, "invalid action request")
		return
	}
	if err := validateAction(req, s.config.ProtectedPorts...); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if req.Type == "block_ip" {
		operatorIP := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Operator-IP")))
		targetIP := net.ParseIP(req.Target)
		if operatorIP != nil && targetIP != nil && operatorIP.Equal(targetIP) {
			writeError(w, 400, "cannot block the current operator IP")
			return
		}
	}
	action, err := s.store.AddAction(r.PathValue("id"), req)
	if errors.Is(err, store.ErrActionAlreadyActive) || errors.Is(err, store.ErrActionPending) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, 404, "agent not found")
		return
	}
	writeJSON(w, 202, action)
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.config.WebOrigin != "" && r.Header.Get("Origin") == s.config.WebOrigin {
			w.Header().Set("Access-Control-Allow-Origin", s.config.WebOrigin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Admin-Token")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(value []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(value)
}

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		wrapped := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(wrapped, r)
		status := wrapped.status
		if status == 0 {
			status = http.StatusOK
		}
		quietAgentRequest := strings.HasPrefix(r.URL.Path, "/api/v1/agent/") && status < 400
		quietDashboardPoll := r.Method == http.MethodGet && status < 400 && (r.URL.Path == "/api/v1/overview" || r.URL.Path == "/api/v1/dashboard" || r.URL.Path == "/api/v1/agents" || r.URL.Path == "/api/v1/events" || r.URL.Path == "/health")
		if quietAgentRequest || quietDashboardPoll {
			return
		}
		level := slog.LevelInfo
		if status >= 400 {
			level = slog.LevelWarn
		}
		s.log.Log(r.Context(), level, "http request", "method", r.Method, "path", r.URL.Path, "status", status, "duration", time.Since(started))
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func ListenAddress(value string) string {
	if strings.TrimSpace(value) == "" {
		return "127.0.0.1:9080"
	}
	if _, _, err := net.SplitHostPort(value); err != nil {
		panic(fmt.Sprintf("invalid listen address: %v", err))
	}
	return value
}
