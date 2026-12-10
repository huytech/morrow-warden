package main

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"

	"github.com/huytech/morrow-warden/internal/model"
	"github.com/huytech/morrow-warden/internal/nginxsite"
	"github.com/huytech/morrow-warden/internal/waf"
	"github.com/huytech/morrow-warden/internal/webblacklist"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	_ = os.Remove(waf.SocketPath)
	listener, err := net.Listen("unix", waf.SocketPath)
	if err != nil {
		logger.Error("listen", "error", err)
		os.Exit(1)
	}
	_ = os.Chmod(waf.SocketPath, 0o660)
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { write(w, 200, map[string]bool{"ok": true}) })
	mux.HandleFunc("POST /apply", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var config model.WAFConfig
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&config) != nil {
			write(w, 400, map[string]string{"error": "invalid WAF configuration"})
			return
		}
		mu.Lock()
		defer mu.Unlock()
		message, err := waf.ApplyLocal(config)
		if err != nil {
			logger.Warn("apply", "error", err)
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		logger.Info("WAF configuration applied", "enabled", config.Enabled, "mode", config.Mode, "paranoia", config.ParanoiaLevel, "threshold", config.InboundThreshold)
		write(w, 200, map[string]string{"message": message})
	})
	mux.HandleFunc("POST /check-crs-update", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		message, err := waf.CheckCRSUpdateLocal()
		if err != nil {
			logger.Warn("check CRS update", "error", err)
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, map[string]string{"message": message})
	})
	mux.HandleFunc("POST /upgrade-crs", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		message, err := waf.UpgradeCRSLocal()
		if err != nil {
			logger.Warn("upgrade CRS", "error", err)
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		logger.Info("OWASP CRS maintenance completed", "message", message)
		write(w, 200, map[string]string{"message": message})
	})
	mux.HandleFunc("POST /sync-web-blacklist", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		message, err := webblacklist.SyncLocal()
		if err != nil {
			logger.Warn("sync web blacklist", "error", err)
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, map[string]string{"message": message})
	})
	mux.HandleFunc("POST /apply-nginx-site", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var policy model.WebSitePolicy
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&policy) != nil {
			write(w, 400, map[string]string{"error": "invalid Nginx site policy"})
			return
		}
		mu.Lock()
		defer mu.Unlock()
		message, err := nginxsite.ApplyLocal(policy)
		if err != nil {
			logger.Warn("apply Nginx site policy", "host", policy.Host, "error", err)
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, map[string]string{"message": message})
	})
	mux.HandleFunc("POST /clear-nginx-site-cache", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		var input struct {
			Host string `json:"host"`
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil {
			write(w, 400, map[string]string{"error": "invalid cache request"})
			return
		}
		mu.Lock()
		defer mu.Unlock()
		message, err := nginxsite.ClearCacheLocal(input.Host)
		if err != nil {
			write(w, 400, map[string]string{"error": err.Error()})
			return
		}
		write(w, 200, map[string]string{"message": message})
	})
	logger.Info("Security helper ready", "socket", waf.SocketPath)
	if err := http.Serve(listener, mux); err != nil {
		logger.Error("serve", "error", err)
		os.Exit(1)
	}
}

func write(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
