package main

import (
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/api"
	"github.com/huytech/morrow-warden/internal/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	data, err := store.New(env("WARDEN_DATA_FILE", "./data/warden.json"))
	if err != nil {
		logger.Error("open store", "error", err)
		os.Exit(1)
	}
	server, err := api.New(api.Config{AdminToken: os.Getenv("WARDEN_ADMIN_TOKEN"), EnrollmentToken: os.Getenv("WARDEN_ENROLLMENT_TOKEN"), WebOrigin: os.Getenv("WARDEN_WEB_ORIGIN"), PublicURL: os.Getenv("WARDEN_PUBLIC_URL"), Repository: os.Getenv("WARDEN_REPOSITORY"), ProtectedPorts: protectedPorts(os.Getenv("WARDEN_PROTECTED_PORTS"))}, data, logger)
	if err != nil {
		logger.Error("configuration", "error", err)
		os.Exit(1)
	}
	httpServer := &http.Server{Addr: api.ListenAddress(os.Getenv("WARDEN_LISTEN")), Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	logger.Info("Morrow Warden control plane listening", "address", httpServer.Addr)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func protectedPorts(value string) []int {
	ports := []int{22}
	for _, part := range strings.Split(value, ",") {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err == nil && port >= 1 && port <= 65535 {
			ports = append(ports, port)
		}
	}
	return ports
}
