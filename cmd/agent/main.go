package main

import (
	"encoding/json"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	warden "github.com/huytech/morrow-warden/internal/agent"
	"github.com/huytech/morrow-warden/internal/firewall"
	"github.com/huytech/morrow-warden/internal/model"
	"github.com/huytech/morrow-warden/internal/nginxsite"
	"github.com/huytech/morrow-warden/internal/waf"
	"github.com/huytech/morrow-warden/internal/webblacklist"
)

func main() {
	configPath := flag.String("config", "/etc/morrow-warden/agent.json", "agent configuration path")
	once := flag.Bool("once", false, "send one heartbeat and exit")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	config, err := warden.LoadConfig(*configPath)
	if err != nil {
		logger.Error("load config", "error", err)
		os.Exit(1)
	}
	client := warden.NewClient(config.ServerURL, config.AgentToken)
	if config.AgentToken == "" {
		host, _ := os.Hostname()
		enrolled, err := client.Enroll(model.EnrollRequest{Token: config.EnrollmentToken, Name: config.Name, Hostname: host})
		if err != nil {
			logger.Error("enroll", "error", err)
			os.Exit(1)
		}
		config.AgentID, config.AgentToken, config.EnrollmentToken = enrolled.AgentID, enrolled.AgentToken, ""
		if err := config.Save(); err != nil {
			logger.Error("save credentials", "error", err)
			os.Exit(1)
		}
		client.Token = config.AgentToken
		logger.Info("agent enrolled", "agentId", config.AgentID)
	}
	manager := firewall.New(config.ProtectedPorts)
	collector := warden.NewCollector()
	var lastBlacklistSync time.Time
	webHelperReady := func() bool { _, err := os.Stat(waf.SocketPath); return err == nil }
	run := func() {
		hb := collector.Collect(config.Name, config.ApplyEnabled)
		if err := client.Heartbeat(hb); err != nil {
			logger.Error("heartbeat", "error", err)
			return
		}
		if runtime.GOOS == "linux" && webHelperReady() && (lastBlacklistSync.IsZero() || time.Since(lastBlacklistSync) >= time.Minute) {
			if message, syncErr := webblacklist.SyncViaHelper(); syncErr != nil {
				logger.Warn("sync web blacklist", "error", syncErr)
			} else {
				lastBlacklistSync = time.Now()
				logger.Debug("web blacklist synchronized", "message", message)
			}
		}
		action, err := client.NextAction()
		if err != nil {
			logger.Error("poll action", "error", err)
			return
		}
		if action == nil {
			return
		}
		result := model.ActionResult{Status: "completed"}
		if action.Type == "configure_waf" {
			var wafConfig model.WAFConfig
			if json.Unmarshal([]byte(action.Target), &wafConfig) != nil {
				result.Status, result.Message = "failed", "invalid WAF configuration"
			} else if runtime.GOOS != "linux" {
				result.Status, result.Message = "failed", "WAF configuration requires Linux"
			} else if message, applyErr := waf.ApplyViaHelper(wafConfig); applyErr != nil {
				result.Status, result.Message = "failed", applyErr.Error()
			} else {
				result.Message = message
			}
		} else if action.Type == "configure_nginx_site" {
			var policy model.WebSitePolicy
			if json.Unmarshal([]byte(action.Target), &policy) != nil {
				result.Status, result.Message = "failed", "invalid Nginx site policy"
			} else if runtime.GOOS != "linux" {
				result.Status, result.Message = "failed", "Nginx site policies require Linux"
			} else if message, applyErr := nginxsite.ApplyViaHelper(policy); applyErr != nil {
				result.Status, result.Message = "failed", applyErr.Error()
			} else {
				result.Message = message
			}
		} else if action.Type == "clear_nginx_site_cache" {
			if runtime.GOOS != "linux" {
				result.Status, result.Message = "failed", "Nginx cache maintenance requires Linux"
			} else if message, clearErr := nginxsite.ClearCacheViaHelper(strings.TrimSpace(action.Target)); clearErr != nil {
				result.Status, result.Message = "failed", clearErr.Error()
			} else {
				result.Message = message
			}
		} else if action.Type == "check_crs_update" {
			if runtime.GOOS != "linux" {
				result.Status, result.Message = "failed", "CRS update checks require Linux"
			} else if message, checkErr := waf.CheckCRSUpdateViaHelper(); checkErr != nil {
				result.Status, result.Message = "failed", checkErr.Error()
			} else {
				result.Message = message
			}
		} else if action.Type == "upgrade_crs" {
			if runtime.GOOS != "linux" {
				result.Status, result.Message = "failed", "CRS upgrades require Linux"
			} else if message, upgradeErr := waf.UpgradeCRSViaHelper(); upgradeErr != nil {
				result.Status, result.Message = "failed", upgradeErr.Error()
			} else {
				result.Message = message
			}
		} else if !config.ApplyEnabled {
			result.Message = "observe-only mode: action validated but not applied"
		} else if runtime.GOOS != "linux" {
			result.Status = "failed"
			result.Message = "firewall actions require Linux"
		} else {
			message, err := manager.Apply(action.Type, action.Target, action.TTLSeconds)
			if err != nil {
				result.Status = "failed"
				result.Message = err.Error()
			} else {
				result.Message = message
				if result.Message == "" {
					result.Message = "firewall action applied"
				}
				if (action.Type == "block_ip" || action.Type == "unblock_ip") && webHelperReady() {
					if syncMessage, syncErr := webblacklist.SyncViaHelper(); syncErr != nil {
						logger.Warn("sync web blacklist after firewall action", "target", action.Target, "error", syncErr)
						result.Message += "; web blacklist sync pending retry"
					} else {
						lastBlacklistSync = time.Now()
						result.Message += "; " + syncMessage
					}
				}
			}
		}
		if err := client.Complete(action.ID, result); err != nil {
			logger.Error("report action", "error", err)
		} else {
			logger.Info("action finished", "id", action.ID, "status", result.Status)
		}
	}
	run()
	if *once {
		return
	}
	ticker := time.NewTicker(config.Interval)
	defer ticker.Stop()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	for {
		select {
		case <-ticker.C:
			run()
		case <-stop:
			logger.Info("agent stopped")
			return
		}
	}
}
