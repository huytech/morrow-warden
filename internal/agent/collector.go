package agent

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
	"github.com/huytech/morrow-warden/internal/nginxsite"
)

var sshSourcePattern = regexp.MustCompile(`\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b`)
var nftElementsPattern = regexp.MustCompile(`(?s)elements\s*=\s*\{([^}]*)\}`)

type Collector struct {
	lastSlow      time.Time
	slow          model.Heartbeat
	lastWAF       time.Time
	wafEvents     []model.WAFEvent
	lastSites     time.Time
	webSites      []model.WebSitePolicy
	lastThreats   time.Time
	threatSignals []model.ThreatSignal
}

func NewCollector() *Collector { return &Collector{} }

func Collect(name string, apply bool) model.Heartbeat {
	return NewCollector().Collect(name, apply)
}

func (c *Collector) Collect(name string, apply bool) model.Heartbeat {
	host, _ := os.Hostname()
	if name == "" {
		name = host
	}
	hb := model.Heartbeat{
		Name: name, Hostname: host, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Version: model.Version, ApplyEnabled: apply, CPUCount: runtime.NumCPU(),
		OpenPorts: []model.Port{}, FailedSSHSources: []model.SSHSource{},
		SuspiciousProcesses: []model.SuspiciousProcess{}, FirewallRules: []model.FirewallRule{},
		SecurityChecks: []model.SecurityCheck{}, FailedServices: []model.ServiceStatus{},
		WebRuntimes: []model.WebRuntime{}, WebSecurityChecks: []model.SecurityCheck{}, WebSites: []model.WebSitePolicy{}, ThreatSignals: []model.ThreatSignal{},
	}
	if runtime.GOOS != "linux" {
		hb.FirewallBackend = "unavailable"
		return hb
	}
	collectLinuxFast(&hb)
	if c.lastSlow.IsZero() || time.Since(c.lastSlow) >= time.Minute {
		collectLinuxSlow(&hb)
		c.slow = hb
		c.lastSlow = time.Now()
	} else {
		hb.DiskUsedPct = c.slow.DiskUsedPct
		hb.RebootRequired = c.slow.RebootRequired
		hb.FailedSSH24h = c.slow.FailedSSH24h
		hb.FailedSSHSources = append([]model.SSHSource(nil), c.slow.FailedSSHSources...)
		hb.FirewallRules = append([]model.FirewallRule(nil), c.slow.FirewallRules...)
		hb.SecurityChecks = append([]model.SecurityCheck(nil), c.slow.SecurityChecks...)
		hb.FailedServices = append([]model.ServiceStatus(nil), c.slow.FailedServices...)
		hb.WebRuntimes = append([]model.WebRuntime(nil), c.slow.WebRuntimes...)
		hb.WebSecurityChecks = append([]model.SecurityCheck(nil), c.slow.WebSecurityChecks...)
	}
	if c.lastSites.IsZero() || time.Since(c.lastSites) >= 10*time.Second {
		c.webSites = nginxsite.Collect()
		c.lastSites = time.Now()
	}
	hb.WebSites = append([]model.WebSitePolicy(nil), c.webSites...)
	hb.WAF = collectWAFStatus()
	if c.lastWAF.IsZero() || time.Since(c.lastWAF) >= 10*time.Second {
		c.wafEvents = collectWAFEvents()
		c.lastWAF = time.Now()
	}
	hb.WAFEvents = append([]model.WAFEvent(nil), c.wafEvents...)
	if c.lastThreats.IsZero() || time.Since(c.lastThreats) >= 10*time.Second {
		c.threatSignals = collectHTTPThreatSignals()
		c.lastThreats = time.Now()
	}
	hb.ThreatSignals = append([]model.ThreatSignal(nil), c.threatSignals...)
	return hb
}

func collectLinuxFast(hb *model.Heartbeat) {
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			value, _ := strconv.ParseFloat(fields[0], 64)
			hb.UptimeSeconds = int64(value)
		}
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			hb.Load1, _ = strconv.ParseFloat(fields[0], 64)
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		total, available := float64(0), float64(0)
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 2 {
				continue
			}
			value, _ := strconv.ParseFloat(fields[1], 64)
			if fields[0] == "MemTotal:" {
				total = value
			}
			if fields[0] == "MemAvailable:" {
				available = value
			}
		}
		if total > 0 {
			hb.MemoryUsedPct = (total - available) * 100 / total
		}
	}
	if raw, err := commandOutput(2*time.Second, "uname", "-r"); err == nil {
		hb.Kernel = strings.TrimSpace(string(raw))
	}
	if _, err := exec.LookPath("nft"); err == nil {
		hb.FirewallBackend = "nftables"
	} else if _, err := exec.LookPath("ufw"); err == nil {
		hb.FirewallBackend = "ufw"
	} else {
		hb.FirewallBackend = "none"
	}
	if raw, err := commandOutput(4*time.Second, "ss", "-lntupH"); err == nil {
		hb.OpenPorts = parseSS(string(raw))
	}
	hb.SuspiciousProcesses = suspiciousProcesses()
	hb.SuspiciousCount = len(hb.SuspiciousProcesses)
}

func collectLinuxSlow(hb *model.Heartbeat) {
	if raw, err := commandOutput(6*time.Second, "journalctl", "-u", "ssh", "-u", "sshd", "--since", "24 hours ago", "--no-pager", "-o", "cat"); err == nil {
		hb.FailedSSHSources, hb.FailedSSH24h = parseSSHFailures(string(raw))
	}
	hb.FirewallRules = collectFirewallRules()
	hb.FailedServices = collectFailedServices()
	hb.DiskUsedPct = collectDiskUsage()
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		hb.RebootRequired = true
	}
	hb.SecurityChecks = collectSecurityChecks(*hb)
	hb.WebRuntimes = collectWebRuntimes()
	hb.WebSecurityChecks = collectWebSecurityChecks(hb.WebRuntimes, hb.OpenPorts)
}

func commandOutput(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}

func parseSS(raw string) []model.Port {
	values := []model.Port{}
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		protocol := fields[0]
		address := fields[4]
		host, portText, err := net.SplitHostPort(address)
		if err != nil {
			index := strings.LastIndex(address, ":")
			if index < 0 {
				continue
			}
			host = address[:index]
			portText = address[index+1:]
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			continue
		}
		key := protocol + ":" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		process := ""
		if len(fields) > 6 {
			process = strings.Join(fields[6:], " ")
		}
		values = append(values, model.Port{Protocol: protocol, Address: host, Port: port, Process: process})
	}
	return values
}

func parseSSHFailures(raw string) ([]model.SSHSource, int) {
	counts := map[string]int{}
	total := 0
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, "Failed password") && !strings.Contains(line, "Invalid user") && !strings.Contains(line, "authentication failure") {
			continue
		}
		total++
		match := sshSourcePattern.FindStringSubmatch(line)
		if len(match) != 2 || net.ParseIP(match[1]) == nil {
			continue
		}
		counts[match[1]]++
	}
	values := make([]model.SSHSource, 0, len(counts))
	for ip, attempts := range counts {
		values = append(values, model.SSHSource{IP: ip, Attempts: attempts})
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].Attempts == values[j].Attempts {
			return values[i].IP < values[j].IP
		}
		return values[i].Attempts > values[j].Attempts
	})
	if len(values) > 25 {
		values = values[:25]
	}
	return values, total
}

type processInfo struct {
	pid        int
	parentPID  int
	name       string
	executable string
}

func suspiciousProcesses() []model.SuspiciousProcess {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return []model.SuspiciousProcess{}
	}
	processes := map[int]processInfo{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		info := processInfo{pid: pid}
		if raw, err := os.ReadFile("/proc/" + entry.Name() + "/status"); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				switch fields[0] {
				case "Name:":
					info.name = fields[1]
				case "PPid:":
					info.parentPID, _ = strconv.Atoi(fields[1])
				}
			}
		}
		info.executable, _ = os.Readlink("/proc/" + entry.Name() + "/exe")
		processes[pid] = info
	}
	values := []model.SuspiciousProcess{}
	seen := map[int]bool{}
	for _, process := range processes {
		reason := ""
		switch {
		case strings.HasPrefix(process.executable, "/tmp/"):
			reason = "running from /tmp"
		case strings.HasPrefix(process.executable, "/dev/shm/"):
			reason = "running from shared memory"
		case strings.Contains(process.executable, " (deleted)"):
			reason = "executable was deleted"
		case phpSpawnedUtility(process, processes):
			reason = "shell or network utility spawned by php-fpm"
		}
		if reason != "" && !seen[process.pid] {
			seen[process.pid] = true
			executable := process.executable
			if executable == "" {
				executable = process.name
			}
			values = append(values, model.SuspiciousProcess{PID: process.pid, Executable: executable, Reason: reason})
		}
	}
	sort.Slice(values, func(i, j int) bool { return values[i].PID < values[j].PID })
	if len(values) > 25 {
		values = values[:25]
	}
	return values
}

func phpSpawnedUtility(process processInfo, processes map[int]processInfo) bool {
	name := strings.ToLower(process.name)
	dangerous := map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "curl": true, "wget": true, "python": true, "python3": true, "perl": true, "nc": true, "ncat": true, "socat": true}
	if !dangerous[name] {
		return false
	}
	parent := process.parentPID
	for depth := 0; depth < 5 && parent > 0; depth++ {
		info, ok := processes[parent]
		if !ok {
			return false
		}
		if strings.Contains(strings.ToLower(info.name), "php-fpm") {
			return true
		}
		parent = info.parentPID
	}
	return false
}

func collectFirewallRules() []model.FirewallRule {
	values := []model.FirewallRule{}
	for _, item := range []struct{ set, kind string }{{"blocked_ipv4", "ip"}, {"blocked_tcp_ports", "port"}} {
		raw, err := commandOutput(3*time.Second, "nft", "list", "set", "inet", "morrow_warden", item.set)
		if err != nil {
			continue
		}
		values = append(values, parseNftSet(string(raw), item.kind)...)
	}
	return values
}

func parseNftSet(raw, kind string) []model.FirewallRule {
	values := []model.FirewallRule{}
	match := nftElementsPattern.FindStringSubmatch(raw)
	if len(match) != 2 {
		return values
	}
	for _, item := range strings.Split(match[1], ",") {
		fields := strings.Fields(strings.TrimSpace(item))
		if len(fields) == 0 {
			continue
		}
		target := fields[0]
		if kind == "ip" && net.ParseIP(target) == nil {
			continue
		}
		if kind == "port" {
			if port, err := strconv.Atoi(target); err != nil || port < 1 || port > 65535 {
				continue
			}
		}
		expires := ""
		permanent := true
		for index, field := range fields {
			if field == "timeout" {
				permanent = false
			}
			if field == "expires" && index+1 < len(fields) {
				expires = fields[index+1]
			}
		}
		values = append(values, model.FirewallRule{Kind: kind, Target: target, ExpiresIn: expires, Permanent: permanent})
	}
	return values
}

func collectFailedServices() []model.ServiceStatus {
	raw, err := commandOutput(4*time.Second, "systemctl", "--failed", "--no-legend", "--plain", "--type=service")
	if err != nil && len(raw) == 0 {
		return []model.ServiceStatus{}
	}
	return parseFailedServices(string(raw))
}

func parseFailedServices(raw string) []model.ServiceStatus {
	values := []model.ServiceStatus{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 5 && !strings.HasSuffix(fields[0], ".service") {
			fields = fields[1:]
		}
		if len(fields) < 4 {
			continue
		}
		description := ""
		if len(fields) > 4 {
			description = strings.Join(fields[4:], " ")
		}
		values = append(values, model.ServiceStatus{Name: fields[0], State: fields[2] + "/" + fields[3], Description: description})
		if len(values) == 20 {
			break
		}
	}
	return values
}

func collectDiskUsage() float64 {
	raw, err := commandOutput(3*time.Second, "df", "-P", "/")
	if err != nil {
		return 0
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 2 {
		return 0
	}
	fields := strings.Fields(lines[len(lines)-1])
	if len(fields) < 5 {
		return 0
	}
	value, _ := strconv.ParseFloat(strings.TrimSuffix(fields[4], "%"), 64)
	return value
}

func collectSecurityChecks(hb model.Heartbeat) []model.SecurityCheck {
	checks := []model.SecurityCheck{}
	status, detail := "pass", "Root filesystem usage is healthy"
	if hb.DiskUsedPct >= 95 {
		status, detail = "fail", "Root filesystem is critically full"
	} else if hb.DiskUsedPct >= 85 {
		status, detail = "warn", "Root filesystem is running low on space"
	}
	checks = append(checks, model.SecurityCheck{ID: "disk-space", Title: "Disk capacity", Status: status, Detail: detail})

	status, detail = "pass", "nftables is available"
	if hb.FirewallBackend == "none" {
		status, detail = "fail", "No supported firewall backend was detected"
	} else if hb.FirewallBackend != "nftables" {
		status, detail = "warn", "nftables is not the active backend"
	}
	checks = append(checks, model.SecurityCheck{ID: "firewall", Title: "Firewall backend", Status: status, Detail: detail})

	settings := map[string]string{}
	if raw, err := commandOutput(4*time.Second, "sshd", "-T"); err == nil {
		settings = parseSSHDSettings(string(raw))
	} else {
		settings = readSSHDSettings()
	}
	if len(settings) > 0 {
		rootStatus, rootDetail := "pass", "Direct root password login is restricted"
		if settings["permitrootlogin"] == "yes" {
			rootStatus, rootDetail = "fail", "SSH permits direct root login"
		}
		checks = append(checks, model.SecurityCheck{ID: "ssh-root", Title: "SSH root login", Status: rootStatus, Detail: rootDetail})
		passwordStatus, passwordDetail := "pass", "SSH password authentication is disabled"
		if settings["passwordauthentication"] != "no" {
			passwordStatus, passwordDetail = "warn", "SSH password authentication is enabled"
		}
		checks = append(checks, model.SecurityCheck{ID: "ssh-password", Title: "SSH password authentication", Status: passwordStatus, Detail: passwordDetail})
	} else {
		checks = append(checks, model.SecurityCheck{ID: "ssh-config", Title: "SSH configuration", Status: "warn", Detail: "Could not evaluate effective sshd settings"})
	}

	if hb.RebootRequired {
		checks = append(checks, model.SecurityCheck{ID: "reboot", Title: "Pending reboot", Status: "warn", Detail: "A system reboot is required to finish updates"})
	} else {
		checks = append(checks, model.SecurityCheck{ID: "reboot", Title: "Pending reboot", Status: "pass", Detail: "No reboot is currently required"})
	}
	if len(hb.FailedServices) > 0 {
		checks = append(checks, model.SecurityCheck{ID: "services", Title: "Failed services", Status: "fail", Detail: strconv.Itoa(len(hb.FailedServices)) + " systemd services are failed"})
	} else {
		checks = append(checks, model.SecurityCheck{ID: "services", Title: "Failed services", Status: "pass", Detail: "No failed systemd services were reported"})
	}
	return checks
}

func parseSSHDSettings(raw string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 {
			values[strings.ToLower(fields[0])] = strings.ToLower(fields[1])
		}
	}
	return values
}

func readSSHDSettings() map[string]string {
	paths := []string{"/etc/ssh/sshd_config"}
	matches, _ := filepath.Glob("/etc/ssh/sshd_config.d/*.conf")
	paths = append(paths, matches...)
	values := map[string]string{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				key := strings.ToLower(fields[0])
				if key == "permitrootlogin" || key == "passwordauthentication" {
					values[key] = strings.ToLower(fields[1])
				}
			}
		}
	}
	return values
}
