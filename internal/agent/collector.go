package agent

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/huytech/morrow-warden/internal/model"
)

func Collect(name string, apply bool) model.Heartbeat {
	host, _ := os.Hostname()
	if name == "" {
		name = host
	}
	hb := model.Heartbeat{Name: name, Hostname: host, OS: runtime.GOOS, Arch: runtime.GOARCH, Version: model.Version, ApplyEnabled: apply, CPUCount: runtime.NumCPU(), OpenPorts: []model.Port{}}
	if runtime.GOOS == "linux" {
		collectLinux(&hb)
	} else {
		hb.FirewallBackend = "unavailable"
	}
	return hb
}

func collectLinux(hb *model.Heartbeat) {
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
	if raw, err := exec.Command("uname", "-r").Output(); err == nil {
		hb.Kernel = strings.TrimSpace(string(raw))
	}
	if _, err := exec.LookPath("nft"); err == nil {
		hb.FirewallBackend = "nftables"
	} else if _, err := exec.LookPath("ufw"); err == nil {
		hb.FirewallBackend = "ufw"
	} else {
		hb.FirewallBackend = "none"
	}
	if raw, err := exec.Command("ss", "-lntupH").Output(); err == nil {
		hb.OpenPorts = parseSS(string(raw))
	}
	if raw, err := exec.Command("journalctl", "-u", "ssh", "--since", "24 hours ago", "--no-pager").Output(); err == nil {
		hb.FailedSSH24h = strings.Count(string(raw), "Failed password") + strings.Count(string(raw), "Invalid user")
	}
	hb.SuspiciousCount = suspiciousProcesses()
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

func suspiciousProcesses() int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	count := 0
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		exe, err := os.Readlink("/proc/" + entry.Name() + "/exe")
		if err != nil {
			continue
		}
		if strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/dev/shm/") || strings.Contains(exe, " (deleted)") {
			count++
		}
	}
	return count
}
