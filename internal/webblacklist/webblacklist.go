package webblacklist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/waf"
)

const (
	ConfigPath = "/etc/nginx/conf.d/morrow-web-blacklist.conf"
	backupRoot = "/var/backups/morrow-warden-web-blacklist"
)

var ipv4Pattern = regexp.MustCompile(`(?m)(?:^|[,{[:space:]])((?:\d{1,3}\.){3}\d{1,3})(?:[[:space:]},]|$)`)

var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32",
	"2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
	"2a06:98c0::/29", "2c0f:f248::/32",
}

func SyncViaHelper() (string, error) {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", waf.SocketPath)
	}}
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	request, _ := http.NewRequest(http.MethodPost, "http://unix/sync-web-blacklist", bytes.NewReader(nil))
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("web blacklist helper unavailable: %w", err)
	}
	defer response.Body.Close()
	var payload struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	_ = json.NewDecoder(response.Body).Decode(&payload)
	if response.StatusCode != http.StatusOK {
		if payload.Error == "" {
			payload.Error = response.Status
		}
		return "", errors.New(payload.Error)
	}
	return payload.Message, nil
}

func SyncLocal() (string, error) {
	raw, err := exec.Command("nft", "list", "set", "inet", "morrow_warden", "blocked_ipv4").CombinedOutput()
	if err != nil && !strings.Contains(strings.ToLower(string(raw)), "no such file") {
		return "", fmt.Errorf("read Morrow nftables set: %s", strings.TrimSpace(string(raw)))
	}
	ips := parseBlockedIPv4(string(raw))
	content := renderConfig(ips)
	current, _ := os.ReadFile(ConfigPath)
	if string(current) == content {
		return fmt.Sprintf("Web blacklist already current with %d IPs", len(ips)), nil
	}
	if err := os.MkdirAll(filepath.Dir(ConfigPath), 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(backupRoot, 0o700); err != nil {
		return "", err
	}
	backup := ""
	if len(current) > 0 {
		backup = filepath.Join(backupRoot, time.Now().UTC().Format("20060102-150405.000000000")+".conf")
		if err := os.WriteFile(backup, current, 0o600); err != nil {
			return "", err
		}
	}
	tmp := ConfigPath + ".next"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, ConfigPath); err != nil {
		return "", err
	}
	if output, testErr := exec.Command("nginx", "-t").CombinedOutput(); testErr != nil {
		if len(current) == 0 {
			_ = os.Remove(ConfigPath)
		} else {
			_ = os.WriteFile(ConfigPath, current, 0o644)
		}
		return "", fmt.Errorf("Nginx rejected web blacklist: %s", strings.TrimSpace(string(output)))
	}
	if output, reloadErr := exec.Command("systemctl", "reload", "nginx").CombinedOutput(); reloadErr != nil {
		if len(current) == 0 {
			_ = os.Remove(ConfigPath)
		} else {
			_ = os.WriteFile(ConfigPath, current, 0o644)
		}
		_ = exec.Command("nginx", "-t").Run()
		return "", fmt.Errorf("reload Nginx after web blacklist: %s", strings.TrimSpace(string(output)))
	}
	_ = pruneBackups(20)
	return fmt.Sprintf("Web blacklist synchronized with %d IPs", len(ips)), nil
}

func parseBlockedIPv4(raw string) []string {
	seen := map[string]bool{}
	for _, match := range ipv4Pattern.FindAllStringSubmatch(raw, -1) {
		ip := net.ParseIP(match[1])
		if ip == nil || ip.To4() == nil || cloudflareIP(ip) {
			continue
		}
		seen[ip.String()] = true
	}
	values := make([]string, 0, len(seen))
	for ip := range seen {
		values = append(values, ip)
	}
	sort.Slice(values, func(i, j int) bool {
		return bytes.Compare(net.ParseIP(values[i]).To4(), net.ParseIP(values[j]).To4()) < 0
	})
	return values
}

func cloudflareIP(ip net.IP) bool {
	for _, value := range cloudflareRanges {
		_, network, err := net.ParseCIDR(value)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func renderConfig(ips []string) string {
	var out strings.Builder
	out.WriteString("# Managed by Morrow Warden. Manual changes are replaced.\n")
	out.WriteString("# Trust Cloudflare only from its published proxy networks.\n")
	for _, value := range cloudflareRanges {
		fmt.Fprintf(&out, "set_real_ip_from %s;\n", value)
	}
	out.WriteString("real_ip_header CF-Connecting-IP;\nreal_ip_recursive on;\n")
	out.WriteString("# Block the same client IPs at HTTP access phase, including traffic through Cloudflare.\n")
	for _, ip := range ips {
		fmt.Fprintf(&out, "deny %s;\n", ip)
	}
	return out.String()
}

func pruneBackups(keep int) error {
	entries, err := os.ReadDir(backupRoot)
	if err != nil {
		return err
	}
	if len(entries) <= keep {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries[:len(entries)-keep] {
		_ = os.Remove(filepath.Join(backupRoot, entry.Name()))
	}
	return nil
}
