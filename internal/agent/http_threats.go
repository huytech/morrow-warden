package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
)

var nginxAccessPattern = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) ([^ ]+) [^"]+" ([0-9]{3}) \S+ "([^"]*)"`)

func collectHTTPThreatSignals() []model.ThreatSignal {
	raw, err := commandOutput(5*time.Second, "tail", "-n", "5000", "/var/log/nginx/access.log")
	if err != nil && len(raw) == 0 {
		if fallback, readErr := os.ReadFile("/var/log/nginx/access.log"); readErr == nil && len(fallback) < 4<<20 {
			raw = fallback
		} else {
			return []model.ThreatSignal{}
		}
	}
	return parseHTTPThreatSignals(string(raw))
}

func parseHTTPThreatSignals(raw string) []model.ThreatSignal {
	values := []model.ThreatSignal{}
	for _, line := range strings.Split(raw, "\n") {
		match := nginxAccessPattern.FindStringSubmatch(line)
		if len(match) != 7 {
			continue
		}
		ip := net.ParseIP(match[1])
		if ip == nil || ip.To4() == nil || !ip.IsGlobalUnicast() {
			continue
		}
		status, _ := strconv.Atoi(match[5])
		category := classifyHTTPRequest(match[3], match[4], status)
		if category == "" {
			continue
		}
		when, err := time.Parse("02/Jan/2006:15:04:05 -0700", match[2])
		if err != nil {
			continue
		}
		sum := sha256.Sum256([]byte(line))
		host := ""
		if ref, err := url.Parse(match[6]); err == nil {
			host = strings.ToLower(ref.Hostname())
		}
		values = append(values, model.ThreatSignal{
			ID: "nginx:" + hex.EncodeToString(sum[:12]), Time: when.UTC(), IP: ip.String(), Source: "nginx",
			Category: category, Host: host, Path: match[4], Count: 1,
		})
	}
	if len(values) > 500 {
		values = values[len(values)-500:]
	}
	return values
}

func classifyHTTPRequest(method, rawPath string, status int) string {
	path := strings.ToLower(rawPath)
	switch {
	case method == "POST" && strings.Contains(path, "/wp-login.php") && status == 200:
		return "wordpress_login"
	case method == "POST" && strings.Contains(path, "/xmlrpc.php") && status == 200:
		return "wordpress_xmlrpc"
	case strings.Contains(path, "?author=") || strings.Contains(path, "&author="):
		return "wordpress_user_enum"
	case strings.Contains(path, "/.env") || strings.Contains(path, "/.git") || strings.Contains(path, "wp-config") || strings.Contains(path, "phpinfo.php"):
		return "sensitive_file_probe"
	case (status == 403 || status == 404) && (strings.Contains(path, "shell.php") || strings.Contains(path, "wso.php") || strings.Contains(path, "r57.php") || strings.Contains(path, "/cache.php")):
		return "webshell_probe"
	default:
		return ""
	}
}
