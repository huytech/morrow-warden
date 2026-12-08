package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
)

var phpFPMServicePattern = regexp.MustCompile(`php([0-9]+\.[0-9]+)-fpm\.service`)

type packageManifest struct {
	Version string `json:"version"`
}

func collectWebRuntimes() []model.WebRuntime {
	values := []model.WebRuntime{}
	seen := map[string]bool{}
	if raw, err := commandOutput(5*time.Second, "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "php*-fpm.service"); err == nil || len(raw) > 0 {
		for _, match := range phpFPMServicePattern.FindAllStringSubmatch(string(raw), -1) {
			minor, service := match[1], match[0]
			if seen[service] {
				continue
			}
			seen[service] = true
			version := minor
			binary, err := exec.LookPath("php" + minor)
			if err == nil {
				if output, runErr := commandOutput(3*time.Second, binary, "-r", "echo PHP_VERSION;"); runErr == nil && strings.TrimSpace(string(output)) != "" {
					version = strings.TrimSpace(string(output))
				}
			}
			status, detail := phpRuntimeStatus(version)
			values = append(values, model.WebRuntime{Kind: "PHP-FPM", Version: version, Status: status, Detail: detail, Service: service, Path: "/etc/php/" + minor + "/fpm"})
		}
	}

	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		commRaw, _ := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
		cmdRaw, _ := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		identity := strings.ToLower(string(commRaw) + " " + strings.ReplaceAll(string(cmdRaw), "\x00", " "))
		if !strings.Contains(identity, "next-server") && !strings.Contains(identity, "next start") {
			continue
		}
		cwd, _ := os.Readlink(filepath.Join("/proc", entry.Name(), "cwd"))
		candidates := []string{
			filepath.Join(cwd, "node_modules", "next", "package.json"),
			filepath.Join(cwd, ".next", "standalone", "node_modules", "next", "package.json"),
			"/opt/morrow-warden/web/node_modules/next/package.json",
		}
		for _, path := range candidates {
			path = filepath.Clean(path)
			if seen[path] {
				continue
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var manifest packageManifest
			if json.Unmarshal(raw, &manifest) != nil || manifest.Version == "" {
				continue
			}
			seen[path] = true
			status, detail := nextRuntimeStatus(manifest.Version)
			values = append(values, model.WebRuntime{Kind: "Next.js", Version: manifest.Version, Status: status, Detail: detail, Service: "PID " + entry.Name(), Path: filepath.Dir(filepath.Dir(filepath.Dir(path)))})
			break
		}
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].Kind == values[j].Kind {
			return compareVersions(values[i].Version, values[j].Version) < 0
		}
		return values[i].Kind < values[j].Kind
	})
	return values
}

func phpRuntimeStatus(version string) (string, string) {
	parts := versionParts(version)
	if len(parts) < 2 {
		return "warn", "Version support could not be evaluated"
	}
	if parts[0] < 8 || (parts[0] == 8 && parts[1] < 2) {
		return "fail", "This PHP branch is end-of-life and no longer receives official security fixes"
	}
	minimum := map[string]string{"8.2": "8.2.35", "8.3": "8.3.36", "8.4": "8.4.27", "8.5": "8.5.12"}
	branch := fmt.Sprintf("%d.%d", parts[0], parts[1])
	if patched, ok := minimum[branch]; ok && compareVersions(version, patched) < 0 {
		return "fail", "Installed release is below the critical security baseline " + patched
	}
	if branch == "8.2" {
		return "warn", "Critical fixes are present, but PHP 8.2 security support ends on December 31, 2026"
	}
	return "pass", "PHP release meets the current critical security baseline"
}

func nextRuntimeStatus(version string) (string, string) {
	parts := versionParts(version)
	if len(parts) < 3 {
		return "warn", "Version advisory status could not be evaluated"
	}
	switch parts[0] {
	case 15:
		if compareVersions(version, "15.5.29") >= 0 {
			return "pass", "Includes the current Next.js 15 security baseline"
		}
		return "fail", "Upgrade to Next.js 15.5.29 or a current supported release"
	case 16:
		if compareVersions(version, "16.4.5") >= 0 {
			return "pass", "Includes the current Next.js 16 security baseline"
		}
		return "fail", "Upgrade to Next.js 16.4.5 or later"
	default:
		if parts[0] < 15 {
			return "fail", "Next.js release is below the current supported security baseline"
		}
		return "warn", "Release is newer than the bundled advisory baseline; verify current advisories"
	}
}

func versionParts(version string) []int {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	values := []int{}
	for _, item := range strings.Split(version, ".") {
		match := regexp.MustCompile(`^\d+`).FindString(item)
		if match == "" {
			break
		}
		value, _ := strconv.Atoi(match)
		values = append(values, value)
	}
	return values
}

func compareVersions(left, right string) int {
	a, b := versionParts(left), versionParts(right)
	for len(a) < 3 {
		a = append(a, 0)
	}
	for len(b) < 3 {
		b = append(b, 0)
	}
	for index := 0; index < 3; index++ {
		if a[index] < b[index] {
			return -1
		}
		if a[index] > b[index] {
			return 1
		}
	}
	return 0
}

func collectWebSecurityChecks(runtimes []model.WebRuntime, ports []model.Port) []model.SecurityCheck {
	checks := []model.SecurityCheck{}
	for _, runtime := range runtimes {
		if runtime.Kind != "PHP-FPM" {
			continue
		}
		parts := versionParts(runtime.Version)
		if len(parts) < 2 {
			continue
		}
		minor := fmt.Sprintf("%d.%d", parts[0], parts[1])
		settings := readPHPSettings(minor)
		if len(settings) == 0 {
			checks = append(checks, model.SecurityCheck{ID: "php-" + minor + "-config", Title: "PHP-FPM configuration / PHP " + minor, Status: "warn", Detail: "Agent could not read the effective PHP-FPM configuration"})
			continue
		}
		for _, item := range []struct {
			key, title, bad, status, detail string
		}{
			{"allow_url_include", "Remote PHP includes", "on", "fail", "allow_url_include is enabled"},
			{"display_errors", "PHP error disclosure", "on", "fail", "display_errors is enabled for PHP-FPM"},
			{"expose_php", "PHP version disclosure", "on", "warn", "expose_php is enabled"},
			{"session.cookie_httponly", "PHP session HttpOnly", "off", "warn", "session.cookie_httponly is disabled"},
			{"session.cookie_secure", "PHP secure session cookies", "off", "warn", "session.cookie_secure is disabled"},
		} {
			matchesBad := (item.bad == "on" && iniEnabled(settings[item.key])) || (item.bad == "off" && !iniEnabled(settings[item.key]))
			if matchesBad {
				checks = append(checks, model.SecurityCheck{ID: "php-" + minor + "-" + item.key, Title: item.title + " / PHP " + minor, Status: item.status, Detail: item.detail})
			}
		}
		if strings.TrimSpace(settings["disable_functions"]) == "" {
			checks = append(checks, model.SecurityCheck{ID: "php-" + minor + "-functions", Title: "Dangerous PHP functions / PHP " + minor, Status: "warn", Detail: "No process execution functions are disabled; review compatibility before restricting them"})
		}
		checks = append(checks, phpPoolChecks(minor)...)
	}
	for _, port := range ports {
		process := strings.ToLower(port.Process)
		if (strings.Contains(process, "next-server") || strings.Contains(process, "node")) && (port.Address == "0.0.0.0" || port.Address == "*" || port.Address == "::") {
			checks = append(checks, model.SecurityCheck{ID: "next-public-" + strconv.Itoa(port.Port), Title: "Public Node.js listener", Status: "warn", Detail: fmt.Sprintf("Node/Next.js is listening directly on all interfaces at port %d; prefer a loopback listener behind Nginx", port.Port)})
		}
	}
	if len(checks) == 0 {
		checks = append(checks, model.SecurityCheck{ID: "web-runtime-baseline", Title: "Web runtime baseline", Status: "pass", Detail: "No dangerous PHP-FPM or Next.js settings were detected"})
	}
	if len(checks) > 30 {
		checks = checks[:30]
	}
	return checks
}

func iniEnabled(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value == "1" || value == "on" || value == "true" || value == "yes"
}

func readPHPSettings(minor string) map[string]string {
	paths := []string{filepath.Join("/etc/php", minor, "fpm", "php.ini")}
	matches, _ := filepath.Glob(filepath.Join("/etc/php", minor, "fpm", "conf.d", "*.ini"))
	sort.Strings(matches)
	paths = append(paths, matches...)
	settings := map[string]string{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				settings[strings.ToLower(strings.TrimSpace(parts[0]))] = strings.Trim(strings.TrimSpace(parts[1]), `"'`)
			}
		}
	}
	return settings
}

func phpPoolChecks(minor string) []model.SecurityCheck {
	checks := []model.SecurityCheck{}
	paths, _ := filepath.Glob(filepath.Join("/etc/php", minor, "fpm", "pool.d", "*.conf"))
	for _, path := range paths {
		settings := map[string]string{}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				settings[strings.ToLower(strings.TrimSpace(parts[0]))] = strings.TrimSpace(parts[1])
			}
		}
		name := filepath.Base(path)
		if strings.EqualFold(settings["user"], "root") {
			checks = append(checks, model.SecurityCheck{ID: "php-pool-root-" + minor + "-" + name, Title: "Root PHP-FPM pool / " + minor, Status: "fail", Detail: name + " runs PHP workers as root"})
		}
		listen := settings["listen"]
		if strings.Contains(listen, ":") && !strings.HasPrefix(listen, "127.0.0.1:") && !strings.HasPrefix(listen, "[::1]:") {
			checks = append(checks, model.SecurityCheck{ID: "php-pool-listen-" + minor + "-" + name, Title: "Exposed PHP-FPM listener / " + minor, Status: "fail", Detail: name + " listens on " + listen})
		}
	}
	return checks
}

func collectWAFStatus() *model.WAFStatus {
	defaults := model.WAFStatus{Installed: false, Mode: "detection", Scope: "all", ParanoiaLevel: 1, InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimitMB: 128, AuditLogging: true, BlockKnownScanner: true, BlockUploadProgress: true, DetectPHPLeaks: true}
	raw, err := os.ReadFile("/etc/morrow-warden/waf.json")
	if err != nil {
		defaults.AvailableSites = collectPHPSites()
		return &defaults
	}
	var status model.WAFStatus
	if json.Unmarshal(raw, &status) != nil {
		defaults.AvailableSites = collectPHPSites()
		return &defaults
	}
	if status.Mode == "" {
		status.Mode = "detection"
	}
	if status.Scope == "" {
		status.Scope = "all"
	}
	if status.ParanoiaLevel == 0 {
		status.ParanoiaLevel = 1
	}
	if status.InboundThreshold == 0 {
		status.InboundThreshold = 5
	}
	if status.OutboundThreshold == 0 {
		status.OutboundThreshold = 4
	}
	if status.RequestBodyLimitMB == 0 {
		status.RequestBodyLimitMB = 128
	}
	if !strings.Contains(string(raw), `"blockKnownScanner"`) {
		status.BlockKnownScanner = true
	}
	if !strings.Contains(string(raw), `"blockUploadProgress"`) {
		status.BlockUploadProgress = true
	}
	if !strings.Contains(string(raw), `"detectPhpLeaks"`) {
		status.DetectPHPLeaks = true
	}
	status.PHP2ShellDirectRules = hasPHP2ShellDirectRules()
	status.AvailableSites = collectPHPSites()
	return &status
}

func hasPHP2ShellDirectRules() bool {
	paths, _ := filepath.Glob("/etc/nginx/modsec/coreruleset/rules/*.conf")
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err == nil && (strings.Contains(string(raw), "id:933230") || strings.Contains(string(raw), "id:933240") || strings.Contains(string(raw), "id:933250")) {
			return true
		}
	}
	return false
}

func collectPHPSites() []string {
	values := map[string]bool{}
	paths, _ := filepath.Glob("/etc/nginx/sites-enabled/*")
	serverName := regexp.MustCompile(`(?m)^\s*server_name\s+([^;#]+)`)
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(raw), "fastcgi_pass") || !strings.Contains(strings.ToLower(string(raw)), "php") {
			continue
		}
		for _, match := range serverName.FindAllStringSubmatch(string(raw), -1) {
			for _, host := range strings.Fields(match[1]) {
				host = strings.TrimSpace(host)
				if host != "" && host != "_" && host != "localhost" && !strings.Contains(host, "$") {
					values[host] = true
				}
			}
		}
	}
	result := make([]string, 0, len(values))
	for host := range values {
		result = append(result, host)
	}
	sort.Strings(result)
	return result
}
