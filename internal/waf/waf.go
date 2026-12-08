package waf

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
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
)

const SocketPath = "/run/morrow-warden-waf/control.sock"

const crsRepository = "https://github.com/coreruleset/coreruleset.git"

var directivePattern = regexp.MustCompile(`(?m)^\s*SecRuleEngine\s+\S+\s*$`)
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9*.-]{1,253}$`)
var targetPattern = regexp.MustCompile(`^[A-Za-z0-9_:.[\]-]{1,160}$`)

func Validate(config model.WAFConfig) error {
	if config.Mode != "detection" && config.Mode != "blocking" {
		return errors.New("WAF mode must be detection or blocking")
	}
	if config.Scope != "all" && config.Scope != "php" && config.Scope != "selected" {
		return errors.New("WAF scope must be all, php or selected")
	}
	if config.ParanoiaLevel < 1 || config.ParanoiaLevel > 4 {
		return errors.New("WAF paranoia level must be between 1 and 4")
	}
	if config.InboundThreshold < 5 || config.InboundThreshold > 100 {
		return errors.New("WAF inbound threshold must be between 5 and 100")
	}
	if config.OutboundThreshold < 4 || config.OutboundThreshold > 100 {
		return errors.New("WAF outbound threshold must be between 4 and 100")
	}
	if config.RequestBodyLimitMB < 1 || config.RequestBodyLimitMB > 256 {
		return errors.New("WAF request body limit must be between 1 and 256 MB")
	}
	if config.Enabled && config.Scope != "all" && len(config.Sites) == 0 {
		return errors.New("select at least one website for this WAF scope")
	}
	if len(config.Sites) > 200 || len(config.TrustedIPs) > 100 || len(config.ExcludedRuleIDs) > 200 || len(config.Exclusions) > 100 {
		return errors.New("WAF configuration contains too many entries")
	}
	for _, host := range config.Sites {
		if !hostPattern.MatchString(host) || host == "*" {
			return fmt.Errorf("invalid WAF website: %s", host)
		}
	}
	for _, value := range config.TrustedIPs {
		if net.ParseIP(value) == nil {
			if _, _, err := net.ParseCIDR(value); err != nil {
				return fmt.Errorf("invalid trusted IP or CIDR: %s", value)
			}
		}
	}
	for _, id := range config.ExcludedRuleIDs {
		if id < 1 || id > 9999999 {
			return fmt.Errorf("invalid excluded rule ID: %d", id)
		}
	}
	for _, exclusion := range config.Exclusions {
		if exclusion.Host != "*" && !hostPattern.MatchString(exclusion.Host) {
			return fmt.Errorf("invalid exclusion website: %s", exclusion.Host)
		}
		if exclusion.Path != "" && (!strings.HasPrefix(exclusion.Path, "/") || strings.ContainsAny(exclusion.Path, "\r\n\"")) {
			return errors.New("exclusion path must be a safe URL path prefix")
		}
		if exclusion.Target != "" && !targetPattern.MatchString(exclusion.Target) {
			return errors.New("invalid exclusion target")
		}
		if len(exclusion.RuleIDs) == 0 {
			return errors.New("each WAF exclusion requires at least one rule ID")
		}
		for _, id := range exclusion.RuleIDs {
			if id < 1 || id > 9999999 {
				return fmt.Errorf("invalid exclusion rule ID: %d", id)
			}
		}
	}
	return nil
}

func ApplyViaHelper(config model.WAFConfig) (string, error) {
	if err := Validate(config); err != nil {
		return "", err
	}
	body, _ := json.Marshal(config)
	return helperRequest("/apply", body, 20*time.Second)
}

func CheckCRSUpdateViaHelper() (string, error) {
	return helperRequest("/check-crs-update", nil, 45*time.Second)
}

func UpgradeCRSViaHelper() (string, error) {
	return helperRequest("/upgrade-crs", nil, 3*time.Minute)
}

func helperRequest(path string, body []byte, timeout time.Duration) (string, error) {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", SocketPath)
	}}
	client := &http.Client{Transport: transport, Timeout: timeout}
	request, _ := http.NewRequest(http.MethodPost, "http://unix"+path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("WAF helper unavailable: %w", err)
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

func ApplyLocal(config model.WAFConfig) (string, error) {
	if err := Validate(config); err != nil {
		return "", err
	}
	statusPath := "/etc/morrow-warden/waf.json"
	modsecPath := "/etc/nginx/modsec/modsecurity.conf"
	overridesPath := "/etc/nginx/modsec/morrow-overrides.conf"
	afterPath := "/etc/nginx/modsec/morrow-after.conf"
	hostsPath := "/etc/nginx/modsec/morrow-enabled-hosts.data"
	wafPath := "/etc/nginx/conf.d/morrow-waf.conf"
	rawStatus, err := os.ReadFile(statusPath)
	if err != nil {
		return "", errors.New("ModSecurity is not prepared; reinstall or upgrade Morrow Warden")
	}
	var status model.WAFStatus
	if json.Unmarshal(rawStatus, &status) != nil || !status.Installed {
		return "", errors.New("ModSecurity preparation is incomplete")
	}
	paths := []string{modsecPath, overridesPath, afterPath, hostsPath, wafPath, statusPath}
	old := map[string][]byte{}
	for _, path := range paths {
		old[path], _ = os.ReadFile(path)
	}
	restore := func() {
		for path, value := range old {
			if value == nil {
				_ = os.Remove(path)
			} else {
				_ = os.WriteFile(path, value, 0o640)
			}
		}
	}

	modsec, err := os.ReadFile(modsecPath)
	if err != nil {
		return "", err
	}
	engine := "DetectionOnly"
	if config.Mode == "blocking" {
		engine = "On"
	}
	text := string(modsec)
	if directivePattern.MatchString(text) {
		text = directivePattern.ReplaceAllString(text, "SecRuleEngine "+engine)
	} else {
		text += "\nSecRuleEngine " + engine + "\n"
	}
	text = replaceDirective(text, "SecRequestBodyLimit", strconv.Itoa(config.RequestBodyLimitMB*1024*1024))
	response := "Off"
	if config.ResponseInspection {
		response = "On"
	}
	text = replaceDirective(text, "SecResponseBodyAccess", response)
	audit := "Off"
	if config.AuditLogging {
		audit = "RelevantOnly"
	}
	text = replaceDirective(text, "SecAuditEngine", audit)
	if err := atomicWrite(modsecPath, []byte(text), 0o640); err != nil {
		restore()
		return "", err
	}

	var before strings.Builder
	fmt.Fprintf(&before, "SecAction \"id:1001001,phase:1,pass,nolog,t:none,setvar:tx.paranoia_level=%d,setvar:tx.executing_paranoia_level=%d\"\n", config.ParanoiaLevel, config.ParanoiaLevel)
	fmt.Fprintf(&before, "SecAction \"id:1001002,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d\"\n", config.InboundThreshold, config.OutboundThreshold)
	if len(config.TrustedIPs) > 0 {
		fmt.Fprintf(&before, "SecRule REMOTE_ADDR \"@ipMatch %s\" \"id:1001003,phase:1,pass,nolog,ctl:ruleEngine=Off\"\n", strings.Join(config.TrustedIPs, ","))
	}
	if config.Enabled && config.Scope != "all" {
		before.WriteString("SecRule SERVER_NAME \"!@pmFromFile /etc/nginx/modsec/morrow-enabled-hosts.data\" \"id:1001004,phase:1,pass,nolog,ctl:ruleEngine=Off\"\n")
	}
	for index, exclusion := range config.Exclusions {
		before.WriteString(exclusionRule(1001100+index, exclusion))
	}
	if config.BlockUploadProgress {
		before.WriteString("SecRule ARGS_NAMES \"@streq PHP_SESSION_UPLOAD_PROGRESS\" \"id:1001050,phase:2,deny,status:418,log,auditlog,msg:'PHP session upload progress blocked',tag:'morrow/php2shell'\"\n")
	}
	if err := atomicWrite(overridesPath, []byte(before.String()), 0o640); err != nil {
		restore()
		return "", err
	}

	after := "SecRuleUpdateActionById 949110 \"deny,status:418,log,auditlog\"\nSecRuleUpdateActionById 949111 \"deny,status:418,log,auditlog\"\n"
	if !config.BlockKnownScanner {
		after += "SecRuleRemoveById 913100\n"
	}
	if !config.DetectPHPLeaks {
		after += "SecRuleRemoveById 953100\n"
	}
	if len(config.ExcludedRuleIDs) > 0 {
		ids := make([]string, 0, len(config.ExcludedRuleIDs))
		for _, id := range config.ExcludedRuleIDs {
			ids = append(ids, strconv.Itoa(id))
		}
		after += "SecRuleRemoveById " + strings.Join(ids, " ") + "\n"
	}
	if err := atomicWrite(afterPath, []byte(after), 0o640); err != nil {
		restore()
		return "", err
	}
	sites := append([]string(nil), config.Sites...)
	sort.Strings(sites)
	if err := atomicWrite(hostsPath, []byte(strings.Join(sites, "\n")+"\n"), 0o640); err != nil {
		restore()
		return "", err
	}
	enabled := "off"
	if config.Enabled {
		enabled = "on"
	}
	wafConfig := "# Managed by Morrow Warden\nmodsecurity " + enabled + ";\nmodsecurity_rules_file /etc/nginx/modsec/main.conf;\n"
	if err := atomicWrite(wafPath, []byte(wafConfig), 0o640); err != nil {
		restore()
		return "", err
	}
	status.Enabled, status.Mode, status.Scope, status.Sites = config.Enabled, config.Mode, config.Scope, sites
	status.ParanoiaLevel, status.InboundThreshold, status.OutboundThreshold = config.ParanoiaLevel, config.InboundThreshold, config.OutboundThreshold
	status.RequestBodyLimitMB, status.ResponseInspection, status.AuditLogging = config.RequestBodyLimitMB, config.ResponseInspection, config.AuditLogging
	status.TrustedIPs, status.ExcludedRuleIDs, status.Exclusions = config.TrustedIPs, config.ExcludedRuleIDs, config.Exclusions
	status.BlockKnownScanner, status.BlockUploadProgress, status.DetectPHPLeaks = config.BlockKnownScanner, config.BlockUploadProgress, config.DetectPHPLeaks
	status.UpdatedAt = time.Now().UTC()
	statusRaw, _ := json.MarshalIndent(status, "", "  ")
	statusRaw = append(statusRaw, '\n')
	if err := atomicWrite(statusPath, statusRaw, 0o640); err != nil {
		restore()
		return "", err
	}
	if group, lookupErr := user.LookupGroup("morrow-warden"); lookupErr == nil {
		if gid, parseErr := strconv.Atoi(group.Gid); parseErr == nil {
			_ = os.Chown(statusPath, 0, gid)
		}
	}
	if output, err := run(10*time.Second, "nginx", "-t"); err != nil {
		restore()
		return "", fmt.Errorf("nginx validation failed: %s", output)
	}
	if output, err := run(10*time.Second, "systemctl", "reload", "nginx"); err != nil {
		restore()
		return "", fmt.Errorf("nginx reload failed: %s", output)
	}
	state := "disabled"
	if config.Enabled {
		state = config.Mode
	}
	return "WAF configuration applied: " + state, nil
}

func CheckCRSUpdateLocal() (string, error) {
	status, err := readStatus()
	if err != nil {
		return "", err
	}
	latest, err := latestCRSVersion()
	status.CRSLastChecked = time.Now().UTC()
	if err != nil {
		status.CRSUpdateError = err.Error()
		_ = writeStatus(status)
		return "", err
	}
	status.CRSLatest = latest
	status.CRSUpdateAvailable = compareVersions(latest, status.CRS) > 0
	status.CRSUpdateError = ""
	if err := writeStatus(status); err != nil {
		return "", err
	}
	if status.CRSUpdateAvailable {
		return fmt.Sprintf("OWASP CRS %s is available; installed %s", latest, status.CRS), nil
	}
	return "OWASP CRS is up to date at " + status.CRS, nil
}

func UpgradeCRSLocal() (string, error) {
	status, err := readStatus()
	if err != nil {
		return "", err
	}
	latest, err := latestCRSVersion()
	if err != nil {
		return "", err
	}
	if compareVersions(latest, status.CRS) <= 0 {
		status.CRSLatest, status.CRSUpdateAvailable, status.CRSLastChecked, status.CRSUpdateError = latest, false, time.Now().UTC(), ""
		_ = writeStatus(status)
		return "OWASP CRS is already up to date at " + status.CRS, nil
	}
	currentParts, latestParts := versionParts(status.CRS), versionParts(latest)
	if len(currentParts) != 3 || len(latestParts) != 3 || currentParts[0] != latestParts[0] {
		return "", fmt.Errorf("automatic CRS upgrades only support the installed major version; installed %s, latest %s", status.CRS, latest)
	}
	tmp, err := os.MkdirTemp("", "morrow-crs-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	source := filepath.Join(tmp, "source")
	if output, cloneErr := run(90*time.Second, "git", "clone", "-q", "--depth", "1", "--branch", "v"+latest, crsRepository, source); cloneErr != nil {
		return "", fmt.Errorf("could not download OWASP CRS %s: %s", latest, output)
	}
	if _, err := os.Stat(filepath.Join(source, "rules", "REQUEST-949-BLOCKING-EVALUATION.conf")); err != nil {
		return "", errors.New("downloaded CRS package is incomplete")
	}
	base := "/etc/nginx/modsec"
	current := filepath.Join(base, "coreruleset")
	next := filepath.Join(base, "coreruleset.next")
	previous := filepath.Join(base, "coreruleset.previous")
	_ = os.RemoveAll(next)
	_ = os.RemoveAll(previous)
	if err := os.MkdirAll(next, 0o755); err != nil {
		return "", err
	}
	if output, copyErr := run(30*time.Second, "cp", "-a", source+"/.", next+"/"); copyErr != nil {
		return "", fmt.Errorf("could not stage CRS update: %s", output)
	}
	if setup, readErr := os.ReadFile(filepath.Join(current, "crs-setup.conf")); readErr == nil {
		if writeErr := os.WriteFile(filepath.Join(next, "crs-setup.conf"), setup, 0o644); writeErr != nil {
			return "", writeErr
		}
	}
	backup := filepath.Join("/var/backups/morrow-warden-waf", fmt.Sprintf("crs-%s-%s", status.CRS, time.Now().UTC().Format("20060102-150405")))
	if err := os.MkdirAll(filepath.Dir(backup), 0o700); err != nil {
		return "", err
	}
	if output, backupErr := run(30*time.Second, "cp", "-a", current, backup); backupErr != nil {
		return "", fmt.Errorf("could not back up current CRS: %s", output)
	}
	if err := os.Rename(current, previous); err != nil {
		return "", err
	}
	rollback := func() {
		_ = os.RemoveAll(current)
		_ = os.Rename(previous, current)
	}
	if err := os.Rename(next, current); err != nil {
		rollback()
		return "", err
	}
	if output, testErr := run(20*time.Second, "nginx", "-t"); testErr != nil {
		rollback()
		return "", fmt.Errorf("CRS %s failed Nginx validation and was rolled back: %s", latest, output)
	}
	if output, reloadErr := run(20*time.Second, "systemctl", "reload", "nginx"); reloadErr != nil {
		rollback()
		return "", fmt.Errorf("Nginx reload failed and CRS was rolled back: %s", output)
	}
	status.CRS, status.CRSLatest, status.CRSUpdateAvailable = latest, latest, false
	status.CRSLastChecked, status.CRSUpdateError, status.UpdatedAt = time.Now().UTC(), "", time.Now().UTC()
	if err := writeStatus(status); err != nil {
		rollback()
		_, _ = run(20*time.Second, "systemctl", "reload", "nginx")
		return "", fmt.Errorf("CRS status update failed and the previous rules were restored: %w", err)
	}
	_ = os.RemoveAll(previous)
	return fmt.Sprintf("OWASP CRS upgraded from %s to %s; backup %s", versionString(currentParts), latest, backup), nil
}

func latestCRSVersion() (string, error) {
	output, err := run(30*time.Second, "git", "ls-remote", "--refs", "--tags", crsRepository)
	if err != nil {
		return "", fmt.Errorf("could not check OWASP CRS releases: %s", output)
	}
	pattern := regexp.MustCompile(`refs/tags/v([0-9]+\.[0-9]+\.[0-9]+)$`)
	latest := ""
	for _, line := range strings.Split(output, "\n") {
		match := pattern.FindStringSubmatch(line)
		if len(match) == 2 && (latest == "" || compareVersions(match[1], latest) > 0) {
			latest = match[1]
		}
	}
	if latest == "" {
		return "", errors.New("no stable OWASP CRS release was found")
	}
	return latest, nil
}

func compareVersions(left, right string) int {
	a, b := versionParts(left), versionParts(right)
	for index := 0; index < 3; index++ {
		if len(a) <= index || len(b) <= index {
			break
		}
		if a[index] < b[index] {
			return -1
		}
		if a[index] > b[index] {
			return 1
		}
	}
	return 0
}

func versionParts(value string) []int {
	pieces := strings.Split(strings.TrimPrefix(value, "v"), ".")
	if len(pieces) != 3 {
		return nil
	}
	result := make([]int, 3)
	for index, piece := range pieces {
		value, err := strconv.Atoi(piece)
		if err != nil {
			return nil
		}
		result[index] = value
	}
	return result
}

func versionString(parts []int) string {
	if len(parts) != 3 {
		return "unknown"
	}
	return fmt.Sprintf("%d.%d.%d", parts[0], parts[1], parts[2])
}

func readStatus() (model.WAFStatus, error) {
	var status model.WAFStatus
	raw, err := os.ReadFile("/etc/morrow-warden/waf.json")
	if err != nil {
		return status, err
	}
	if err := json.Unmarshal(raw, &status); err != nil || !status.Installed {
		return status, errors.New("ModSecurity preparation is incomplete")
	}
	return status, nil
}

func writeStatus(status model.WAFStatus) error {
	raw, _ := json.MarshalIndent(status, "", "  ")
	raw = append(raw, '\n')
	if err := atomicWrite("/etc/morrow-warden/waf.json", raw, 0o640); err != nil {
		return err
	}
	if group, err := user.LookupGroup("morrow-warden"); err == nil {
		if gid, err := strconv.Atoi(group.Gid); err == nil {
			_ = os.Chown("/etc/morrow-warden/waf.json", 0, gid)
		}
	}
	return nil
}

func replaceDirective(text, key, value string) string {
	pattern := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `\s+.*$`)
	if pattern.MatchString(text) {
		return pattern.ReplaceAllString(text, key+" "+value)
	}
	return text + "\n" + key + " " + value + "\n"
}

func exclusionRule(id int, exclusion model.WAFExclusion) string {
	actions := []string{}
	for _, ruleID := range exclusion.RuleIDs {
		if exclusion.Target == "" {
			actions = append(actions, fmt.Sprintf("ctl:ruleRemoveById=%d", ruleID))
		} else {
			actions = append(actions, fmt.Sprintf("ctl:ruleRemoveTargetById=%d;%s", ruleID, exclusion.Target))
		}
	}
	actionText := strings.Join(actions, ",")
	if exclusion.Host == "*" && exclusion.Path == "" {
		return fmt.Sprintf("SecAction \"id:%d,phase:1,pass,nolog,%s\"\n", id, actionText)
	}
	if exclusion.Host == "*" {
		return fmt.Sprintf("SecRule REQUEST_URI \"@beginsWith %s\" \"id:%d,phase:1,pass,nolog,%s\"\n", exclusion.Path, id, actionText)
	}
	if exclusion.Path == "" {
		return fmt.Sprintf("SecRule SERVER_NAME \"@streq %s\" \"id:%d,phase:1,pass,nolog,%s\"\n", exclusion.Host, id, actionText)
	}
	return fmt.Sprintf("SecRule SERVER_NAME \"@streq %s\" \"id:%d,phase:1,pass,nolog,chain\"\n SecRule REQUEST_URI \"@beginsWith %s\" \"t:none,%s\"\n", exclusion.Host, id, exclusion.Path, actionText)
}

func atomicWrite(path string, value []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".next"
	if err := os.WriteFile(tmp, value, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(output)), err
}
