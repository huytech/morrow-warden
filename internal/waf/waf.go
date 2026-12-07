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
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", SocketPath)
	}}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	request, _ := http.NewRequest(http.MethodPost, "http://unix/apply", bytes.NewReader(body))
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
	if err := atomicWrite(overridesPath, []byte(before.String()), 0o640); err != nil {
		restore()
		return "", err
	}

	after := "SecRuleUpdateActionById 949110 \"deny,status:418,log,auditlog\"\nSecRuleUpdateActionById 949111 \"deny,status:418,log,auditlog\"\n"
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
	status.TrustedIPs, status.ExcludedRuleIDs, status.Exclusions, status.UpdatedAt = config.TrustedIPs, config.ExcludedRuleIDs, config.Exclusions, time.Now().UTC()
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
