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
	"strconv"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
)

const SocketPath = "/run/morrow-warden-waf/control.sock"

var directivePattern = regexp.MustCompile(`(?m)^\s*SecRuleEngine\s+\S+\s*$`)

func Validate(config model.WAFConfig) error {
	if config.Mode != "detection" && config.Mode != "blocking" {
		return errors.New("WAF mode must be detection or blocking")
	}
	if config.ParanoiaLevel < 1 || config.ParanoiaLevel > 4 {
		return errors.New("WAF paranoia level must be between 1 and 4")
	}
	if config.InboundThreshold < 5 || config.InboundThreshold > 100 {
		return errors.New("WAF inbound threshold must be between 5 and 100")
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
	wafPath := "/etc/nginx/conf.d/morrow-waf.conf"
	rawStatus, err := os.ReadFile(statusPath)
	if err != nil {
		return "", errors.New("ModSecurity is not prepared; reinstall or upgrade Morrow Warden")
	}
	var status model.WAFStatus
	if json.Unmarshal(rawStatus, &status) != nil || !status.Installed {
		return "", errors.New("ModSecurity preparation is incomplete")
	}
	old := map[string][]byte{}
	for _, path := range []string{modsecPath, overridesPath, wafPath, statusPath} {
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
	if err := atomicWrite(modsecPath, []byte(text), 0o640); err != nil {
		restore()
		return "", err
	}
	overrides := fmt.Sprintf("SecAction \"id:1001001,phase:1,pass,nolog,t:none,setvar:tx.paranoia_level=%d,setvar:tx.executing_paranoia_level=%d\"\nSecAction \"id:1001002,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=%d\"\n", config.ParanoiaLevel, config.ParanoiaLevel, config.InboundThreshold)
	if err := atomicWrite(overridesPath, []byte(overrides), 0o640); err != nil {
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
	status.Enabled, status.Mode, status.ParanoiaLevel, status.InboundThreshold, status.UpdatedAt = config.Enabled, config.Mode, config.ParanoiaLevel, config.InboundThreshold, time.Now().UTC()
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
