package nginxsite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

const (
	SocketPath = "/run/morrow-warden-waf/control.sock"
	StatePath  = "/etc/morrow-warden/nginx-sites.json"
	GlobalPath = "/etc/nginx/conf.d/morrow-site-policies.conf"
)

var (
	hostPattern    = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	serverNameRule = regexp.MustCompile(`(?m)^\s*server_name\s+([^;#]+)`)
	phpLocation    = regexp.MustCompile(`(?m)^\s*location\s+~\s+\\\.php\$\s*\{`)
	fastCGIPass    = regexp.MustCompile(`(?m)^([ \t]*)fastcgi_pass\s+[^;]+;`)
	managedBlock   = regexp.MustCompile(`(?ms)^[ \t]*# MORROW_SITE_POLICY_BEGIN[^\n]*\n.*?^[ \t]*# MORROW_SITE_POLICY_END[^\n]*\n?`)
	headerBlock    = regexp.MustCompile(`(?ms)^[ \t]*# MORROW_CACHE_HEADER_BEGIN[^\n]*\n.*?^[ \t]*# MORROW_CACHE_HEADER_END[^\n]*\n?`)
	serverStart    = regexp.MustCompile(`(?m)^([ \t]*)server\s*\{`)
)

type discoveredSite struct {
	Host      string
	Aliases   []string
	Path      string
	Server    string
	Version   string
	Active    bool
	PHP       bool
	Supported bool
}

func Default(host string) model.WebSitePolicy {
	return model.WebSitePolicy{Host: host, Server: "nginx", PHP: true, Supported: true, Mode: "off", RequestsPerSec: 10, Burst: 20, Connections: 20, Cache: "off", CacheMaxMB: 512}
}

func Validate(policy model.WebSitePolicy) error {
	if !hostPattern.MatchString(policy.Host) {
		return errors.New("invalid Nginx website")
	}
	if policy.Mode != "off" && policy.Mode != "observe" && policy.Mode != "enforce" {
		return errors.New("traffic mode must be off, observe or enforce")
	}
	if policy.RequestsPerSec < 1 || policy.RequestsPerSec > 1000 {
		return errors.New("request rate must be between 1 and 1000 per second")
	}
	if policy.Burst < 0 || policy.Burst > 5000 {
		return errors.New("request burst must be between 0 and 5000")
	}
	if policy.Connections < 1 || policy.Connections > 1000 {
		return errors.New("connection limit must be between 1 and 1000")
	}
	if policy.Cache != "off" && policy.Cache != "5m" && policy.Cache != "15m" && policy.Cache != "60m" {
		return errors.New("cache duration must be off, 5m, 15m or 60m")
	}
	if policy.CacheMaxMB < 64 || policy.CacheMaxMB > 4096 {
		return errors.New("cache size must be between 64 and 4096 MB")
	}
	return nil
}

func Collect() []model.WebSitePolicy {
	sites := discover()
	state, _ := readState()
	byHost := map[string]model.WebSitePolicy{}
	for _, policy := range state {
		byHost[policy.Host] = policy
	}
	result := make([]model.WebSitePolicy, 0, len(sites))
	for _, site := range sites {
		policy, ok := byHost[site.Host]
		if !ok {
			policy = Default(site.Host)
		}
		policy.Server, policy.ServerVersion, policy.ServerActive, policy.Aliases, policy.PHP, policy.Supported = site.Server, site.Version, site.Active, site.Aliases, site.PHP, site.Supported
		result = append(result, policy)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Host < result[j].Host })
	return result
}

func ApplyViaHelper(policy model.WebSitePolicy) (string, error) {
	if err := Validate(policy); err != nil {
		return "", err
	}
	body, _ := json.Marshal(policy)
	return helperRequest("/apply-nginx-site", body, 30*time.Second)
}

func ClearCacheViaHelper(host string) (string, error) {
	if !hostPattern.MatchString(host) {
		return "", errors.New("invalid Nginx website")
	}
	body, _ := json.Marshal(map[string]string{"host": host})
	return helperRequest("/clear-nginx-site-cache", body, 20*time.Second)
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
		return "", fmt.Errorf("Nginx helper unavailable: %w", err)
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

func ApplyLocal(policy model.WebSitePolicy) (string, error) {
	if err := Validate(policy); err != nil {
		return "", err
	}
	sites := discover()
	var selected *discoveredSite
	for index := range sites {
		if sites[index].Host == policy.Host {
			selected = &sites[index]
			break
		}
	}
	if selected == nil || !selected.PHP {
		return "", errors.New("website is not an active PHP Nginx site")
	}
	if selected.Server != "nginx" {
		return "", errors.New("website is detected but its web server adapter is read-only")
	}
	if !selected.Supported {
		return "", errors.New("website PHP location is not compatible with managed policies")
	}
	policy.Server, policy.ServerVersion, policy.ServerActive = selected.Server, selected.Version, selected.Active
	policy.Aliases, policy.PHP, policy.Supported, policy.UpdatedAt = selected.Aliases, selected.PHP, selected.Supported, time.Now().UTC()
	state, _ := readState()
	found := false
	for index := range state {
		if state[index].Host == policy.Host {
			state[index] = policy
			found = true
			break
		}
	}
	if !found {
		state = append(state, policy)
	}
	return applyState(state, sites, policy.Host)
}

func ClearCacheLocal(host string) (string, error) {
	if !hostPattern.MatchString(host) {
		return "", errors.New("invalid Nginx website")
	}
	known := false
	for _, site := range discover() {
		if site.Host == host {
			if site.Server != "nginx" {
				return "", errors.New("cache clearing is only available for managed Nginx sites")
			}
			known = true
			break
		}
	}
	if !known {
		return "", errors.New("website was not found")
	}
	path := filepath.Join("/var/cache/nginx/morrow", shortID(host))
	resolved, err := filepath.Abs(path)
	if err != nil || !strings.HasPrefix(resolved, "/var/cache/nginx/morrow/") {
		return "", errors.New("unsafe cache path")
	}
	if err := os.RemoveAll(resolved); err != nil {
		return "", err
	}
	if err := prepareCacheDir(resolved); err != nil {
		return "", err
	}
	return "Cache cleared for " + host, nil
}

func applyState(state []model.WebSitePolicy, sites []discoveredSite, changedHost string) (string, error) {
	available := map[string]bool{}
	for _, site := range sites {
		if site.Server == "nginx" {
			available[site.Host] = true
		}
	}
	byHost := map[string]model.WebSitePolicy{}
	for _, policy := range state {
		if available[policy.Host] && Validate(policy) == nil {
			byHost[policy.Host] = policy
		}
	}
	paths := map[string]bool{GlobalPath: true, StatePath: true}
	for _, site := range sites {
		if site.Server == "nginx" {
			paths[site.Path] = true
		}
	}
	backupBase := "/var/backups/morrow-warden-nginx-sites"
	if err := os.MkdirAll(backupBase, 0o700); err != nil {
		return "", err
	}
	backupRoot, err := os.MkdirTemp(backupBase, time.Now().UTC().Format("20060102-150405")+"-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(backupRoot, 0o700); err != nil {
		return "", err
	}
	old := map[string][]byte{}
	modes := map[string]os.FileMode{}
	written := map[string]bool{}
	var manifest strings.Builder
	for path := range paths {
		old[path], _ = os.ReadFile(path)
		if info, err := os.Stat(path); err == nil {
			modes[path] = info.Mode().Perm()
		} else {
			modes[path] = 0o640
		}
		if old[path] != nil {
			sum := sha256.Sum256([]byte(path))
			name := hex.EncodeToString(sum[:])[:16]
			if err := os.WriteFile(filepath.Join(backupRoot, name+".conf"), old[path], 0o600); err != nil {
				return "", err
			}
			fmt.Fprintf(&manifest, "%s.conf %s\n", name, path)
		}
	}
	if err := os.WriteFile(filepath.Join(backupRoot, "manifest.txt"), []byte(manifest.String()), 0o600); err != nil {
		return "", err
	}
	restore := func() {
		for path := range written {
			value := old[path]
			if value == nil {
				_ = os.Remove(path)
			} else {
				_ = os.WriteFile(path, value, modes[path])
			}
		}
	}
	for host, policy := range byHost {
		if policy.Cache != "off" {
			if err := prepareCacheDir(filepath.Join("/var/cache/nginx/morrow", shortID(host))); err != nil {
				restore()
				return "", err
			}
		}
	}
	if err := atomicWrite(GlobalPath, []byte(renderGlobal(byHost)), modes[GlobalPath]); err != nil {
		restore()
		return "", err
	}
	written[GlobalPath] = true
	for _, site := range sites {
		if site.Server != "nginx" {
			continue
		}
		raw, err := os.ReadFile(site.Path)
		if err != nil {
			restore()
			return "", err
		}
		original := string(raw)
		text := headerBlock.ReplaceAllString(managedBlock.ReplaceAllString(original, ""), "")
		if policy, ok := byHost[site.Host]; ok && (policy.Mode != "off" || policy.Cache != "off") {
			block := renderBlock(policy)
			if !fastCGIPass.MatchString(text) {
				restore()
				return "", fmt.Errorf("no supported PHP upstream found for %s", site.Host)
			}
			text = fastCGIPass.ReplaceAllStringFunc(text, func(match string) string { return block + match })
			if policy.Cache != "off" && policy.ExposeCacheHeader {
				var headerErr error
				text, headerErr = insertCacheHeader(text, site.Host)
				if headerErr != nil {
					restore()
					return "", headerErr
				}
			}
		}
		if text == original {
			continue
		}
		if err := atomicWrite(site.Path, []byte(text), modes[site.Path]); err != nil {
			restore()
			return "", err
		}
		written[site.Path] = true
	}
	sort.Slice(state, func(i, j int) bool { return state[i].Host < state[j].Host })
	raw, _ := json.MarshalIndent(state, "", "  ")
	raw = append(raw, '\n')
	if err := atomicWrite(StatePath, raw, modes[StatePath]); err != nil {
		restore()
		return "", err
	}
	written[StatePath] = true
	chownState()
	if output, err := run(15*time.Second, "nginx", "-t"); err != nil {
		restore()
		return "", fmt.Errorf("Nginx validation failed and policy was rolled back: %s", output)
	}
	if output, err := run(15*time.Second, "systemctl", "reload", "nginx"); err != nil {
		restore()
		return "", fmt.Errorf("Nginx reload failed and policy was rolled back: %s", output)
	}
	return "Nginx traffic and cache policy applied for " + changedHost, nil
}

func insertCacheHeader(text, host string) (string, error) {
	for _, match := range serverStart.FindAllStringSubmatchIndex(text, -1) {
		open := strings.Index(text[match[0]:match[1]], "{") + match[0]
		end := matchingBrace(text, open)
		if end < 0 {
			continue
		}
		block := text[match[0] : end+1]
		if !strings.Contains(block, "fastcgi_pass") || !serverBlockHasHost(block, host) {
			continue
		}
		lineEnd := strings.Index(text[open:end], "\n")
		if lineEnd < 0 {
			return "", fmt.Errorf("unsupported server block for %s", host)
		}
		position := open + lineEnd + 1
		indent := text[match[2]:match[3]] + "    "
		header := fmt.Sprintf("%s# MORROW_CACHE_HEADER_BEGIN %s\n%sadd_header X-Morrow-Cache $upstream_cache_status always;\n%s# MORROW_CACHE_HEADER_END %s\n", indent, host, indent, indent, host)
		return text[:position] + header + text[position:], nil
	}
	return "", fmt.Errorf("application server block was not found for %s", host)
}

func serverBlockHasHost(block, host string) bool {
	for _, match := range serverNameRule.FindAllStringSubmatch(block, -1) {
		for _, value := range strings.Fields(match[1]) {
			if value == host {
				return true
			}
		}
	}
	return false
}

func matchingBrace(text string, open int) int {
	depth := 0
	single, double, comment, escaped := false, false, false, false
	for index := open; index < len(text); index++ {
		ch := text[index]
		if comment {
			if ch == '\n' {
				comment = false
			}
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if !single && !double && ch == '#' {
			comment = true
			continue
		}
		if !double && ch == '\'' {
			single = !single
			continue
		}
		if !single && ch == '"' {
			double = !double
			continue
		}
		if single || double {
			continue
		}
		if ch == '{' {
			depth++
		}
		if ch == '}' {
			depth--
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}

func renderGlobal(policies map[string]model.WebSitePolicy) string {
	var out strings.Builder
	out.WriteString("# Managed by Morrow Warden. Do not edit.\n")
	cacheMaps := false
	hosts := make([]string, 0, len(policies))
	for host := range policies {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		policy := policies[host]
		id := shortID(host)
		if policy.Mode != "off" {
			fmt.Fprintf(&out, "limit_req_zone $binary_remote_addr zone=mw_req_%s:1m rate=%dr/s;\n", id, policy.RequestsPerSec)
			fmt.Fprintf(&out, "limit_conn_zone $binary_remote_addr zone=mw_conn_%s:1m;\n", id)
		}
		if policy.Cache != "off" {
			cacheMaps = true
			fmt.Fprintf(&out, "fastcgi_cache_path /var/cache/nginx/morrow/%s levels=1:2 keys_zone=mw_cache_%s:10m max_size=%dm inactive=60m use_temp_path=off;\n", id, id, policy.CacheMaxMB)
		}
	}
	if cacheMaps {
		out.WriteString(`map $request_method $morrow_cache_method { default 1; GET 0; HEAD 0; }
map $query_string $morrow_cache_query { default 1; "" 0; }
map $request_uri $morrow_cache_uri { default 0; ~*^/(wp-admin|wp-login\.php|wp-json|xmlrpc\.php|cart|checkout|my-account|feed) 1; }
map $http_cookie $morrow_cache_cookie { default 0; ~*(wordpress_logged_in|wordpress_sec|wp-postpass|comment_author|woocommerce|PHPSESSID|laravel_session) 1; }
map $http_authorization $morrow_cache_auth { default 1; "" 0; }
map "$morrow_cache_method:$morrow_cache_query:$morrow_cache_uri:$morrow_cache_cookie:$morrow_cache_auth" $morrow_skip_cache { default 1; "0:0:0:0:0" 0; }
`)
	}
	return out.String()
}

func renderBlock(policy model.WebSitePolicy) string {
	id := shortID(policy.Host)
	var out strings.Builder
	fmt.Fprintf(&out, "        # MORROW_SITE_POLICY_BEGIN %s\n", policy.Host)
	if policy.Mode != "off" {
		fmt.Fprintf(&out, "        limit_req zone=mw_req_%s burst=%d nodelay;\n", id, policy.Burst)
		fmt.Fprintf(&out, "        limit_conn mw_conn_%s %d;\n", id, policy.Connections)
		out.WriteString("        limit_req_status 429;\n        limit_conn_status 429;\n")
		if policy.Mode == "observe" {
			out.WriteString("        limit_req_dry_run on;\n        limit_conn_dry_run on;\n")
		}
	}
	if policy.Cache != "off" {
		fmt.Fprintf(&out, "        fastcgi_cache mw_cache_%s;\n", id)
		out.WriteString("        fastcgi_cache_key \"$scheme$request_method$host$request_uri\";\n")
		fmt.Fprintf(&out, "        fastcgi_cache_valid 200 %s;\n", policy.Cache)
		out.WriteString("        fastcgi_cache_bypass $morrow_skip_cache;\n        fastcgi_no_cache $morrow_skip_cache $upstream_http_set_cookie;\n        fastcgi_cache_lock on;\n        fastcgi_cache_revalidate on;\n        fastcgi_cache_background_update on;\n        fastcgi_cache_use_stale updating error timeout invalid_header http_500 http_503;\n")
	}
	fmt.Fprintf(&out, "        # MORROW_SITE_POLICY_END %s\n", policy.Host)
	return out.String()
}

func discover() []discoveredSite {
	nginx := discoverNginx()
	seen := map[string]bool{}
	for _, site := range nginx {
		seen[site.Host] = true
	}
	for _, group := range [][]discoveredSite{discoverApache(), discoverCaddy()} {
		for _, site := range group {
			if !seen[site.Host] {
				nginx = append(nginx, site)
				seen[site.Host] = true
			}
		}
	}
	return nginx
}

func discoverNginx() []discoveredSite {
	version := commandVersion("nginx", "-v")
	active := serviceActive("nginx")
	paths, _ := filepath.Glob("/etc/nginx/sites-enabled/*")
	confD, _ := filepath.Glob("/etc/nginx/conf.d/*.conf")
	paths = append(paths, confD...)
	result := []discoveredSite{}
	seenPaths := map[string]bool{}
	for _, link := range paths {
		path, err := filepath.EvalSymlinks(link)
		if err != nil {
			path = link
		}
		if seenPaths[path] {
			continue
		}
		seenPaths[path] = true
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		text := string(raw)
		php := strings.Contains(text, "fastcgi_pass") && strings.Contains(strings.ToLower(text), "php")
		if !php {
			continue
		}
		hosts := []string{}
		seen := map[string]bool{}
		for _, match := range serverNameRule.FindAllStringSubmatch(text, -1) {
			for _, host := range strings.Fields(match[1]) {
				host = strings.TrimSpace(host)
				if hostPattern.MatchString(host) && host != "localhost" && !seen[host] {
					seen[host] = true
					hosts = append(hosts, host)
				}
			}
		}
		if len(hosts) == 0 {
			continue
		}
		host := hosts[0]
		for _, candidate := range hosts {
			if !strings.HasPrefix(candidate, "www.") {
				host = candidate
				break
			}
		}
		aliases := []string{}
		for _, candidate := range hosts {
			if candidate != host {
				aliases = append(aliases, candidate)
			}
		}
		result = append(result, discoveredSite{Host: host, Aliases: aliases, Path: path, Server: "nginx", Version: version, Active: active, PHP: true, Supported: phpLocation.MatchString(text) && fastCGIPass.MatchString(text)})
	}
	return result
}

func discoverApache() []discoveredSite {
	version := commandVersion("apache2", "-v")
	if version == "" {
		version = commandVersion("httpd", "-v")
	}
	active := serviceActive("apache2") || serviceActive("httpd")
	paths, _ := filepath.Glob("/etc/apache2/sites-enabled/*.conf")
	httpdPaths, _ := filepath.Glob("/etc/httpd/conf.d/*.conf")
	paths = append(paths, httpdPaths...)
	serverName := regexp.MustCompile(`(?mi)^\s*ServerName\s+([^\s#]+)`)
	serverAlias := regexp.MustCompile(`(?mi)^\s*ServerAlias\s+([^#]+)`)
	documentRoot := regexp.MustCompile(`(?mi)^\s*DocumentRoot\s+"?([^"\s#]+)`)
	result := []discoveredSite{}
	for _, link := range paths {
		path, err := filepath.EvalSymlinks(link)
		if err != nil {
			path = link
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		text := string(raw)
		hosts := []string{}
		seen := map[string]bool{}
		if match := serverName.FindStringSubmatch(text); len(match) == 2 && hostPattern.MatchString(match[1]) {
			hosts = append(hosts, match[1])
			seen[match[1]] = true
		}
		for _, match := range serverAlias.FindAllStringSubmatch(text, -1) {
			for _, host := range strings.Fields(match[1]) {
				if hostPattern.MatchString(host) && !seen[host] {
					hosts = append(hosts, host)
					seen[host] = true
				}
			}
		}
		if len(hosts) == 0 {
			continue
		}
		rootHasPHP := false
		if match := documentRoot.FindStringSubmatch(text); len(match) == 2 {
			if _, err := os.Stat(filepath.Join(match[1], "index.php")); err == nil {
				rootHasPHP = true
			}
		}
		php := rootHasPHP || strings.Contains(strings.ToLower(text), "php")
		result = append(result, discoveredSite{Host: hosts[0], Aliases: hosts[1:], Path: path, Server: "apache", Version: version, Active: active, PHP: php, Supported: false})
	}
	return result
}

func discoverCaddy() []discoveredSite {
	path := "/etc/caddy/Caddyfile"
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	text := string(raw)
	version := commandVersion("caddy", "version")
	active := serviceActive("caddy")
	label := regexp.MustCompile(`(?m)^\s*([^#\s][^\{\n]*)\s*\{`)
	result := []discoveredSite{}
	for _, match := range label.FindAllStringSubmatch(text, -1) {
		value := strings.TrimSpace(match[1])
		if strings.HasPrefix(value, "(") {
			continue
		}
		hosts := []string{}
		for _, token := range strings.Fields(strings.ReplaceAll(value, ",", " ")) {
			token = strings.TrimPrefix(strings.TrimPrefix(token, "https://"), "http://")
			token = strings.Split(token, "/")[0]
			if host, _, err := net.SplitHostPort(token); err == nil {
				token = host
			}
			if hostPattern.MatchString(token) {
				hosts = append(hosts, token)
			}
		}
		if len(hosts) == 0 {
			continue
		}
		result = append(result, discoveredSite{Host: hosts[0], Aliases: hosts[1:], Path: path, Server: "caddy", Version: version, Active: active, PHP: strings.Contains(text, "php_fastcgi"), Supported: false})
	}
	return result
}

func readState() ([]model.WebSitePolicy, error) {
	raw, err := os.ReadFile(StatePath)
	if err != nil {
		return []model.WebSitePolicy{}, err
	}
	var state []model.WebSitePolicy
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, err
	}
	return state, nil
}

func serviceActive(name string) bool {
	output, err := run(2*time.Second, "systemctl", "is-active", name)
	return err == nil && strings.TrimSpace(output) == "active"
}

func commandVersion(name string, args ...string) string {
	output, err := run(2*time.Second, name, args...)
	if err != nil {
		return ""
	}
	line := strings.Split(output, "\n")[0]
	if index := strings.LastIndex(line, "/"); index >= 0 && index+1 < len(line) {
		return strings.TrimSpace(line[index+1:])
	}
	return strings.TrimSpace(line)
}

func prepareCacheDir(path string) error {
	base := "/var/cache/nginx/morrow"
	if err := os.MkdirAll(base, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(base, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0o750); err != nil {
		return err
	}
	account, err := user.Lookup("www-data")
	if err != nil {
		return nil
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if uidErr == nil && gidErr == nil {
		return os.Chown(path, uid, gid)
	}
	return nil
}

func shortID(host string) string {
	sum := sha256.Sum256([]byte(host))
	return hex.EncodeToString(sum[:])[:10]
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
func chownState() {
	if group, err := user.LookupGroup("morrow-warden"); err == nil {
		if gid, err := strconv.Atoi(group.Gid); err == nil {
			_ = os.Chown(StatePath, 0, gid)
		}
	}
}
func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
