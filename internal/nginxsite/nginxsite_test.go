package nginxsite

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huytech/morrow-warden/internal/model"
)

func TestValidatePolicy(t *testing.T) {
	policy := Default("example.com")
	policy.Mode = "observe"
	policy.Cache = "15m"
	if err := Validate(policy); err != nil {
		t.Fatal(err)
	}
	policy.Cache = "forever"
	if Validate(policy) == nil {
		t.Fatal("invalid cache duration accepted")
	}
}

func TestRenderManagedPolicy(t *testing.T) {
	policy := model.WebSitePolicy{Host: "example.com", Mode: "observe", RequestsPerSec: 8, Burst: 16, Connections: 12, Cache: "5m", CacheMaxMB: 256}
	global := renderGlobal(map[string]model.WebSitePolicy{policy.Host: policy})
	block := renderBlock(policy)
	for _, value := range []string{"limit_req_zone", "fastcgi_cache_path", "morrow_skip_cache"} {
		if !strings.Contains(global, value) {
			t.Fatalf("global config missing %s", value)
		}
	}
	for _, value := range []string{"limit_req_dry_run on", "fastcgi_cache_valid 200 5m", "fastcgi_no_cache", "MORROW_SITE_POLICY_BEGIN"} {
		if !strings.Contains(block, value) {
			t.Fatalf("site policy missing %s", value)
		}
	}
}

func TestManagedBlockCanBeReplaced(t *testing.T) {
	original := "location ~ \\.php$ {\n        # MORROW_SITE_POLICY_BEGIN example.com\n        limit_req zone=x;\n        # MORROW_SITE_POLICY_END example.com\n        fastcgi_pass unix:/run/php.sock;\n}\n"
	clean := managedBlock.ReplaceAllString(original, "")
	if strings.Contains(clean, "MORROW_SITE_POLICY") || !strings.Contains(clean, "fastcgi_pass") {
		t.Fatal("managed policy cleanup damaged the PHP location")
	}
}

func TestGeneratedConfigAcceptedByNginx(t *testing.T) {
	if os.Getenv("MORROW_TEST_NGINX_CONFIG") != "1" {
		t.Skip("set MORROW_TEST_NGINX_CONFIG=1 for the host integration test")
	}
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not installed")
	}
	dir := t.TempDir()
	cacheRoot := filepath.Join(dir, "cache")
	if err := os.MkdirAll(cacheRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	policy := model.WebSitePolicy{Host: "example.com", Mode: "observe", RequestsPerSec: 8, Burst: 16, Connections: 12, Cache: "5m", CacheMaxMB: 64, ExposeCacheHeader: true}
	global := strings.ReplaceAll(renderGlobal(map[string]model.WebSitePolicy{policy.Host: policy}), "/var/cache/nginx/morrow/", cacheRoot+"/")
	server := "server {\n    listen 127.0.0.1:18081;\n    server_name example.com;\n    add_header X-Frame-Options SAMEORIGIN;\n    location ~ \\.php$ {\n" + renderBlock(policy) + "fastcgi_pass 127.0.0.1:9000;\n    }\n}\n"
	server, err = insertCacheHeader(server, policy.Host)
	if err != nil {
		t.Fatal(err)
	}
	config := "pid " + filepath.Join(dir, "nginx.pid") + ";\nevents {}\nhttp {\n" + global + server + "}\n"
	path := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(nginx, "-t", "-p", dir+"/", "-c", path).CombinedOutput()
	if err != nil {
		t.Fatalf("generated config rejected: %v\n%s\n%s", err, output, config)
	}
}

func TestInsertCacheHeaderAtServerLevel(t *testing.T) {
	config := "server {\n    server_name example.com www.example.com;\n    add_header X-Frame-Options SAMEORIGIN;\n    location ~ \\.php$ { fastcgi_pass 127.0.0.1:9000; }\n}\nserver { server_name other.example; return 301 /; }\n"
	updated, err := insertCacheHeader(config, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(updated, "add_header X-Morrow-Cache $upstream_cache_status always;") {
		t.Fatal("cache header was not inserted")
	}
	if !strings.Contains(updated, "add_header X-Frame-Options SAMEORIGIN;") {
		t.Fatal("existing security header was removed")
	}
	if strings.Count(updated, "MORROW_CACHE_HEADER_BEGIN") != 1 {
		t.Fatal("cache header was inserted in multiple server blocks")
	}
	clean := headerBlock.ReplaceAllString(updated, "")
	if strings.Contains(clean, "X-Morrow-Cache") {
		t.Fatal("managed cache header could not be removed")
	}
}
