package agent

import "testing"

func TestParseSSHFailuresRanksSources(t *testing.T) {
	raw := `Failed password for root from 203.0.113.10 port 5000 ssh2
Invalid user test from 198.51.100.9 port 5001
Failed password for invalid user test from 203.0.113.10 port 5002 ssh2
Accepted publickey for admin from 192.0.2.2 port 5003 ssh2`
	values, total := parseSSHFailures(raw)
	if total != 3 {
		t.Fatalf("total=%d", total)
	}
	if len(values) != 2 || values[0].IP != "203.0.113.10" || values[0].Attempts != 2 {
		t.Fatalf("unexpected values: %#v", values)
	}
}

func TestParseNftSet(t *testing.T) {
	raw := `table inet morrow_warden {
 set blocked_ipv4 {
  type ipv4_addr
  flags timeout
  elements = { 198.51.100.4 timeout 1h expires 32m10s, 203.0.113.8 }
 }
}`
	values := parseNftSet(raw, "ip")
	if len(values) != 2 || values[0].Target != "198.51.100.4" || values[0].ExpiresIn != "32m10s" || !values[1].Permanent {
		t.Fatalf("unexpected rules: %#v", values)
	}
}

func TestParseSSHDSettings(t *testing.T) {
	values := parseSSHDSettings("permitrootlogin prohibit-password\npasswordauthentication no\n")
	if values["permitrootlogin"] != "prohibit-password" || values["passwordauthentication"] != "no" {
		t.Fatalf("unexpected settings: %#v", values)
	}
}

func TestParseFailedServicesWithStatusMarker(t *testing.T) {
	raw := "marker php8.0-fpm.service loaded failed failed The PHP FastCGI Manager\nnginx.service loaded failed failed nginx server\n"
	values := parseFailedServices(raw)
	if len(values) != 2 || values[0].Name != "php8.0-fpm.service" || values[1].Name != "nginx.service" {
		t.Fatalf("unexpected services: %#v", values)
	}
}

func TestPHPSpawnedUtilityDetection(t *testing.T) {
	processes := map[int]processInfo{
		10: {pid: 10, name: "php-fpm8.0", parentPID: 1},
		11: {pid: 11, name: "bash", parentPID: 10, executable: "/usr/bin/bash"},
		12: {pid: 12, name: "nginx", parentPID: 1, executable: "/usr/sbin/nginx"},
	}
	if !phpSpawnedUtility(processes[11], processes) {
		t.Fatal("php-fpm spawned shell was not detected")
	}
	if phpSpawnedUtility(processes[12], processes) {
		t.Fatal("normal service was incorrectly detected")
	}
}

func TestParseHTTPThreatSignals(t *testing.T) {
	raw := `68.183.32.21 - - [08/Dec/2026:12:38:12 +0700] "POST /wp-login.php HTTP/1.1" 200 9645 "https://namoheritage.com.vn/wp-login.php" "bot"
68.183.32.21 - - [08/Dec/2026:12:40:17 +0700] "GET /?author=1 HTTP/1.1" 301 5 "-" "bot"
203.0.113.5 - - [08/Dec/2026:12:41:00 +0700] "GET /about HTTP/1.1" 200 500 "-" "browser"`
	values := parseHTTPThreatSignals(raw)
	if len(values) != 2 || values[0].Category != "wordpress_login" || values[0].Host != "namoheritage.com.vn" || values[1].Category != "wordpress_user_enum" {
		t.Fatalf("unexpected threat signals: %#v", values)
	}
}
