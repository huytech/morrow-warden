package agent

import "testing"

func TestParseWAFEventsGroupsRulesAndBlocks(t *testing.T) {
	raw := `2026/12/07 15:07:59 [error] 1#1: *1 [client 203.0.113.8] ModSecurity: Warning. [id "941100"] [msg "XSS Attack Detected via libinjection"] [hostname "127.0.0.1"] [uri "/search"] [unique_id "abc"], client: 203.0.113.8, server: example.com, request: "GET /search HTTP/2.0"
2026/12/07 15:07:59 [error] 1#1: *1 [client 203.0.113.8] ModSecurity: Access denied with code 403 (phase 2). [id "949110"] [msg "Inbound Anomaly Score Exceeded"] [hostname "127.0.0.1"] [uri "/search"] [unique_id "abc"], client: 203.0.113.8, server: example.com, request: "GET /search HTTP/2.0"`
	values := parseWAFEvents(raw)
	if len(values) != 1 || !values[0].Blocked || values[0].Host != "example.com" || values[0].ClientIP != "203.0.113.8" || len(values[0].RuleIDs) != 1 || values[0].RuleIDs[0] != 941100 {
		t.Fatalf("unexpected events: %#v", values)
	}
}

func TestWAFIndexPattern(t *testing.T) {
	line := `ai.ttgvn.com 45.138.12.43 - [07/Dec/2026:15:49:37 +0700] "GET /.env.bak HTTP/2.0" 403 548 http://ai.ttgvn.com/.env.bak "Mozilla/5.0 test" 179663337748.012192 http://ai.ttgvn.com/.env.bak /var/log/modsecurity/audit/20261207/file 0 4299.000000 md5:x`
	match := wafIndexPattern.FindStringSubmatch(line)
	if len(match) != 8 {
		t.Fatalf("index did not match: %#v", match)
	}
}
