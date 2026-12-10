package webblacklist

import (
	"strings"
	"testing"
)

func TestParseBlockedIPv4FiltersCloudflareAndSorts(t *testing.T) {
	raw := `elements = { 198.51.100.9 timeout 1h, 104.22.20.44 timeout 5m, 203.0.113.4 }`
	values := parseBlockedIPv4(raw)
	if len(values) != 2 || values[0] != "198.51.100.9" || values[1] != "203.0.113.4" {
		t.Fatalf("unexpected values: %#v", values)
	}
}

func TestRenderConfigUsesTrustedRealIPAndDeny(t *testing.T) {
	value := renderConfig([]string{"198.51.100.9"})
	for _, expected := range []string{"set_real_ip_from 173.245.48.0/20;", "real_ip_header CF-Connecting-IP;", "real_ip_recursive on;", "deny 198.51.100.9;"} {
		if !strings.Contains(value, expected) {
			t.Fatalf("missing %s", expected)
		}
	}
}
