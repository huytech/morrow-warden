package agent

import "testing"

func TestWebRuntimeVersionStatus(t *testing.T) {
	cases := []struct {
		name, version, want string
	}{
		{"php eol", "7.4.33", "fail"},
		{"php unpatched", "8.2.18", "fail"},
		{"php ending patched", "8.2.35", "warn"},
		{"php 83 unpatched", "8.3.35", "fail"},
		{"php supported", "8.3.36", "pass"},
		{"next vulnerable", "16.4.4", "fail"},
		{"next patched", "16.4.6", "pass"},
		{"next 15 patched", "15.5.29", "pass"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			var got string
			if item.name[:3] == "php" {
				got, _ = phpRuntimeStatus(item.version)
			} else {
				got, _ = nextRuntimeStatus(item.version)
			}
			if got != item.want {
				t.Fatalf("%s status=%s want=%s", item.version, got, item.want)
			}
		})
	}
}

func TestCompareVersionsHandlesSuffixes(t *testing.T) {
	if compareVersions("16.4.5-canary.1", "16.4.5") != 0 || compareVersions("15.5.28", "15.5.29") >= 0 {
		t.Fatal("semantic version comparison failed")
	}
}
