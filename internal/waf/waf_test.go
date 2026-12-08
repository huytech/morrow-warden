package waf

import (
	"testing"

	"github.com/huytech/morrow-warden/internal/model"
)

func TestValidate(t *testing.T) {
	if err := Validate(model.WAFConfig{Enabled: true, Mode: "blocking", Scope: "all", ParanoiaLevel: 1, InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimitMB: 128}); err != nil {
		t.Fatal(err)
	}
	for _, value := range []model.WAFConfig{{Mode: "bad", Scope: "all", ParanoiaLevel: 1, InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimitMB: 128}, {Mode: "detection", Scope: "all", ParanoiaLevel: 0, InboundThreshold: 5, OutboundThreshold: 4, RequestBodyLimitMB: 128}, {Mode: "detection", Scope: "all", ParanoiaLevel: 1, InboundThreshold: 4, OutboundThreshold: 4, RequestBodyLimitMB: 128}} {
		if Validate(value) == nil {
			t.Fatalf("accepted invalid config: %+v", value)
		}
	}
}

func TestValidateExclusions(t *testing.T) {
	valid := model.WAFConfig{Enabled: true, Mode: "blocking", Scope: "selected", Sites: []string{"example.com"}, ParanoiaLevel: 1, InboundThreshold: 10, OutboundThreshold: 4, RequestBodyLimitMB: 64, TrustedIPs: []string{"203.0.113.10", "10.0.0.0/8"}, Exclusions: []model.WAFExclusion{{Host: "example.com", Path: "/api/search", RuleIDs: []int{941100}, Target: "ARGS:q"}}}
	if err := Validate(valid); err != nil {
		t.Fatal(err)
	}
	valid.Exclusions[0].Target = `ARGS:q"`
	if Validate(valid) == nil {
		t.Fatal("unsafe exclusion target accepted")
	}
}

func TestCompareVersions(t *testing.T) {
	if compareVersions("4.32.0", "4.31.0") <= 0 || compareVersions("4.31.0", "4.31.0") != 0 || compareVersions("4.30.9", "4.31.0") >= 0 {
		t.Fatal("semantic CRS version comparison failed")
	}
}
