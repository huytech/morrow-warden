package waf

import (
	"github.com/huytech/morrow-warden/internal/model"
	"testing"
)

func TestValidate(t *testing.T) {
	if err := Validate(model.WAFConfig{Enabled: true, Mode: "blocking", ParanoiaLevel: 1, InboundThreshold: 5}); err != nil {
		t.Fatal(err)
	}
	for _, value := range []model.WAFConfig{{Mode: "bad", ParanoiaLevel: 1, InboundThreshold: 5}, {Mode: "detection", ParanoiaLevel: 0, InboundThreshold: 5}, {Mode: "detection", ParanoiaLevel: 1, InboundThreshold: 4}} {
		if Validate(value) == nil {
			t.Fatalf("accepted invalid config: %+v", value)
		}
	}
}
