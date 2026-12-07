package firewall

import "testing"

func TestTTLBounds(t *testing.T) {
	if boundedTTL(1) != 60 || boundedTTL(999999) != 86400 || boundedTTL(300) != 300 {
		t.Fatal("TTL bounds are incorrect")
	}
}

func TestProtectedPort(t *testing.T) {
	m := New([]int{22})
	if !m.ProtectedPorts[22] {
		t.Fatal("SSH port is not protected")
	}
}
