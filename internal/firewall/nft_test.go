package firewall

import (
	"net"
	"testing"
)

func TestTTLBounds(t *testing.T) {
	if boundedTTL(1) != 60 || boundedTTL(9999999) != 2592000 || boundedTTL(300) != 300 {
		t.Fatal("TTL bounds are incorrect")
	}
}

func TestProtectedPort(t *testing.T) {
	m := New([]int{22})
	if !m.ProtectedPorts[22] {
		t.Fatal("SSH port is not protected")
	}
}

func TestLocalAddressProtectsLoopback(t *testing.T) {
	if !localAddress(net.ParseIP("127.0.0.1")) {
		t.Fatal("loopback should be recognized as a local address")
	}
}
