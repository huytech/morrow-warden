package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type Manager struct{ ProtectedPorts map[int]bool }

func New(protected []int) *Manager {
	values := map[int]bool{}
	for _, port := range protected {
		values[port] = true
	}
	return &Manager{ProtectedPorts: values}
}

func (m *Manager) Apply(kind, target string, ttlSeconds int) (string, error) {
	if _, err := exec.LookPath("nft"); err != nil {
		return "", errors.New("nft command is unavailable")
	}
	if err := m.ensure(); err != nil {
		return "", err
	}
	switch kind {
	case "block_ip":
		ip := net.ParseIP(target)
		if ip == nil || ip.To4() == nil || !ip.IsGlobalUnicast() {
			return "", errors.New("invalid or protected IPv4 address")
		}
		if localAddress(ip) {
			return "", errors.New("the server's own IP address is protected")
		}
		if ttlSeconds == 0 {
			return m.script(fmt.Sprintf("add element inet morrow_warden blocked_ipv4 { %s }\n", ip.String()))
		}
		return m.script(fmt.Sprintf("add element inet morrow_warden blocked_ipv4 { %s timeout %ds }\n", ip.String(), boundedTTL(ttlSeconds)))
	case "unblock_ip":
		ip := net.ParseIP(target)
		if ip == nil || ip.To4() == nil {
			return "", errors.New("invalid IPv4 address")
		}
		return m.script(fmt.Sprintf("delete element inet morrow_warden blocked_ipv4 { %s }\n", ip.String()))
	case "block_port":
		port, err := strconv.Atoi(target)
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("invalid TCP port")
		}
		if m.ProtectedPorts[port] {
			return "", fmt.Errorf("port %d is protected", port)
		}
		return m.script(fmt.Sprintf("add element inet morrow_warden blocked_tcp_ports { %d timeout %ds }\n", port, boundedTTL(ttlSeconds)))
	case "unblock_port":
		port, err := strconv.Atoi(target)
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("invalid TCP port")
		}
		return m.script(fmt.Sprintf("delete element inet morrow_warden blocked_tcp_ports { %d }\n", port))
	default:
		return "", errors.New("unsupported firewall action")
	}
}

func localAddress(target net.IP) bool {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		value := address.String()
		if ip, _, err := net.ParseCIDR(value); err == nil && ip.Equal(target) {
			return true
		}
		if ip := net.ParseIP(value); ip != nil && ip.Equal(target) {
			return true
		}
	}
	return false
}

func boundedTTL(value int) int {
	if value < 60 {
		return 60
	}
	if value > 2592000 {
		return 2592000
	}
	return value
}

func (m *Manager) ensure() error {
	tableExists := nftCheck("list", "table", "inet", "morrow_warden")
	complete := tableExists &&
		nftCheck("list", "set", "inet", "morrow_warden", "blocked_ipv4") &&
		nftCheck("list", "set", "inet", "morrow_warden", "blocked_tcp_ports") &&
		nftCheck("list", "chain", "inet", "morrow_warden", "input")
	if complete {
		return nil
	}
	prefix := ""
	if tableExists {
		prefix = "delete table inet morrow_warden\n"
	}
	script := prefix + `add table inet morrow_warden
add set inet morrow_warden blocked_ipv4 { type ipv4_addr; flags timeout; }
add set inet morrow_warden blocked_tcp_ports { type inet_service; flags timeout; }
add chain inet morrow_warden input { type filter hook input priority -5; policy accept; }
add rule inet morrow_warden input ip saddr @blocked_ipv4 counter drop
add rule inet morrow_warden input tcp dport @blocked_tcp_ports counter drop
`
	_, err := m.script(script)
	return err
}

func nftCheck(args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "nft", args...).Run() == nil
}

func (m *Manager) script(value string) (string, error) {
	command := exec.Command("nft", "-f", "-")
	command.Stdin = strings.NewReader(value)
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	done := make(chan error, 1)
	go func() { done <- command.Run() }()
	select {
	case err := <-done:
		if err != nil {
			return output.String(), fmt.Errorf("nft failed: %s", strings.TrimSpace(output.String()))
		}
		return strings.TrimSpace(output.String()), nil
	case <-time.After(10 * time.Second):
		_ = command.Process.Kill()
		return "", errors.New("nft command timed out")
	}
}
