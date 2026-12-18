package network_iface

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func snap(name string, flags net.Flags, addrs ...string) LinkSnapshot {
	s := LinkSnapshot{Name: name, Flags: flags}
	for _, a := range addrs {
		s.Addrs = append(s.Addrs, netip.MustParseAddr(a))
	}
	return s
}

const upRunning = net.FlagUp | net.FlagRunning | net.FlagBroadcast | net.FlagMulticast

func TestIsPhysicalLinkCandidate_RealLinks(t *testing.T) {
	// The exact Mac state during the VPN-drop blip: en7 (USB Ethernet) kept
	// 192.168.1.14 the whole time.
	assert.True(t, IsPhysicalLinkCandidate(snap("en7", upRunning, "192.168.1.14")))
	assert.True(t, IsPhysicalLinkCandidate(snap("en0", upRunning, "fe80::1", "10.0.0.5")))
	assert.True(t, IsPhysicalLinkCandidate(snap("en0", upRunning, "2804:868:3:cd17::5")))
	assert.True(t, IsPhysicalLinkCandidate(snap("Wi-Fi", upRunning, "192.168.0.10")))
	assert.True(t, IsPhysicalLinkCandidate(snap("Ethernet", upRunning, "10.1.2.3")))
	assert.True(t, IsPhysicalLinkCandidate(snap("Local Area Connection", upRunning, "10.1.2.3")))
}

func TestIsPhysicalLinkCandidate_RejectsVirtualAndVPN(t *testing.T) {
	ptp := net.FlagUp | net.FlagRunning | net.FlagPointToPoint
	for _, s := range []LinkSnapshot{
		snap("utun4", ptp, "10.8.0.2"),
		snap("utun4", upRunning, "10.8.0.2"),
		snap("ipsec0", upRunning, "10.60.0.9"),
		snap("ppp0", upRunning, "10.60.0.9"),
		snap("wg0", upRunning, "10.7.0.2"),
		snap("bridge100", upRunning, "192.168.64.1"),
		snap("vmnet8", upRunning, "172.16.1.1"),
		snap("awdl0", upRunning, "fe80::2"),
		snap("lo0", net.FlagUp|net.FlagRunning|net.FlagLoopback, "127.0.0.1"),
		snap("vEthernet (WSL)", upRunning, "172.20.0.1"),
		snap("Topaz Loopback", upRunning, "54.232.189.113"),
		snap("Local Area Connection* 2", upRunning, "192.168.137.1"),
		snap("Tailscale", upRunning, "100.64.0.5"),
	} {
		assert.False(t, IsPhysicalLinkCandidate(s), "%s must not count as Wi-Fi/Ethernet", s.Name)
	}
}

func TestIsPhysicalLinkCandidate_RequiresUsableAddressAndRunning(t *testing.T) {
	// Wi-Fi associating / DHCP failed: APIPA or link-local only.
	assert.False(t, IsPhysicalLinkCandidate(snap("en0", upRunning, "169.254.187.141")))
	assert.False(t, IsPhysicalLinkCandidate(snap("en0", upRunning, "fe80::1")))
	assert.False(t, IsPhysicalLinkCandidate(snap("en0", upRunning)))
	// Cable unplugged: Up but not Running.
	assert.False(t, IsPhysicalLinkCandidate(snap("en7", net.FlagUp|net.FlagBroadcast, "192.168.1.14")))
	// Administratively down.
	assert.False(t, IsPhysicalLinkCandidate(snap("en7", net.FlagRunning, "192.168.1.14")))
}

func TestPhysicalLinks_DoesNotError(t *testing.T) {
	_, err := PhysicalLinks()
	assert.NoError(t, err)
}
