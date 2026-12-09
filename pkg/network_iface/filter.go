package network_iface

import (
	"net/netip"
	"strings"
)

// RouteCandidate describes a candidate default (0.0.0.0/0) route on an active
// network adapter for platform-independent selection and testing.
type RouteCandidate struct {
	Alias              string
	Description        string
	Index              int
	OperUp             bool
	Connected          bool
	IsSoftwareLoopback bool
	IsPropVirtual      bool
	NextHop            netip.Addr
	HasValidIPv4       bool
	Metric             uint32
}

// IsExcludedVirtualAdapter reports whether a Windows/OS adapter alias or
// description identifies a non-routable virtual/loopback adapter (such as
// Warsaw/Topaz banking plugin's "Topaz Loopback" / Microsoft KM-TEST Loopback
// Adapter, Npcap Loopback, or Lux's own Wintun/utun interface) that must never
// be chosen as the system's default outbound network interface.
func IsExcludedVirtualAdapter(alias, description string) bool {
	a := strings.ToLower(strings.TrimSpace(alias))
	d := strings.ToLower(strings.TrimSpace(description))

	if strings.HasPrefix(a, "utun") {
		return true
	}
	for _, needle := range []string{
		"km-test loopback",
		"microsoft loopback",
		"topaz loopback",
		"npcap loopback",
		"wintun",
		"itun2socks",
	} {
		if strings.Contains(a, needle) || strings.Contains(d, needle) {
			return true
		}
	}
	return false
}

// SelectBestDefaultRoute picks the lowest-metric usable default-route candidate,
// rejecting loopback/virtual adapters, on-link /0 routes with an unspecified
// NextHop (0.0.0.0), and interfaces without a valid non-APIPA IPv4 address.
// When pinnedName is non-empty, only that interface is eligible.
func SelectBestDefaultRoute(candidates []RouteCandidate, pinnedName, myTunName string) (RouteCandidate, bool) {
	pinned := strings.TrimSpace(pinnedName)
	myTun := strings.TrimSpace(myTunName)

	var best RouteCandidate
	found := false

	for _, c := range candidates {
		if !c.OperUp || !c.Connected {
			continue
		}
		if c.IsSoftwareLoopback || c.IsPropVirtual {
			continue
		}
		if myTun != "" && strings.EqualFold(strings.TrimSpace(c.Alias), myTun) {
			continue
		}
		if IsExcludedVirtualAdapter(c.Alias, c.Description) {
			continue
		}
		// Require a real, non-zero, non-loopback IPv4 default gateway.
		// Warsaw's Topaz Loopback installs 54.232.189.113/0 with NextHop=0.0.0.0.
		if !c.NextHop.IsValid() || !c.NextHop.Is4() || c.NextHop.IsUnspecified() || c.NextHop.IsLoopback() {
			continue
		}
		if !c.HasValidIPv4 {
			continue
		}
		if pinned != "" && !strings.EqualFold(strings.TrimSpace(c.Alias), pinned) {
			continue
		}
		if !found || c.Metric < best.Metric {
			best = c
			found = true
		}
	}

	return best, found
}
