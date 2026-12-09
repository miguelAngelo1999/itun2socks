package network_iface

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsExcludedVirtualAdapter(t *testing.T) {
	assert.True(t, IsExcludedVirtualAdapter("Topaz Loopback", "Microsoft KM-TEST Loopback Adapter"))
	assert.True(t, IsExcludedVirtualAdapter("Loopback", "Microsoft KM-TEST Loopback Adapter"))
	assert.True(t, IsExcludedVirtualAdapter("Topaz Loopback", "Generic Adapter"))
	assert.True(t, IsExcludedVirtualAdapter("utun0", "Wintun Userspace Tunnel"))
	assert.True(t, IsExcludedVirtualAdapter("Lux", "itun2socks Tunnel"))
	assert.True(t, IsExcludedVirtualAdapter("Npcap Loopback Adapter", "Npcap"))

	assert.False(t, IsExcludedVirtualAdapter("Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz"))
	assert.False(t, IsExcludedVirtualAdapter("Ethernet", "Intel(R) Ethernet Connection (17) I219-LM"))
}

func TestSelectBestDefaultRoute_RejectsTopazLoopbackAtBoot(t *testing.T) {
	// Exact Dona Carminha boot state: Warsaw's Topaz Loopback is Up with
	// 54.232.189.113/0 (NextHop=0.0.0.0, metric=25) while Wi-Fi has no DHCP yet.
	candidates := []RouteCandidate{
		{
			Alias:        "Topaz Loopback",
			Description:  "Microsoft KM-TEST Loopback Adapter",
			Index:        19,
			OperUp:       true,
			Connected:    true,
			NextHop:      netip.MustParseAddr("0.0.0.0"),
			HasValidIPv4: false, // /0 prefix rejected
			Metric:       25 + 256,
		},
	}

	_, ok := SelectBestDefaultRoute(candidates, "", "utun0")
	assert.False(t, ok, "must return no default route while only Topaz Loopback is up")
}

func TestSelectBestDefaultRoute_PicksWiFiOverLowerMetricTopazLoopback(t *testing.T) {
	candidates := []RouteCandidate{
		{
			Alias:        "Topaz Loopback",
			Description:  "Microsoft KM-TEST Loopback Adapter",
			Index:        19,
			OperUp:       true,
			Connected:    true,
			NextHop:      netip.MustParseAddr("0.0.0.0"),
			HasValidIPv4: true, // even if an adapter had a /32 IPv4, NextHop=0.0.0.0 + KM-TEST must reject it
			Metric:       10,
		},
		{
			Alias:        "Wi-Fi",
			Description:  "Intel(R) Wi-Fi 6E AX211 160MHz",
			Index:        2,
			OperUp:       true,
			Connected:    true,
			NextHop:      netip.MustParseAddr("10.60.2.1"),
			HasValidIPv4: true,
			Metric:       35,
		},
	}

	best, ok := SelectBestDefaultRoute(candidates, "", "utun0")
	require.True(t, ok)
	assert.Equal(t, "Wi-Fi", best.Alias)
	assert.Equal(t, 2, best.Index)
}

func TestSelectBestDefaultRoute_RejectsZeroNextHopEvenOnUnknownAdapter(t *testing.T) {
	candidates := []RouteCandidate{
		{
			Alias:        "Mystery Virtual Adapter",
			Description:  "Custom Banking Driver",
			Index:        22,
			OperUp:       true,
			Connected:    true,
			NextHop:      netip.MustParseAddr("0.0.0.0"),
			HasValidIPv4: true,
			Metric:       5,
		},
	}

	_, ok := SelectBestDefaultRoute(candidates, "", "")
	assert.False(t, ok, "on-link 0.0.0.0/0 routes with NextHop=0.0.0.0 must never be selected")
}

func TestSelectBestDefaultRoute_RespectsPinnedInterfaceAndSkipsMyTun(t *testing.T) {
	candidates := []RouteCandidate{
		{
			Alias:        "utun0",
			Description:  "Wintun Userspace Tunnel",
			Index:        9,
			OperUp:       true,
			Connected:    true,
			NextHop:      netip.MustParseAddr("10.255.0.1"),
			HasValidIPv4: true,
			Metric:       1,
		},
		{
			Alias:        "Ethernet",
			Description:  "Intel(R) I219-LM",
			Index:        18,
			OperUp:       true,
			Connected:    true,
			NextHop:      netip.MustParseAddr("10.60.2.1"),
			HasValidIPv4: true,
			Metric:       25,
		},
		{
			Alias:        "Wi-Fi",
			Description:  "Intel(R) Wi-Fi 6E AX211 160MHz",
			Index:        2,
			OperUp:       true,
			Connected:    true,
			NextHop:      netip.MustParseAddr("10.60.2.1"),
			HasValidIPv4: true,
			Metric:       35,
		},
	}

	// Unpinned skips utun0 and chooses lowest-metric physical NIC (Ethernet).
	best, ok := SelectBestDefaultRoute(candidates, "", "utun0")
	require.True(t, ok)
	assert.Equal(t, "Ethernet", best.Alias)

	// Pinned to Wi-Fi chooses Wi-Fi even when Ethernet has lower metric.
	best, ok = SelectBestDefaultRoute(candidates, "Wi-Fi", "utun0")
	require.True(t, ok)
	assert.Equal(t, "Wi-Fi", best.Alias)

	// Pinned to missing interface does not fall back to another interface.
	_, ok = SelectBestDefaultRoute(candidates, "NonExistent", "utun0")
	assert.False(t, ok)
}
