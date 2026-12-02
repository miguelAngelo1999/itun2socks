package executor

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/igoogolx/itun2socks/internal/cfg"
	cfgTun "github.com/igoogolx/itun2socks/internal/cfg/tun"
	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/pac"
	sTun "github.com/sagernet/sing-tun"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prefixesContainIP(prefixes []netip.Prefix, ipStr string) bool {
	addr := netip.MustParseAddr(ipStr)
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func TestCollectBypassCidrs(t *testing.T) {
	origDiscover := discoverLocalLanPrefixesFn
	discoverLocalLanPrefixesFn = func(string) []netip.Prefix { return nil }
	t.Cleanup(func() { discoverLocalLanPrefixesFn = origDiscover })

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	content := `{
		"setting": {
			"bypassCidrs": ["10.0.0.0/8", "192.168.1.1", "203.0.113.0/24"]
		},
		"proxy": [
			{"id": "proxy1", "server": "1.2.3.4"}
		],
		"rules": [
			"IP-CIDR,172.16.0.0/12,DIRECT",
			"IP-CIDR,8.8.8.8,PROXY",
			"DOMAIN,google.com,DIRECT"
		]
	}`
	err := os.WriteFile(cfgPath, []byte(content), 0644)
	require.NoError(t, err)

	origPath, _ := configuration.GetConfigFilePath()
	t.Cleanup(func() {
		configuration.SetConfigFilePath(origPath)
	})
	configuration.SetConfigFilePath(cfgPath)

	excludes := collectBypassCidrs()
	assert.True(t, prefixesContainIP(excludes, "10.60.0.1"), "RFC1918 10/8 must be excluded")
	assert.True(t, prefixesContainIP(excludes, "192.168.1.1"), "RFC1918 192.168/16 must be excluded")
	assert.True(t, prefixesContainIP(excludes, "172.16.5.5"), "RFC1918 172.16/12 must be excluded")
	assert.True(t, prefixesContainIP(excludes, "1.2.3.4"), "proxy server IP must be excluded")
	assert.True(t, prefixesContainIP(excludes, "203.0.113.42"), "explicit bypassCidr must be excluded")
	assert.False(t, prefixesContainIP(excludes, "10.255.0.1"), "TUN gateway must stay routed to utun0")
	assert.False(t, prefixesContainIP(excludes, "10.255.0.2"), "HijackedDns must stay routed to utun0")
	assert.False(t, prefixesContainIP(excludes, "198.18.0.1"), "Fake-IP must stay routed to utun0")
	assert.False(t, prefixesContainIP(excludes, "8.8.8.8"), "PROXY IP must not be excluded")
	assert.False(t, prefixesContainIP(excludes, "57.144.0.1"), "unrelated public IP must not be excluded")
}

func TestCollectBypassCidrs_DynamicPacUpstream(t *testing.T) {
	origDiscover := discoverLocalLanPrefixesFn
	discoverLocalLanPrefixesFn = func(string) []netip.Prefix { return nil }
	t.Cleanup(func() { discoverLocalLanPrefixesFn = origDiscover })

	pac.DefaultRegistry.Clear()
	t.Cleanup(func() { pac.DefaultRegistry.Clear() })

	// Populate a PAC whose upstream is constructed dynamically in JS
	// (no literal "PROXY host:port" substring for static regex).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`
function FindProxyForURL(url, host) {
    var ip = "198.51." + "100.77";
    return "PROXY " + ip + ":8082";
}`))
	}))
	defer srv.Close()

	pac.DefaultRegistry.Update([]map[string]any{
		{"id": "pac1", "server": "", "pacUrl": srv.URL},
	}, "")

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`{"setting":{},"proxy":[],"rules":[]}`), 0644))

	origPath, _ := configuration.GetConfigFilePath()
	t.Cleanup(func() { configuration.SetConfigFilePath(origPath) })
	configuration.SetConfigFilePath(cfgPath)

	excludes := collectBypassCidrs()
	assert.True(t, prefixesContainIP(excludes, "198.51.100.77"), "dynamic PAC upstream must be excluded")
}

func TestCollectBypassCidrs_ProtocolScopedAndEffectiveRules(t *testing.T) {
	origDiscover := discoverLocalLanPrefixesFn
	discoverLocalLanPrefixesFn = func(string) []netip.Prefix { return nil }
	t.Cleanup(func() { discoverLocalLanPrefixesFn = origDiscover })

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	content := `{
		"setting": {},
		"proxy": [],
		"ruleGroups": [
			{"id": "grp-on", "name": "Enabled Group", "enabled": true, "order": 0},
			{"id": "grp-off", "name": "Disabled Group", "enabled": false, "order": 1}
		],
		"customizedRules": [
			{
				"id": "r1",
				"groupId": "grp-on",
				"conditions": [{"type": "IP-CIDR", "value": "203.0.113.0/24"}],
				"policy": {"kind": "direct"},
				"enabled": true,
				"order": 0
			},
			{
				"id": "r2",
				"groupId": "grp-on",
				"conditions": [{"type": "IP-CIDR", "value": "57.144.0.0/14"}],
				"policy": {"kind": "direct"},
				"network": "udp",
				"enabled": true,
				"order": 1
			},
			{
				"id": "r3",
				"groupId": "grp-on",
				"conditions": [{"type": "IP-CIDR", "value": "157.240.0.0/16"}],
				"policy": {"kind": "direct"},
				"network": "tcp",
				"enabled": true,
				"order": 2
			},
			{
				"id": "r4",
				"groupId": "grp-on",
				"conditions": [{"type": "IP-CIDR", "value": "198.51.100.0/24"}],
				"policy": {"kind": "direct"},
				"enabled": false,
				"order": 3
			},
			{
				"id": "r5",
				"groupId": "grp-off",
				"conditions": [{"type": "IP-CIDR", "value": "192.0.2.0/24"}],
				"policy": {"kind": "direct"},
				"enabled": true,
				"order": 0
			},
			{
				"id": "r6",
				"groupId": "grp-on",
				"conditions": [
					{"type": "IP-CIDR", "value": "203.0.114.0/24"},
					{"type": "PROCESS", "value": "WhatsApp.Root.exe"}
				],
				"policy": {"kind": "direct"},
				"enabled": true,
				"order": 4
			}
		],
		"rules": [
			"IP-CIDR,203.0.115.0/24,DIRECT"
		]
	}`
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0644))

	origPath, _ := configuration.GetConfigFilePath()
	t.Cleanup(func() { configuration.SetConfigFilePath(origPath) })
	configuration.SetConfigFilePath(cfgPath)

	excludes := collectBypassCidrs()
	assert.True(t, prefixesContainIP(excludes, "203.0.113.10"))
	assert.False(t, prefixesContainIP(excludes, "57.144.0.1"), "UDP-scoped IP-CIDR must not become L3 route exclude")
	assert.False(t, prefixesContainIP(excludes, "157.240.0.1"), "TCP-scoped IP-CIDR must not become L3 route exclude")
	assert.False(t, prefixesContainIP(excludes, "198.51.100.1"), "disabled rule must be excluded")
	assert.False(t, prefixesContainIP(excludes, "192.0.2.1"), "rule in disabled group must be excluded")
	assert.False(t, prefixesContainIP(excludes, "203.0.114.1"), "compound rule must not be over-broadened at L3")
	assert.False(t, prefixesContainIP(excludes, "203.0.115.1"), "legacy rules shadow must be ignored when customizedRules is populated")
}

func TestCollectBypassCidrs_LegacyProtocolScopedSkipped(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	content := `{
		"setting": {},
		"proxy": [],
		"rules": [
			"IP-CIDR,172.16.0.0/12,DIRECT",
			"IP-CIDR,57.144.0.0/14,DIRECT,udp",
			"IP-CIDR,157.240.0.0/16,DIRECT,tcp",
			"#IP-CIDR,10.55.0.0/16,DIRECT"
		]
	}`
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0644))

	origPath, _ := configuration.GetConfigFilePath()
	t.Cleanup(func() { configuration.SetConfigFilePath(origPath) })
	configuration.SetConfigFilePath(cfgPath)

	excludes := collectBypassCidrs()
	var actual []string
	for _, p := range excludes {
		actual = append(actual, p.String())
	}

	assert.Contains(t, actual, "172.16.0.0/12")
	assert.NotContains(t, actual, "57.144.0.0/14")
	assert.NotContains(t, actual, "157.240.0.0/16")
	assert.NotContains(t, actual, "10.55.0.0/16")
}

func TestCollectProcessBypasses_ProtocolQualifiersAndEffectiveRules(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	content := `{
		"setting": {
			"bypassProcesses": ["zoom.exe"]
		},
		"proxy": [],
		"ruleGroups": [
			{"id": "grp-on", "name": "Enabled", "enabled": true, "order": 0},
			{"id": "grp-off", "name": "Disabled", "enabled": false, "order": 1}
		],
		"customizedRules": [
			{
				"id": "p1",
				"groupId": "grp-on",
				"conditions": [{"type": "PROCESS", "value": "WhatsApp.Root.exe"}],
				"policy": {"kind": "direct"},
				"network": "udp",
				"enabled": true,
				"order": 0
			},
			{
				"id": "p2",
				"groupId": "grp-on",
				"conditions": [{"type": "PROCESS", "value": "curl.exe"}],
				"policy": {"kind": "direct"},
				"network": "tcp",
				"enabled": true,
				"order": 1
			},
			{
				"id": "p3",
				"groupId": "grp-on",
				"conditions": [{"type": "PROCESS", "value": "teams.exe"}],
				"policy": {"kind": "direct"},
				"enabled": true,
				"order": 2
			},
			{
				"id": "p4",
				"groupId": "grp-on",
				"conditions": [{"type": "PROCESS", "value": "Zoom.exe"}],
				"policy": {"kind": "direct"},
				"network": "udp",
				"enabled": true,
				"order": 3
			},
			{
				"id": "p5",
				"groupId": "grp-on",
				"conditions": [{"type": "PROCESS", "value": "disabled.exe"}],
				"policy": {"kind": "direct"},
				"enabled": false,
				"order": 4
			},
			{
				"id": "p6",
				"groupId": "grp-off",
				"conditions": [{"type": "PROCESS", "value": "disabledgrp.exe"}],
				"policy": {"kind": "direct"},
				"enabled": true,
				"order": 0
			},
			{
				"id": "p7",
				"groupId": "grp-on",
				"conditions": [{"type": "PROCESS", "value": "unknownproto.exe"}],
				"policy": {"kind": "direct"},
				"network": "icmp",
				"enabled": true,
				"order": 5
			},
			{
				"id": "p8",
				"groupId": "grp-on",
				"conditions": [{"type": "PROCESS", "value": "proxied.exe"}],
				"policy": {"kind": "selected"},
				"enabled": true,
				"order": 6
			}
		],
		"rules": [
			"PROCESS,stale.exe,DIRECT"
		]
	}`
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0644))

	origPath, _ := configuration.GetConfigFilePath()
	t.Cleanup(func() { configuration.SetConfigFilePath(origPath) })
	configuration.SetConfigFilePath(cfgPath)

	rawConfig, err := configuration.Read()
	require.NoError(t, err)
	effective, err := configuration.EffectiveRules()
	require.NoError(t, err)

	got := collectProcessBypasses(rawConfig, effective)
	assert.Equal(t, []processBypassEntry{
		{Process: "zoom.exe", Protocol: constants.RuleProtocolAny},
		{Process: "WhatsApp.Root.exe", Protocol: constants.RuleProtocolUDP},
		{Process: "curl.exe", Protocol: constants.RuleProtocolTCP},
		{Process: "teams.exe", Protocol: constants.RuleProtocolAny},
	}, got)
}

func TestCollectProcessBypasses_LegacyRules(t *testing.T) {
	rawConfig := configuration.Config{
		Rules: []string{
			"PROCESS,WhatsApp.Root.exe,DIRECT,udp",
			"PROCESS,curl.exe,DIRECT,tcp",
			"PROCESS,teams.exe,DIRECT",
			"PROCESS,badproto.exe,DIRECT,icmp",
			"#PROCESS,commented.exe,DIRECT",
			"PROCESS,proxied.exe,PROXY",
		},
	}

	got := collectProcessBypasses(rawConfig, nil)
	assert.Equal(t, []processBypassEntry{
		{Process: "WhatsApp.Root.exe", Protocol: constants.RuleProtocolUDP},
		{Process: "curl.exe", Protocol: constants.RuleProtocolTCP},
		{Process: "teams.exe", Protocol: constants.RuleProtocolAny},
	}, got)
}

func TestCollectDirectBypassCidrs_ShadowingMaskingAndSafetyGuards(t *testing.T) {
	cfg := configuration.Config{
		RuleGroups: []configuration.RuleGroup{
			{Id: "blocked", Name: "Blocked", Enabled: true, Order: 0},
			{Id: "lan", Name: "LAN", Enabled: true, Order: 1},
		},
		CustomizedRules: []configuration.RuleItem{
			// Earlier REJECT shadows overlapping /8 DIRECT below.
			{
				Id:         "b1",
				GroupId:    "blocked",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "10.1.0.0/16"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindReject},
				Enabled:    true,
				Order:      0,
			},
			// Shadowed by b1 -> must NOT be promoted to L3 route exclude.
			{
				Id:         "d1",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "10.0.0.0/8"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      0,
			},
			// Non-canonical host bits -> masked and deduplicated.
			{
				Id:         "d2",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "172.20.5.9/16"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      1,
			},
			{
				Id:         "d3",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "172.20.0.0/16"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      2,
			},
			// Bare IPv4 host -> /32; bare IPv6 host -> cleanly skipped (no "/32" mangling).
			{
				Id:         "d4",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "192.168.50.10"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      3,
			},
			{
				Id:         "d5",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "2001:db8::1"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      4,
			},
			// Safety guards: /0, Fake-IP overlap, TUN gateway & hijacked DNS must be rejected.
			{
				Id:         "d6",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "0.0.0.0/0"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      5,
			},
			{
				Id:         "d7",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "198.18.0.0/15"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      6,
			},
			{
				Id:         "d8",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "198.0.0.0/8"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      7,
			},
			{
				Id:         "d9",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "10.255.0.0/30"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      8,
			},
			{
				Id:         "d10",
				GroupId:    "lan",
				Conditions: []configuration.RuleCondition{{Type: "IP-CIDR", Value: "10.255.0.2/32"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      9,
			},
		},
	}

	effective := configuration.EffectiveRulesFrom(cfg)
	got := collectDirectBypassCidrsFromRules(cfg, effective)
	var strs []string
	for _, p := range got {
		strs = append(strs, p.String())
	}
	assert.Equal(t, []string{"172.20.0.0/16", "192.168.50.10/32"}, strs)
}

func TestCollectBypassRules_MigratedEmptyDoesNotResurrectLegacy(t *testing.T) {
	// User deleted all customized rules on a migrated store, but stale legacy
	// Rules entries remained on disk -> must NOT fall back to legacy Rules.
	cfg := configuration.Config{
		RuleGroups:      []configuration.RuleGroup{{Id: "g1", Name: "LAN", Enabled: true}},
		CustomizedRules: nil,
		NextRuleId:      5,
		Rules: []string{
			"IP-CIDR,172.16.0.0/12,DIRECT",
			"PROCESS,stale.exe,DIRECT",
		},
	}
	effective := configuration.EffectiveRulesFrom(cfg)
	assert.Empty(t, collectDirectBypassCidrsFromRules(cfg, effective))
	assert.Empty(t, collectProcessBypasses(cfg, effective))
}

func TestCollectProcessBypasses_ShadowingAndMixedCaseNetwork(t *testing.T) {
	cfg := configuration.Config{
		RuleGroups: []configuration.RuleGroup{
			{Id: "blocked", Name: "Blocked", Enabled: true, Order: 0},
			{Id: "allow", Name: "Allow", Enabled: true, Order: 1},
		},
		CustomizedRules: []configuration.RuleItem{
			// Unscoped REJECT shadows any later DIRECT for curl.exe.
			{
				Id:         "b1",
				GroupId:    "blocked",
				Conditions: []configuration.RuleCondition{{Type: "PROCESS", Value: "curl.exe"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindReject},
				Enabled:    true,
				Order:      0,
			},
			// TCP-only REJECT for hybrid.exe shadows unscoped DIRECT and TCP DIRECT,
			// but still allows an explicit UDP-only DIRECT permit.
			{
				Id:         "b2",
				GroupId:    "blocked",
				Conditions: []configuration.RuleCondition{{Type: "PROCESS", Value: "hybrid.exe"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindReject},
				Network:    "Tcp",
				Enabled:    true,
				Order:      1,
			},
			{
				Id:         "a1",
				GroupId:    "allow",
				Conditions: []configuration.RuleCondition{{Type: "PROCESS", Value: "curl.exe"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      0,
			},
			{
				Id:         "a2",
				GroupId:    "allow",
				Conditions: []configuration.RuleCondition{{Type: "PROCESS", Value: "hybrid.exe"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Enabled:    true,
				Order:      1,
			},
			{
				Id:         "a3",
				GroupId:    "allow",
				Conditions: []configuration.RuleCondition{{Type: "PROCESS", Value: "hybrid.exe"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Network:    " Udp ",
				Enabled:    true,
				Order:      2,
			},
			{
				Id:         "a4",
				GroupId:    "allow",
				Conditions: []configuration.RuleCondition{{Type: "PROCESS", Value: "mixedcase.exe"}},
				Policy:     configuration.RulePolicy{Kind: configuration.PolicyKindDirect},
				Network:    "Tcp",
				Enabled:    true,
				Order:      3,
			},
		},
	}

	effective := configuration.EffectiveRulesFrom(cfg)
	got := collectProcessBypasses(cfg, effective)
	assert.Equal(t, []processBypassEntry{
		{Process: "hybrid.exe", Protocol: constants.RuleProtocolUDP},
		{Process: "mixedcase.exe", Protocol: constants.RuleProtocolTCP},
	}, got)
}

func TestBuildAutoRouteRanges_PropulsaoLanAndGatewayNeverHijacked(t *testing.T) {
	// Reproduce the exact Propulsão production scenario:
	// Ethernet = 10.60.0.50/23, default gateway = 10.60.0.1,
	// proxy servers on 10.60.0.254 and 10.8.0.1, empty bypassCidrs.
	origDiscover := discoverLocalLanPrefixesFn
	discoverLocalLanPrefixesFn = func(string) []netip.Prefix {
		return []netip.Prefix{
			netip.MustParsePrefix("10.60.0.0/23"),
			netip.MustParsePrefix("10.60.0.1/32"),
		}
	}
	t.Cleanup(func() { discoverLocalLanPrefixesFn = origDiscover })

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	content := `{
		"setting": {},
		"proxy": [
			{"id": "p-local", "server": "10.60.0.254"},
			{"id": "p-house", "server": "10.8.0.1"}
		],
		"rules": []
	}`
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0644))
	origPath, _ := configuration.GetConfigFilePath()
	t.Cleanup(func() { configuration.SetConfigFilePath(origPath) })
	configuration.SetConfigFilePath(cfgPath)

	excludes := collectBypassCidrsForTun("utun0")
	opts := sTun.Options{
		Name:                     "utun0",
		Inet4Address:             []netip.Prefix{netip.MustParsePrefix(constants.TunGateway)},
		AutoRoute:                true,
		Inet4RouteExcludeAddress: excludes,
	}

	// Test both underNetworkExtension=false (Darwin sub-ranges) and true (0.0.0.0/0 like Windows).
	for _, fullDefaultBase := range []bool{false, true} {
		routes, err := opts.BuildAutoRouteRanges(fullDefaultBase)
		require.NoError(t, err)

		// Local LAN gateway, local hosts, house proxy, RFC1918, loopback, link-local,
		// multicast, broadcast MUST NEVER be captured by any utun0 route.
		for _, bypassedIP := range []string{
			"10.60.0.1",       // Propulsão default gateway (suporte-remoto.exe :9876)
			"10.60.0.50",      // Propulsão PC itself
			"10.60.1.254",     // Propulsão /23 peer
			"10.60.0.254",     // local proxy
			"10.8.0.1",        // house proxy on remote 10/8 subnet
			"172.16.0.1",      // RFC1918 172.16/12
			"192.168.1.1",     // RFC1918 192.168/16
			"169.254.10.20",   // link-local
			"127.0.0.1",       // loopback
			"224.0.0.251",     // mDNS multicast
			"255.255.255.255", // limited broadcast
		} {
			assert.False(
				t,
				prefixesContainIP(routes, bypassedIP),
				"fullDefaultBase=%v: utun0 route must NOT capture %s",
				fullDefaultBase,
				bypassedIP,
			)
		}

		// TUN gateway, HijackedDns, Fake-IP, and public internet IPs MUST remain routed via utun0.
		for _, tunIP := range []string{
			"10.255.0.1",    // Lux TUN gateway
			"10.255.0.2",    // Lux HijackedDns
			"198.18.0.1",    // Fake-IP pool
			"1.1.1.1",       // public internet
			"8.8.8.8",       // public internet
			"142.250.190.1", // public internet
		} {
			assert.True(
				t,
				prefixesContainIP(routes, tunIP),
				"fullDefaultBase=%v: utun0 route MUST cover %s",
				fullDefaultBase,
				tunIP,
			)
		}
	}

	assert.True(t, IsBypassedFromTun(net.ParseIP("10.60.0.1")))
	assert.True(t, IsBypassedFromTun(net.ParseIP("10.8.0.1")))
	assert.False(t, IsBypassedFromTun(net.ParseIP("10.255.0.2")))
}

func TestBuildAutoRouteRanges_NonRFC1918LocalLanAndExplicitOverride(t *testing.T) {
	origDiscover := discoverLocalLanPrefixesFn
	discoverLocalLanPrefixesFn = func(string) []netip.Prefix {
		return []netip.Prefix{
			netip.MustParsePrefix("100.64.10.0/24"),
			netip.MustParsePrefix("100.64.10.1/32"),
			netip.MustParsePrefix("10.60.0.0/23"),
			netip.MustParsePrefix("10.60.0.1/32"),
		}
	}
	t.Cleanup(func() { discoverLocalLanPrefixesFn = origDiscover })

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	content := `{
		"setting": {},
		"proxy": [],
		"ruleGroups": [{"id": "g1", "name": "Custom", "enabled": true, "order": 0}],
		"customizedRules": [
			{
				"id": "r-proxy-remote-priv",
				"groupId": "g1",
				"conditions": [{"type": "IP-CIDR", "value": "10.99.0.0/16"}],
				"policy": {"kind": "selected"},
				"enabled": true,
				"order": 0
			},
			{
				"id": "r-attempt-hijack-lan",
				"groupId": "g1",
				"conditions": [{"type": "IP-CIDR", "value": "10.60.0.0/23"}],
				"policy": {"kind": "selected"},
				"enabled": true,
				"order": 1
			}
		]
	}`
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0644))
	origPath, _ := configuration.GetConfigFilePath()
	t.Cleanup(func() { configuration.SetConfigFilePath(origPath) })
	configuration.SetConfigFilePath(cfgPath)

	excludes := collectBypassCidrsForTun("utun0")
	opts := sTun.Options{
		Name:                     "utun0",
		Inet4Address:             []netip.Prefix{netip.MustParsePrefix(constants.TunGateway)},
		AutoRoute:                true,
		Inet4RouteExcludeAddress: excludes,
	}
	routes, err := opts.BuildAutoRouteRanges(true)
	require.NoError(t, err)

	// Non-RFC1918 physical LAN & gateway are excluded from utun0.
	assert.False(t, prefixesContainIP(routes, "100.64.10.1"))
	assert.False(t, prefixesContainIP(routes, "100.64.10.55"))
	// Host's own physical LAN & gateway remain excluded even if a custom rule targets them.
	assert.False(t, prefixesContainIP(routes, "10.60.0.1"))
	assert.False(t, prefixesContainIP(routes, "10.60.0.50"))
	// Remote private CIDR explicitly routed to PROXY IS sent into utun0 so the rule works.
	assert.True(t, prefixesContainIP(routes, "10.99.0.5"))
}

type fakeRouteUpdatableTun struct {
	sTun.Tun
	updates []sTun.Options
}

func (f *fakeRouteUpdatableTun) UpdateRouteOptions(opts sTun.Options) error {
	f.updates = append(f.updates, opts)
	return nil
}

func TestTunClientRefreshRoutesOnNetworkChange(t *testing.T) {
	origDiscover := discoverLocalLanPrefixesFn
	currentLan := []netip.Prefix{
		netip.MustParsePrefix("10.60.0.0/23"),
		netip.MustParsePrefix("10.60.0.1/32"),
	}
	discoverLocalLanPrefixesFn = func(string) []netip.Prefix { return currentLan }
	t.Cleanup(func() { discoverLocalLanPrefixesFn = origDiscover })

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`{"setting":{},"proxy":[],"rules":[]}`), 0644))
	origPath, _ := configuration.GetConfigFilePath()
	t.Cleanup(func() { configuration.SetConfigFilePath(origPath) })
	configuration.SetConfigFilePath(cfgPath)

	initialExcludes := collectBypassCidrsForTun("utun0")
	fakeTun := &fakeRouteUpdatableTun{}
	client := &TunClient{
		tun:           fakeTun,
		tunOptions:    sTun.Options{Name: "utun0", AutoRoute: true, Inet4RouteExcludeAddress: initialExcludes},
		lastBypassKey: formatPrefixSetKey(initialExcludes),
		config:        &cfg.Config{Device: &cfgTun.Config{Name: "utun0"}},
	}

	// 1. Unchanged network -> no redundant UpdateRouteOptions call.
	client.refreshTunRoutes()
	assert.Len(t, fakeTun.updates, 0)

	// 2. Network switches to a non-RFC1918 subnet -> updates TUN routes cleanly.
	currentLan = []netip.Prefix{
		netip.MustParsePrefix("100.64.50.0/24"),
		netip.MustParsePrefix("100.64.50.1/32"),
	}
	client.refreshTunRoutes()
	require.Len(t, fakeTun.updates, 1)
	assert.True(t, prefixesContainIP(fakeTun.updates[0].Inet4RouteExcludeAddress, "100.64.50.1"))

	// 3. Repeated event on the same subnet -> no-op.
	client.refreshTunRoutes()
	assert.Len(t, fakeTun.updates, 1)

	// 4. After close -> ignores late network callbacks.
	client.closed = true
	currentLan = []netip.Prefix{netip.MustParsePrefix("100.64.60.0/24")}
	client.refreshTunRoutes()
	assert.Len(t, fakeTun.updates, 1)
}
