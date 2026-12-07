package conn

import (
	"net"
	"testing"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubProxyAdapter struct {
	C.ProxyAdapter
	name       string
	supportUDP bool
}

func (s *stubProxyAdapter) Name() string     { return s.name }
func (s *stubProxyAdapter) SupportUDP() bool { return s.supportUDP }

func TestDirectLoopbackMatcher(t *testing.T) {
	loopbackCases := []*C.Metadata{
		{DstIP: net.ParseIP("127.0.0.1"), DstPort: 30900},
		{DstIP: net.ParseIP("127.0.0.42"), DstPort: 8080},
		{DstIP: net.ParseIP("::1"), DstPort: 30900},
		{Host: "localhost", DstPort: 30900},
		{Host: "LOCALHOST.", DstPort: 30900},
		{Host: "warsaw.localhost", DstPort: 30900},
		{Host: "127.0.0.1", DstPort: 30900},
	}
	for _, m := range loopbackCases {
		rule, err := DirectLoopbackMatcher(m, rule_engine.BuiltInProxyRule)
		require.NoError(t, err, "expected loopback match for %+v", m)
		assert.Equal(t, constants.PolicyDirect, rule.GetPolicy())
	}

	nonLoopbackCases := []*C.Metadata{
		{Host: "congregatio.info", DstPort: 443},
		{Host: "mylocalhost.com", DstPort: 443},
		{DstIP: net.ParseIP("10.8.0.1"), DstPort: 8082},
	}
	for _, m := range nonLoopbackCases {
		rule, err := DirectLoopbackMatcher(m, rule_engine.BuiltInProxyRule)
		assert.Error(t, err, "expected non-loopback for %+v", m)
		assert.Nil(t, rule)
	}
}

func TestRejectUnsupportedUdpQuicMatcher(t *testing.T) {
	tcpOnlyProxy := adapter.NewProxy(&stubProxyAdapter{name: "http-only", supportUDP: false})
	udpProxy := adapter.NewProxy(&stubProxyAdapter{name: "socks5-udp", supportUDP: true})

	// 1. TCP-only proxy: UDP/443 should be REJECTed to force immediate TCP/HTTP2 fallback.
	UpdateProxy(tcpOnlyProxy)
	rule, err := RejectUnsupportedUdpQuicMatcher(
		&C.Metadata{NetWork: C.UDP, DstPort: 443, Host: "drive.google.com"},
		rule_engine.BuiltInProxyRule,
	)
	require.NoError(t, err)
	assert.Equal(t, constants.PolicyReject, rule.GetPolicy())

	// Non-443 UDP (e.g. STUN 3478) must NOT be rejected.
	rule, err = RejectUnsupportedUdpQuicMatcher(
		&C.Metadata{NetWork: C.UDP, DstPort: 3478, Host: "stun.l.google.com"},
		rule_engine.BuiltInProxyRule,
	)
	assert.Error(t, err)
	assert.Nil(t, rule)

	// TCP/443 must NOT be rejected.
	rule, err = RejectUnsupportedUdpQuicMatcher(
		&C.Metadata{NetWork: C.TCP, DstPort: 443, Host: "drive.google.com"},
		rule_engine.BuiltInProxyRule,
	)
	assert.Error(t, err)
	assert.Nil(t, rule)

	// DIRECT UDP/443 must NOT be rejected.
	rule, err = RejectUnsupportedUdpQuicMatcher(
		&C.Metadata{NetWork: C.UDP, DstPort: 443, Host: "drive.google.com"},
		rule_engine.BuiltInDirectRule,
	)
	assert.Error(t, err)
	assert.Nil(t, rule)

	// 2. UDP-capable proxy (e.g. SOCKS5 with UDP): UDP/443 must NOT be rejected.
	UpdateProxy(udpProxy)
	rule, err = RejectUnsupportedUdpQuicMatcher(
		&C.Metadata{NetWork: C.UDP, DstPort: 443, Host: "drive.google.com"},
		rule_engine.BuiltInProxyRule,
	)
	assert.Error(t, err)
	assert.Nil(t, rule)
}
