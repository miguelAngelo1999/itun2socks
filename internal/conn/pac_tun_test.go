package conn

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/pac"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter/outbound"
	"github.com/igoogolx/itun2socks/pkg/clash/component/dialer"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingProxyAdapter struct {
	*outbound.Base
	dialed       int
	lastHost     string
	lastDstIP    string
	lastPort     C.Port
	dialedIface  string
	returnErr    error
	returnConnFn func() net.Conn
}

func (r *recordingProxyAdapter) DialContext(_ context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	r.dialed++
	r.lastHost = metadata.Host
	if metadata.DstIP != nil {
		r.lastDstIP = metadata.DstIP.String()
	}
	r.lastPort = metadata.DstPort
	if r.returnErr != nil {
		return nil, r.returnErr
	}
	if r.returnConnFn != nil {
		return outbound.NewConn(r.returnConnFn(), r), nil
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return outbound.NewConn(c1, r), nil
}

type testBuiltInRule struct {
	policy   constants.Policy
	rtype    constants.RuleType
	userRule bool
}

func (r testBuiltInRule) Match(string) bool           { return true }
func (r testBuiltInRule) Value() string               { return "" }
func (r testBuiltInRule) GetPolicy() constants.Policy { return r.policy }
func (r testBuiltInRule) Type() constants.RuleType    { return r.rtype }
func (r testBuiltInRule) Valid() bool                 { return true }
func (r testBuiltInRule) IsUserRule() bool            { return r.userRule }

var _ rule_engine.Rule = testBuiltInRule{}

func TestNewTcpConn_TunBareIPAndDomainRespectPACDirect(t *testing.T) {
	// Serve a wpad.dat matching real house proxy rules:
	// - RFC1918 + specific public IP 203.0.113.0/24 -> DIRECT
	// - dnsDomainIs / shExpMatch exempt domain -> DIRECT
	// - everything else -> PROXY 10.60.1.1:8082
	pacSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`
function FindProxyForURL(url, host) {
    if (isInNet(host, "10.0.0.0", "255.0.0.0") ||
        isInNet(host, "172.16.0.0", "255.240.0.0") ||
        isInNet(host, "192.168.0.0", "255.255.0.0") ||
        isInNet(host, "203.0.113.0", "255.255.255.0")) {
        return "DIRECT";
    }
    if (dnsDomainIs(host, ".direct.example.org") || shExpMatch(host, "bypass-*.corp.net") || host == "exact.direct.test") {
        return "DIRECT";
    }
    return "PROXY 10.60.1.1:8082";
}`))
	}))
	defer pacSrv.Close()

	pac.DefaultRegistry.Clear()
	t.Cleanup(func() { pac.DefaultRegistry.Clear() })
	pac.DefaultRegistry.Update([]map[string]any{
		{"id": "house-squid", "server": "10.60.1.1", "pacUrl": pacSrv.URL},
	}, "")

	// Install fake Squid proxy and fake DIRECT dialer to observe routing decisions cleanly.
	squidRec := &recordingProxyAdapter{
		Base: &outbound.Base{},
	}
	directRec := &recordingProxyAdapter{
		Base: &outbound.Base{},
	}

	mux.Lock()
	origProxies := proxies
	origSelected := selectedProxyId
	proxies = map[constants.Policy]C.Proxy{
		constants.PolicyProxy:  adapter.NewProxy(squidRec),
		constants.PolicyDirect: adapter.NewProxy(directRec),
		constants.PolicyReject: adapter.NewProxy(outbound.NewReject()),
	}
	selectedProxyId = "house-squid"
	mux.Unlock()
	t.Cleanup(func() {
		mux.Lock()
		proxies = origProxies
		selectedProxyId = origSelected
		mux.Unlock()
	})

	proxyRule := testBuiltInRule{policy: constants.PolicyProxy, rtype: constants.RuleBuiltIn}

	// 1. Bare public IP exempted in wpad.dat (Host="" as in TUN raw TCP):
	//    MUST match isInNet(...) and go DIRECT, NOT Squid.
	c, err := NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		DstIP:   net.ParseIP("203.0.113.42"),
		DstPort: 3389,
	}, proxyRule, "")
	require.NoError(t, err)
	_ = c.Close()
	assert.Equal(t, 1, directRec.dialed, "bare public IP exempted by PAC isInNet must dial DIRECT")
	assert.Equal(t, 0, squidRec.dialed, "bare public IP exempted by PAC must NOT hit Squid")

	// 2. Hostname matching dnsDomainIs / shExpMatch / exact host (from DNS/FakeIP/SNI):
	for _, host := range []string{"api.direct.example.org", "bypass-rdp.corp.net", "exact.direct.test"} {
		prevDirect := directRec.dialed
		c, err := NewTcpConn(context.Background(), &C.Metadata{
			NetWork: C.TCP,
			Host:    host,
			DstIP:   net.ParseIP("198.18.0.10"),
			DstPort: 443,
		}, proxyRule, "")
		require.NoError(t, err)
		_ = c.Close()
		assert.Equal(t, prevDirect+1, directRec.dialed, "PAC DIRECT host %s must dial DIRECT", host)
		assert.Equal(t, 0, squidRec.dialed, "PAC DIRECT host %s must NOT hit Squid", host)
	}

	// 3. Normal non-exempt public domain -> MUST go through Squid proxy.
	c, err = NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		Host:    "www.google.com",
		DstIP:   net.ParseIP("142.250.190.46"),
		DstPort: 443,
	}, proxyRule, "")
	require.NoError(t, err)
	_ = c.Close()
	assert.Equal(t, 1, squidRec.dialed, "non-exempt public domain must route through Squid")

	// 4. Non-exempt bare public IP -> MUST go through Squid proxy.
	c, err = NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		DstIP:   net.ParseIP("1.1.1.1"),
		DstPort: 443,
	}, proxyRule, "")
	require.NoError(t, err)
	_ = c.Close()
	assert.Equal(t, 2, squidRec.dialed, "non-exempt bare public IP must route through Squid")
}

func TestNewTcpConn_PrivateRawTcpFallbackNeverWrapsIntoSquid(t *testing.T) {
	pac.DefaultRegistry.Clear()
	t.Cleanup(func() { pac.DefaultRegistry.Clear() })

	squidRec := &recordingProxyAdapter{Base: &outbound.Base{}}
	directRec := &recordingProxyAdapter{Base: &outbound.Base{}}

	mux.Lock()
	origProxies := proxies
	origSelected := selectedProxyId
	proxies = map[constants.Policy]C.Proxy{
		constants.PolicyProxy:  adapter.NewProxy(squidRec),
		constants.PolicyDirect: adapter.NewProxy(directRec),
	}
	selectedProxyId = "no-pac-squid"
	mux.Unlock()
	t.Cleanup(func() {
		mux.Lock()
		proxies = origProxies
		selectedProxyId = origSelected
		mux.Unlock()
	})

	// Even with no PAC configured and fallback built-in policy, private raw TCP
	// (e.g. RDP 192.168.2.88:3389) must go DIRECT, never HTTP CONNECT to Squid.
	fallbackRule := testBuiltInRule{policy: constants.PolicyProxy, rtype: constants.RuleBuiltIn}
	c, err := NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		DstIP:   net.ParseIP("192.168.2.88"),
		DstPort: 3389,
	}, fallbackRule, "")
	require.NoError(t, err)
	_ = c.Close()
	assert.Equal(t, 1, directRec.dialed, "private raw TCP under built-in fallback must dial DIRECT")
	assert.Equal(t, 0, squidRec.dialed, "private raw TCP under built-in fallback must NOT hit Squid")

	// FakeIP 198.18.0.5 is NOT treated as private LAN — still goes through Squid.
	c, err = NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		Host:    "example.com",
		DstIP:   net.ParseIP("198.18.0.5"),
		DstPort: 443,
	}, fallbackRule, "")
	require.NoError(t, err)
	_ = c.Close()
	assert.Equal(t, 1, squidRec.dialed, "FakeIP destination must still route through Squid")
}

func TestFormatEvalURL(t *testing.T) {
	assert.Equal(t, "http://example.com/", pac.FormatEvalURL("example.com", "80", false))
	assert.Equal(t, "https://example.com/", pac.FormatEvalURL("example.com", "443", true))
	assert.Equal(t, "http://203.0.113.42:3389/", pac.FormatEvalURL("203.0.113.42", "3389", false))
	assert.Equal(t, "https://[2001:db8::1]/", pac.FormatEvalURL("2001:db8::1", "443", true))
	assert.Equal(t, "http://[2001:db8::1]:9876/", pac.FormatEvalURL("2001:db8::1", "9876", false))
}
