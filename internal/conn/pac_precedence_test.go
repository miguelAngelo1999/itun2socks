package conn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/pac"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter/outbound"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pacPrecedenceServer serves a wpad.dat where:
//   - foo.com         -> DIRECT   (so a user PROXY rule must still proxy)
//   - bar.com         -> PROXY    (so a user DIRECT rule must still go direct)
//   - blocked.com     -> PROXY    (so a user REJECT rule must still reject)
//   - builtin.com     -> DIRECT   (PAC decides when only a built-in rule matched)
//   - everything else -> PROXY
func pacPrecedenceServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`
function FindProxyForURL(url, host) {
    if (dnsDomainIs(host, "foo.com")) return "DIRECT";
    if (dnsDomainIs(host, "builtin.com")) return "DIRECT";
    if (dnsDomainIs(host, "bar.com")) return "PROXY 10.60.1.1:8082";
    if (dnsDomainIs(host, "blocked.com")) return "PROXY 10.60.1.1:8082";
    return "PROXY 10.60.1.1:8082";
}`))
	}))
}

// installPacPrecedenceProxies wires a fake Squid (PROXY), DIRECT and REJECT
// dialer plus a registered manual-proxy-with-PAC, restoring state on cleanup.
func installPacPrecedenceProxies(t *testing.T, pacURL string) (squid, direct *recordingProxyAdapter) {
	t.Helper()

	pac.DefaultRegistry.Clear()
	t.Cleanup(func() { pac.DefaultRegistry.Clear() })
	pac.DefaultRegistry.Update([]map[string]any{
		{"id": "house-squid", "server": "10.60.1.1", "pacUrl": pacURL},
	}, "")

	squid = &recordingProxyAdapter{Base: &outbound.Base{}}
	direct = &recordingProxyAdapter{Base: &outbound.Base{}}
	rejectDialer := adapter.NewProxy(outbound.NewReject())

	mux.Lock()
	origProxies := proxies
	origSelected := selectedProxyId
	proxies = map[constants.Policy]C.Proxy{
		constants.PolicyProxy:  adapter.NewProxy(squid),
		constants.PolicyDirect: adapter.NewProxy(direct),
		constants.PolicyReject: rejectDialer,
	}
	selectedProxyId = "house-squid"
	mux.Unlock()
	t.Cleanup(func() {
		mux.Lock()
		proxies = origProxies
		selectedProxyId = origSelected
		mux.Unlock()
	})
	return squid, direct
}

// userRule builds an explicit user-authored rule (as if added in the Rules page)
// for the given condition/policy, using the real rule engine so IsUserRule() is
// set exactly as production sets it.
func userRule(t *testing.T, line string) rule_engine.Rule {
	t.Helper()
	// custom_rules keeps every user rule (DIRECT/PROXY/REJECT), matching the
	// shipped default mode.
	rules, err := rule_engine.Parse("custom_rules", []string{line})
	require.NoError(t, err)
	require.NotEmpty(t, rules)
	r := rules[0]
	require.True(t, r.IsUserRule(), "rule %q must be flagged user-authored", line)
	return r
}

// Test 2: an explicit user PROXY rule must win over a PAC DIRECT verdict.
func TestNewTcpConn_UserProxyRuleOverridesPacDirect(t *testing.T) {
	srv := pacPrecedenceServer()
	defer srv.Close()
	squid, direct := installPacPrecedenceProxies(t, srv.URL)

	// PAC says foo.com -> DIRECT, but the user explicitly added foo.com -> PROXY.
	rule := userRule(t, "DOMAIN-SUFFIX,foo.com,PROXY")
	c, err := NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		Host:    "www.foo.com",
		DstPort: 443,
	}, rule, "")
	require.NoError(t, err)
	_ = c.Close()

	assert.Equal(t, 1, squid.dialed, "user PROXY rule must proxy despite PAC DIRECT")
	assert.Equal(t, 0, direct.dialed, "user PROXY rule must NOT be diverted DIRECT by PAC")
}

// Test 3: an explicit user DIRECT rule must win over a PAC PROXY verdict.
func TestNewTcpConn_UserDirectRuleOverridesPacProxy(t *testing.T) {
	srv := pacPrecedenceServer()
	defer srv.Close()
	squid, direct := installPacPrecedenceProxies(t, srv.URL)

	// PAC says bar.com -> PROXY, but the user explicitly added bar.com -> DIRECT.
	rule := userRule(t, "DOMAIN-SUFFIX,bar.com,DIRECT")
	c, err := NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		Host:    "api.bar.com",
		DstPort: 443,
	}, rule, "")
	require.NoError(t, err)
	_ = c.Close()

	assert.Equal(t, 1, direct.dialed, "user DIRECT rule must go direct despite PAC PROXY")
	assert.Equal(t, 0, squid.dialed, "user DIRECT rule must NOT be proxied by PAC")
}

// Test 4: an explicit user REJECT rule must win over PAC (which would PROXY).
func TestNewTcpConn_UserRejectRuleOverridesPac(t *testing.T) {
	srv := pacPrecedenceServer()
	defer srv.Close()
	squid, direct := installPacPrecedenceProxies(t, srv.URL)

	rule := userRule(t, "DOMAIN-SUFFIX,blocked.com,REJECT")
	c, err := NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		Host:    "ads.blocked.com",
		DstPort: 443,
	}, rule, "")
	require.NoError(t, err)
	_ = c.Close()

	// REJECT routes through the reject dialer: neither the proxy nor DIRECT is used.
	assert.Equal(t, 0, squid.dialed, "user REJECT rule must not be proxied")
	assert.Equal(t, 0, direct.dialed, "user REJECT rule must not go direct")
}

// Test 5: when only a built-in rule matched (not user-authored), the PAC decides
// and takes precedence over the built-in ruleset default — both DIRECT and PROXY.
func TestNewTcpConn_BuiltInRulePacTakesPrecedence(t *testing.T) {
	srv := pacPrecedenceServer()
	defer srv.Close()
	squid, direct := installPacPrecedenceProxies(t, srv.URL)

	// Built-in fallback policy PROXY (as the catch-all would produce), NOT user.
	builtIn := testBuiltInRule{policy: constants.PolicyProxy, rtype: constants.RuleBuiltIn}

	// 5a. PAC DIRECT (builtin.com) takes precedence over the built-in PROXY default.
	c, err := NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		Host:    "host.builtin.com",
		DstPort: 443,
	}, builtIn, "")
	require.NoError(t, err)
	_ = c.Close()
	assert.Equal(t, 1, direct.dialed, "PAC DIRECT must win over built-in PROXY default")
	assert.Equal(t, 0, squid.dialed, "PAC DIRECT must not hit the proxy")

	// 5b. PAC PROXY (anything else) is honored for a built-in rule too.
	c, err = NewTcpConn(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		Host:    "www.google.com",
		DstPort: 443,
	}, builtIn, "")
	require.NoError(t, err)
	_ = c.Close()
	assert.Equal(t, 1, squid.dialed, "PAC PROXY must route a built-in rule through the proxy")
	assert.Equal(t, 1, direct.dialed, "second dial must not add a DIRECT dial")
}
