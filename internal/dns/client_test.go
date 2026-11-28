package dns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/matcher"
	cResolver "github.com/igoogolx/itun2socks/pkg/clash/component/resolver"
	"github.com/igoogolx/itun2socks/pkg/clash/constant"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubResolver struct {
	calls atomic.Int32
	ip    net.IP
}

func (s *stubResolver) GetServers() []string                                   { return []string{"1.1.1.1:53"} }
func (s *stubResolver) LookupIP(_ context.Context, _ string) ([]net.IP, error) { return []net.IP{s.ip}, nil }
func (s *stubResolver) LookupIPv4(_ context.Context, _ string) ([]net.IP, error) {
	return []net.IP{s.ip}, nil
}
func (s *stubResolver) LookupIPv6(_ context.Context, _ string) ([]net.IP, error) { return nil, nil }
func (s *stubResolver) ResolveIP(_ string) (net.IP, error)                       { return s.ip, nil }
func (s *stubResolver) ResolveIPv4(_ string) (net.IP, error)                     { return s.ip, nil }
func (s *stubResolver) ResolveIPv6(_ string) (net.IP, error)                     { return nil, nil }

func (s *stubResolver) ExchangeContext(_ context.Context, m *D.Msg) (*D.Msg, error) {
	s.calls.Add(1)
	resp := new(D.Msg)
	resp.SetReply(m)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	if len(m.Question) > 0 && m.Question[0].Qtype == D.TypeA {
		resp.Answer = append(resp.Answer, &D.A{
			Hdr: D.RR_Header{
				Name:   m.Question[0].Name,
				Rrtype: D.TypeA,
				Class:  D.ClassINET,
				Ttl:    60,
			},
			A: s.ip,
		})
	}
	return resp, nil
}

func TestHandle_DohCanaryReturnsNXDomainAndNormalDomainsResolve(t *testing.T) {
	prevEngine := matcher.GetRuleEngine()
	mux.RLock()
	prevDirect := dnsMap[constants.PolicyDirect]
	prevProxy := dnsMap[constants.PolicyProxy]
	mux.RUnlock()
	t.Cleanup(func() {
		matcher.UpdateRuleEngine(prevEngine)
		UpdateDnsMap(prevDirect, prevProxy)
		ResetCache()
	})

	engine, err := rule_engine.New("proxy_all", nil)
	require.NoError(t, err)
	matcher.UpdateRuleEngine(engine)

	localRes := &stubResolver{ip: net.ParseIP("192.0.2.10")}
	remoteRes := &stubResolver{ip: net.ParseIP("198.51.100.42")}
	UpdateDnsMap(localRes, remoteRes)

	canaryCases := []struct {
		name  string
		qname string
		qtype uint16
	}{
		{name: "fqdn_A", qname: "use-application-dns.net.", qtype: D.TypeA},
		{name: "no_trailing_dot_A", qname: "use-application-dns.net", qtype: D.TypeA},
		{name: "uppercase_A", qname: "USE-APPLICATION-DNS.NET.", qtype: D.TypeA},
		{name: "mixed_case_AAAA", qname: "Use-Application-Dns.Net.", qtype: D.TypeAAAA},
		{name: "https_query", qname: "use-application-dns.net.", qtype: D.TypeHTTPS},
	}

	for _, tc := range canaryCases {
		t.Run(tc.name, func(t *testing.T) {
			req := new(D.Msg)
			req.SetQuestion(tc.qname, tc.qtype)
			req.Id = 0x1234

			resp, err := Handle(req, &constant.Metadata{})
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Equal(t, D.RcodeNameError, resp.Rcode, "expected NXDOMAIN for %s", tc.qname)
			assert.Equal(t, req.Id, resp.Id)
			assert.True(t, resp.Response)
			assert.Empty(t, resp.Answer)
		})
	}

	// Upstream resolvers must NOT have been contacted for canary queries.
	assert.Equal(t, int32(0), localRes.calls.Load())
	assert.Equal(t, int32(0), remoteRes.calls.Load())

	// Normal domain must still resolve through upstream resolver.
	normalReq := new(D.Msg)
	normalReq.SetQuestion("example.com.", D.TypeA)
	normalResp, err := Handle(normalReq, &constant.Metadata{})
	require.NoError(t, err)
	require.NotNil(t, normalResp)
	assert.Equal(t, D.RcodeSuccess, normalResp.Rcode)
	require.Len(t, normalResp.Answer, 1)
	aRec, ok := normalResp.Answer[0].(*D.A)
	require.True(t, ok)
	assert.Equal(t, "198.51.100.42", aRec.A.String())
	assert.Equal(t, int32(1), remoteRes.calls.Load())

	// Make sure stubResolver satisfies cResolver.Resolver at compile time.
	var _ cResolver.Resolver = (*stubResolver)(nil)
}

func TestIsDohCanaryDomain(t *testing.T) {
	assert.True(t, isDohCanaryDomain("use-application-dns.net"))
	assert.True(t, isDohCanaryDomain("use-application-dns.net."))
	assert.True(t, isDohCanaryDomain("USE-APPLICATION-DNS.NET."))
	assert.True(t, isDohCanaryDomain("  Use-Application-Dns.Net.  "))
	assert.False(t, isDohCanaryDomain("sub.use-application-dns.net"))
	assert.False(t, isDohCanaryDomain("not-use-application-dns.net"))
	assert.False(t, isDohCanaryDomain("example.com"))
	assert.False(t, isDohCanaryDomain(""))
}
