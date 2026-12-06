package routes

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/igoogolx/itun2socks/internal/dns"
	clashCache "github.com/igoogolx/itun2socks/pkg/clash/common/cache"
	cResolver "github.com/igoogolx/itun2socks/pkg/clash/component/resolver"
	clashDns "github.com/igoogolx/itun2socks/pkg/clash/dns"
	"github.com/igoogolx/itun2socks/pkg/sysproxy"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type clearableTestResolver struct {
	cleared bool
}

func (r *clearableTestResolver) GetServers() []string                                   { return nil }
func (r *clearableTestResolver) LookupIP(_ context.Context, _ string) ([]net.IP, error) { return nil, nil }
func (r *clearableTestResolver) LookupIPv4(_ context.Context, _ string) ([]net.IP, error) {
	return nil, nil
}
func (r *clearableTestResolver) LookupIPv6(_ context.Context, _ string) ([]net.IP, error) {
	return nil, nil
}
func (r *clearableTestResolver) ResolveIP(_ string) (net.IP, error)   { return nil, nil }
func (r *clearableTestResolver) ResolveIPv4(_ string) (net.IP, error) { return nil, nil }
func (r *clearableTestResolver) ResolveIPv6(_ string) (net.IP, error) { return nil, nil }
func (r *clearableTestResolver) ExchangeContext(_ context.Context, _ *D.Msg) (*D.Msg, error) {
	return nil, nil
}
func (r *clearableTestResolver) ClearCache() { r.cleared = true }

func TestLruCacheClear(t *testing.T) {
	t.Run("without onEvict", func(t *testing.T) {
		c := clashCache.New(clashCache.WithSize(10))
		c.Set("a", 1)
		c.Set("b", 2)
		require.True(t, c.Exist("a"))
		require.True(t, c.Exist("b"))

		c.Clear()
		assert.False(t, c.Exist("a"))
		assert.False(t, c.Exist("b"))
		_, ok := c.Get("a")
		assert.False(t, ok)
	})

	t.Run("with onEvict", func(t *testing.T) {
		var evicted []string
		c := clashCache.New(
			clashCache.WithSize(10),
			clashCache.WithEvict(func(k, _ any) {
				evicted = append(evicted, k.(string))
			}),
		)
		c.SetWithExpire("x", 10, time.Now().Add(time.Minute))
		c.SetWithExpire("y", 20, time.Now().Add(time.Minute))

		c.Clear()
		assert.ElementsMatch(t, []string{"x", "y"}, evicted)
		assert.False(t, c.Exist("x"))
		assert.False(t, c.Exist("y"))
	})
}

func TestFlushCachesClearsResolvers(t *testing.T) {
	directRes := &clearableTestResolver{}
	proxyRes := &clearableTestResolver{}
	defaultRes := &clearableTestResolver{}

	prevDefault := cResolver.DefaultResolver
	t.Cleanup(func() {
		dns.UpdateDnsMap(nil, nil)
		cResolver.DefaultResolver = prevDefault
	})

	dns.UpdateDnsMap(directRes, proxyRes)
	cResolver.DefaultResolver = defaultRes

	// Also verify Clash Resolver implements ClearCache safely (including nil receiver).
	var nilClashRes *clashDns.Resolver
	assert.NotPanics(t, func() { nilClashRes.ClearCache() })
	clashRes := clashDns.NewResolver(clashDns.Config{})
	assert.NotPanics(t, func() { clashRes.ClearCache() })

	dns.FlushCaches()
	assert.True(t, directRes.cleared)
	assert.True(t, proxyRes.cleared)
	assert.True(t, defaultRes.cleared)
}

func TestRecoveryFlushDNSRoute(t *testing.T) {
	origCore := flushCoreDNSCacheFn
	origOS := flushOSDNSCacheFn
	t.Cleanup(func() {
		flushCoreDNSCacheFn = origCore
		flushOSDNSCacheFn = origOS
	})

	t.Run("success", func(t *testing.T) {
		coreCleared := false
		flushCoreDNSCacheFn = func() { coreCleared = true }
		flushOSDNSCacheFn = func(_ context.Context) []sysproxy.RecoveryStep {
			return []sysproxy.RecoveryStep{{
				Name:   "OS DNS cache",
				OK:     true,
				Detail: "Flushed",
			}}
		}

		req := httptest.NewRequest(http.MethodPost, "/flush-dns", nil)
		rec := httptest.NewRecorder()
		recoveryRouter().ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.True(t, coreCleared)

		var body struct {
			OK      bool                    `json:"ok"`
			Summary string                  `json:"summary"`
			Steps   []sysproxy.RecoveryStep `json:"steps"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.True(t, body.OK)
		assert.Equal(t, "DNS cache flushed", body.Summary)
		require.Len(t, body.Steps, 2)
		assert.Equal(t, "Lux DNS cache", body.Steps[0].Name)
		assert.True(t, body.Steps[1].OK)
	})

	t.Run("os flush failure reports details", func(t *testing.T) {
		flushCoreDNSCacheFn = func() {}
		flushOSDNSCacheFn = func(_ context.Context) []sysproxy.RecoveryStep {
			return []sysproxy.RecoveryStep{{
				Name:   "Windows DNS cache",
				OK:     false,
				Detail: "elevation required",
			}}
		}

		req := httptest.NewRequest(http.MethodPost, "/flush-dns", nil)
		rec := httptest.NewRecorder()
		recoveryRouter().ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var body struct {
			OK      bool                    `json:"ok"`
			Summary string                  `json:"summary"`
			Steps   []sysproxy.RecoveryStep `json:"steps"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.False(t, body.OK)
		assert.Contains(t, body.Summary, "elevation required")
	})
}

func TestRecoveryResetProxyRoute(t *testing.T) {
	origReset := forceResetProxyFn
	origStarted := isCoreStartedFn
	origStop := stopCoreFn
	t.Cleanup(func() {
		forceResetProxyFn = origReset
		isCoreStartedFn = origStarted
		stopCoreFn = origStop
	})

	t.Run("when already stopped skips ManualStop", func(t *testing.T) {
		stopCalled := false
		isCoreStartedFn = func() bool { return false }
		stopCoreFn = func() error {
			stopCalled = true
			return nil
		}
		forceResetProxyFn = func() []sysproxy.RecoveryStep {
			return []sysproxy.RecoveryStep{{
				Name:   "System proxy & environment",
				OK:     true,
				Detail: "Cleared",
			}}
		}

		req := httptest.NewRequest(http.MethodPost, "/reset-proxy", nil)
		rec := httptest.NewRecorder()
		recoveryRouter().ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.False(t, stopCalled)

		var body struct {
			OK          bool                    `json:"ok"`
			StoppedCore bool                    `json:"stoppedCore"`
			Summary     string                  `json:"summary"`
			Steps       []sysproxy.RecoveryStep `json:"steps"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.True(t, body.OK)
		assert.False(t, body.StoppedCore)
		assert.Equal(t, "System proxy and DNS restored", body.Summary)
		require.Len(t, body.Steps, 1)
	})

	t.Run("when started stops active proxy first and reports step errors", func(t *testing.T) {
		stopCalled := false
		isCoreStartedFn = func() bool { return true }
		stopCoreFn = func() error {
			stopCalled = true
			return nil
		}
		forceResetProxyFn = func() []sysproxy.RecoveryStep {
			return []sysproxy.RecoveryStep{
				{Name: "System proxy & environment", OK: true},
				{Name: "WinHTTP loopback proxy", OK: false, Detail: errors.New("access is denied").Error()},
			}
		}

		req := httptest.NewRequest(http.MethodPost, "/reset-proxy", nil)
		rec := httptest.NewRecorder()
		recoveryRouter().ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.True(t, stopCalled)

		var body struct {
			OK          bool                    `json:"ok"`
			StoppedCore bool                    `json:"stoppedCore"`
			Summary     string                  `json:"summary"`
			Steps       []sysproxy.RecoveryStep `json:"steps"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.False(t, body.OK)
		assert.True(t, body.StoppedCore)
		assert.Contains(t, body.Summary, "access is denied")
		require.Len(t, body.Steps, 3)
		assert.Equal(t, "Stop active proxy", body.Steps[0].Name)
		assert.True(t, body.Steps[0].OK)
	})
}
