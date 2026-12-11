package outbound

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/igoogolx/itun2socks/internal/pac"
	"github.com/igoogolx/itun2socks/pkg/clash/component/dialer"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
)

func TestPacDynamic_PrivateUpstreamDoesNotForceDefaultInterface(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`
function FindProxyForURL(url, host) {
    if (host == "private.test") return "PROXY 10.8.0.1:8082";
    return "PROXY 203.0.113.1:8082";
}`))
	}))
	defer srv.Close()

	pac.DefaultRegistry.Clear()
	t.Cleanup(func() {
		pac.DefaultRegistry.Clear()
		pac.SetIsBypassed(nil)
	})
	pac.SetIsBypassed(func(net.IP) bool { return false })
	pac.DefaultRegistry.Update([]map[string]any{
		{"id": "pac-only-1", "server": "", "pacUrl": srv.URL},
	}, "")

	prevIface := dialer.DefaultInterface.Load()
	dialer.DefaultInterface.Store("nonexistent-iface0")
	t.Cleanup(func() { dialer.DefaultInterface.Store(prevIface) })

	p := NewPacDynamic(PacDynamicOption{
		Name:    "pac-test",
		ProxyId: "pac-only-1",
	})

	// 1. Private upstream (10.8.0.1): must NOT bind defIface ("nonexistent-iface0"),
	// so dial reaches TCP attempt (timeout/refused) instead of failing interface lookup.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel1()
	_, err := p.DialContext(ctx1, &C.Metadata{Host: "private.test", DstPort: 443}, dialer.WithInterface(""))
	if err == nil {
		t.Fatalf("expected dial error to unreachable 10.8.0.1:8082")
	}
	if strings.Contains(err.Error(), "interface not found") {
		t.Fatalf("private upstream 10.8.0.1 must not force DefaultInterface, got err: %v", err)
	}

	// 2. Public non-bypassed upstream (203.0.113.1): MUST bind defIface to avoid TUN loop,
	// which triggers interface lookup error ("interface not found").
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	_, err2 := p.DialContext(ctx2, &C.Metadata{Host: "public.test", DstPort: 443}, dialer.WithInterface(""))
	if err2 == nil || !strings.Contains(err2.Error(), "interface not found") {
		t.Fatalf("public non-bypassed upstream should bind DefaultInterface, got err: %v", err2)
	}
}

// TestPacDynamic_ExplicitUserProxyOverridesPacDirect covers both PAC-only edge
// cases of the routing-precedence rule:
//  1. When the PAC returns DIRECT for a host but declares a proxy upstream
//     elsewhere in the script, an explicit user PROXY rule dials that upstream
//     instead of going DIRECT.
//  2. When the PAC declares NO proxy upstream anywhere, an explicit user PROXY
//     rule fails rather than silently leaking DIRECT.
func TestPacDynamic_ExplicitUserProxyOverridesPacDirect(t *testing.T) {
	// Start a dummy TCP listener representing the PAC's declared upstream proxy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dummy proxy: %v", err)
	}
	defer ln.Close()
	proxyHit := make(chan struct{}, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case proxyHit <- struct{}{}:
			default:
			}
			_ = c.Close()
		}
	}()

	srvWithUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`
function FindProxyForURL(url, host) {
    if (host == "direct.test") return "DIRECT";
    return "PROXY ` + ln.Addr().String() + `";
}`))
	}))
	defer srvWithUpstream.Close()

	srvDirectOnly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`
function FindProxyForURL(url, host) {
    return "DIRECT";
}`))
	}))
	defer srvDirectOnly.Close()

	pac.DefaultRegistry.Clear()
	t.Cleanup(func() {
		pac.DefaultRegistry.Clear()
		pac.SetIsBypassed(nil)
	})
	pac.SetIsBypassed(func(net.IP) bool { return false })
	pac.DefaultRegistry.Update([]map[string]any{
		{"id": "pac-with-upstream", "server": "", "pacUrl": srvWithUpstream.URL},
		{"id": "pac-direct-only", "server": "", "pacUrl": srvDirectOnly.URL},
	}, "")

	// Case 1: PAC returns DIRECT for direct.test, but declares an upstream proxy.
	// With explicit user PROXY, it must dial the declared upstream proxy.
	p1 := NewPacDynamic(PacDynamicOption{Name: "pac-user", ProxyId: "pac-with-upstream"})
	ctx1, cancel1 := context.WithTimeout(pac.WithExplicitUserProxy(context.Background()), 500*time.Millisecond)
	defer cancel1()
	_, _ = p1.DialContext(ctx1, &C.Metadata{Host: "direct.test", DstPort: 443}, dialer.WithInterface(""))
	select {
	case <-proxyHit:
	case <-time.After(300 * time.Millisecond):
		t.Fatalf("expected explicit user PROXY rule to dial PAC's declared upstream %s instead of going DIRECT", ln.Addr().String())
	}

	// Case 2: PAC declares zero upstreams anywhere — explicit user PROXY must
	// fail rather than silently leak DIRECT.
	p2 := NewPacDynamic(PacDynamicOption{Name: "pac-direct-only", ProxyId: "pac-direct-only"})
	ctx2, cancel2 := context.WithTimeout(pac.WithExplicitUserProxy(context.Background()), 200*time.Millisecond)
	defer cancel2()
	_, err2 := p2.DialContext(ctx2, &C.Metadata{Host: "direct.test", DstPort: 443}, dialer.WithInterface(""))
	if err2 == nil || !strings.Contains(err2.Error(), "offers no upstream") {
		t.Fatalf("explicit user PROXY rule must not leak DIRECT when PAC has zero upstreams, got err: %v", err2)
	}
}
