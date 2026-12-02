package pac

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegistry_UpdateRetriesWhenCompiledNil(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`function FindProxyForURL(url, host) { return "PROXY 10.8.0.1:8082"; }`))
	}))
	defer srv.Close()

	reg := NewRegistry()
	proxies := []map[string]any{
		{
			"id":     "p1",
			"server": "",
			"pacUrl": srv.URL,
		},
	}

	// First attempt fails -> compiled is nil
	reg.Update(proxies, "")
	if _, hasPAC, _ := reg.EvalDirective("p1", "https://example.com/", "example.com"); hasPAC {
		t.Fatalf("expected hasPAC=false after failed fetch")
	}

	// Second Update with same URL MUST retry because compiled == nil
	reg.Update(proxies, "")
	dir, hasPAC, timedOut := reg.EvalDirective("p1", "https://example.com/", "example.com")
	if !hasPAC || timedOut || dir != "PROXY 10.8.0.1:8082" {
		t.Fatalf("expected compiled PAC on retry, got dir=%q hasPAC=%v timedOut=%v", dir, hasPAC, timedOut)
	}
}

func TestRegistry_RetryCompile(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`function FindProxyForURL(url, host) { return "PROXY 10.8.0.1:8082"; }`))
	}))
	defer srv.Close()

	reg := NewRegistry()
	reg.Update([]map[string]any{{"id": "p1", "server": "", "pacUrl": srv.URL}}, "")

	if ok := reg.RetryCompile("p1"); !ok {
		t.Fatalf("expected RetryCompile to succeed when server recovers")
	}
	dir, hasPAC, _ := reg.EvalDirective("p1", "https://example.com/", "example.com")
	if !hasPAC || dir != "PROXY 10.8.0.1:8082" {
		t.Fatalf("unexpected directive after RetryCompile: %q (hasPAC=%v)", dir, hasPAC)
	}
}

func TestRegistry_EnsureCompiledAndNormalizePACURL(t *testing.T) {
	if got := NormalizePACURL("  wpad/wpad.dat "); got != "http://wpad/wpad.dat" {
		t.Fatalf("NormalizePACURL bare host: got %q", got)
	}
	if got := NormalizePACURL("https://pac.corp.local/proxy.pac"); got != "https://pac.corp.local/proxy.pac" {
		t.Fatalf("NormalizePACURL https: got %q", got)
	}
	if got := NormalizePACURL("   "); got != "" {
		t.Fatalf("NormalizePACURL blank: got %q", got)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`function FindProxyForURL(url, host) { return "PROXY 10.8.0.1:8082"; }`))
	}))
	defer srv.Close()

	reg := NewRegistry()
	// Unregistered proxy ID must compile immediately on demand.
	if ok := reg.EnsureCompiled("brand-new-pac", srv.URL, true); !ok {
		t.Fatalf("expected EnsureCompiled to register and compile brand-new proxy")
	}
	if !reg.IsPacOnly("brand-new-pac") {
		t.Fatalf("expected pacOnly=true")
	}
	dir, hasPAC, timedOut := reg.EvalDirective("brand-new-pac", "https://www.google.com/", "www.google.com")
	if !hasPAC || timedOut || dir != "PROXY 10.8.0.1:8082" {
		t.Fatalf("unexpected directive: dir=%q hasPAC=%v timedOut=%v", dir, hasPAC, timedOut)
	}

	// Clearing pacUrl removes stale entry.
	if ok := reg.EnsureCompiled("brand-new-pac", "", false); ok {
		t.Fatalf("expected EnsureCompiled with empty pacUrl to return false")
	}
	if _, hasPAC, _ := reg.EvalDirective("brand-new-pac", "https://www.google.com/", "www.google.com"); hasPAC {
		t.Fatalf("expected entry removed after empty pacUrl")
	}
}

func TestRegistry_UpdateWithPriority_DoesNotBlockOnSlowNonSelectedProxy(t *testing.T) {
	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`function FindProxyForURL(url, host) { return "PROXY 10.60.0.1:8082"; }`))
	}))
	defer fastSrv.Close()

	slowDone := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-slowDone:
		}
		_, _ = w.Write([]byte(`function FindProxyForURL(url, host) { return "DIRECT"; }`))
	}))
	defer func() {
		close(slowDone)
		slowSrv.Close()
	}()

	reg := NewRegistry()
	proxies := []map[string]any{
		{"id": "selected-fast", "server": "10.60.0.1", "pacUrl": fastSrv.URL},
		{"id": "inactive-slow", "server": "10.70.0.1", "pacUrl": slowSrv.URL},
	}

	start := time.Now()
	reg.UpdateWithPriority(proxies, "selected-fast", "")
	elapsed := time.Since(start)

	if elapsed > 1500*time.Millisecond {
		t.Fatalf("UpdateWithPriority blocked on inactive slow proxy: took %v", elapsed)
	}
	dir, hasPAC, _ := reg.EvalDirective("selected-fast", "https://example.com/", "example.com")
	if !hasPAC || dir != "PROXY 10.60.0.1:8082" {
		t.Fatalf("expected selected proxy PAC to be ready immediately: hasPAC=%v dir=%q", hasPAC, dir)
	}
}
