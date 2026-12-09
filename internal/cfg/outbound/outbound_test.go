package outbound

import (
	"testing"
)

func TestNew_StaleSelectedProxyFallsBackToFirstAvailable(t *testing.T) {
	p, err := New(Option{
		SelectedProxy: "direct-test",
		Proxies: []map[string]any{
			{
				"id":     "proxy-1",
				"name":   "Fallback HTTP",
				"type":   "http",
				"server": "127.0.0.1",
				"port":   8080,
			},
		},
	})
	if err != nil {
		t.Fatalf("expected fallback to first proxy when SelectedProxy is stale, got error: %v", err)
	}
	if p == nil || p.Name() != "Fallback HTTP" {
		t.Fatalf("expected Fallback HTTP proxy, got %#v", p)
	}
}

func TestNew_EmptyProxiesReturnsError(t *testing.T) {
	_, err := New(Option{
		SelectedProxy: "direct-test",
		Proxies:       nil,
	})
	if err == nil {
		t.Fatalf("expected error when no proxies exist")
	}
}
