package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestSemverCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.50.143", "1.50.144", -1},
		{"1.50.144", "1.50.143", 1},
		{"1.51.0", "1.50.99", 1},
		{"1.50.99", "1.51.0", -1},
		{"1.50.143", "1.50.143", 0},
		{"v1.50.143", "1.50.143", 0},
		{"V1.50.143+143", "1.50.143", 0},
		{"1.50.0", "1.50", 0},
		{"2.0.0", "1.99.99", 1},
		{"1.9.0", "1.10.0", -1},
		{"1.50.144-beta.1", "1.50.144", -1},
		{"1.50.144", "1.50.144-beta.1", 1},
		{"1.50.144-beta.2", "1.50.144-beta.10", -1},
		{"1.50.144-alpha", "1.50.144-beta", -1},
	}

	for _, tc := range cases {
		got := CompareSemver(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestAppcastParseRealFormat(t *testing.T) {
	// Exact format from lux/appcast-beta.json
	raw := []byte(`{
  "version": "1.50.143",
  "channel": "beta",
  "notes": "feat(compat): unified macOS 11+ universal DMG and unified Win7-Win11 dynamic installer",
  "macOS": {
    "url": "https://drive.usercontent.google.com/download?id=1eNi0j3mwEtpBQJmHmvg-AVn1vzaSbP8x&export=download&confirm=t",
    "sha256": "104ce79279981a6e500fceda6aede85388ad84d99bb95895e30897e758485ac5",
    "size": 47047814,
    "version": "1.50.143"
  },
  "windows": {
    "url": "https://drive.usercontent.google.com/download?id=1M-ZD53ltBLX8KzpexH_qSGj5Rzz7Q5LU&export=download&confirm=t",
    "sha256": "F819819A423CA2368774D39A55CAD37E021AEB80BAB70788BB885330F681F5F0",
    "size": 44749022,
    "version": "1.50.144"
  }
}`)
	a, err := ParseAppcast(raw)
	if err != nil {
		t.Fatalf("ParseAppcast failed: %v", err)
	}
	if a.WindowsVersion() != "1.50.144" {
		t.Fatalf("expected per-platform WindowsVersion 1.50.144, got %q", a.WindowsVersion())
	}
	if a.Channel != "beta" {
		t.Fatalf("expected channel beta, got %q", a.Channel)
	}
	if a.Windows.Size != 44749022 {
		t.Fatalf("expected size 44749022, got %d", a.Windows.Size)
	}
	if a.Windows.SHA256 != "f819819a423ca2368774d39a55cad37e021aeb80bab70788bb885330f681f5f0" {
		t.Fatalf("expected lowercased sha256, got %q", a.Windows.SHA256)
	}
	if a.Notes == "" {
		t.Fatalf("expected notes to be populated")
	}

	// Legacy appcast without windows.version falls back to top-level version and defaults channel to stable.
	legacy := []byte(`{"version":"1.50.120","windows":{"url":"https://download.lux.here.now/lux-setup.exe"}}`)
	a2, err := ParseAppcast(legacy)
	if err != nil {
		t.Fatalf("ParseAppcast legacy failed: %v", err)
	}
	if a2.WindowsVersion() != "1.50.120" || a2.Channel != "stable" {
		t.Fatalf("unexpected legacy parse: version=%q channel=%q", a2.WindowsVersion(), a2.Channel)
	}

	// Missing version returns error.
	if _, err := ParseAppcast([]byte(`{"notes":"oops"}`)); err == nil {
		t.Fatalf("expected error for appcast missing version")
	}
}

func TestUpdateCheckMockServer(t *testing.T) {
	stableSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cache-Control") == "" {
			t.Errorf("expected Cache-Control header on appcast request")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"version": "1.50.120",
			"channel": "stable",
			"notes": "stable build",
			"windows": {
				"url": "https://download.lux.here.now/stable-1.50.120.exe",
				"version": "1.50.120",
				"size": 32727821
			}
		}`))
	}))
	defer stableSrv.Close()

	betaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"version": "1.50.144",
			"channel": "beta",
			"notes": "Win7 auto-updater",
			"windows": {
				"url": "https://download.lux.here.now/beta-1.50.144.exe",
				"version": "1.50.144",
				"size": 44749022
			}
		}`))
	}))
	defer betaSrv.Close()

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "temporary outage", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	client := stableSrv.Client()

	// 1. Newer update found across multiple feeds (picks 1.50.144 over 1.50.120).
	upd, err := CheckForUpdate(client, "1.50.143", []string{failSrv.URL, stableSrv.URL, betaSrv.URL})
	if err != nil {
		t.Fatalf("CheckForUpdate returned error: %v", err)
	}
	if upd == nil {
		t.Fatalf("expected update to be found")
	}
	if upd.Version != "1.50.144" || upd.Channel != "beta" {
		t.Fatalf("unexpected update: %+v", upd)
	}
	if upd.DownloadURL != "https://download.lux.here.now/beta-1.50.144.exe" {
		t.Fatalf("unexpected download URL: %q", upd.DownloadURL)
	}

	// 2. Already on latest version -> returns nil, nil.
	upd, err = CheckForUpdate(client, "1.50.144", []string{stableSrv.URL, betaSrv.URL})
	if err != nil {
		t.Fatalf("expected nil error when up to date, got: %v", err)
	}
	if upd != nil {
		t.Fatalf("expected no update when already on 1.50.144, got: %+v", upd)
	}

	// 3. Version tie between beta and stable prefers stable.
	tieStableSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"1.50.144","channel":"stable","windows":{"url":"https://download.lux.here.now/stable-1.50.144.exe","version":"1.50.144"}}`))
	}))
	defer tieStableSrv.Close()

	upd, err = CheckForUpdate(client, "1.50.143", []string{betaSrv.URL, tieStableSrv.URL})
	if err != nil || upd == nil {
		t.Fatalf("expected tie-break update, upd=%+v err=%v", upd, err)
	}
	if upd.Channel != "stable" || upd.DownloadURL != "https://download.lux.here.now/stable-1.50.144.exe" {
		t.Fatalf("expected stable channel on version tie, got %+v", upd)
	}

	// 4. All feeds failing returns error.
	if _, err := CheckForUpdate(client, "1.50.143", []string{failSrv.URL}); err == nil {
		t.Fatalf("expected error when all appcast URLs fail")
	}

	// 5. Missing/unsafe windows.url falls back to ReleasesPageURL.
	noURLSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"1.51.0","channel":"stable","windows":{"url":"javascript:alert(1)","version":"1.51.0"}}`))
	}))
	defer noURLSrv.Close()
	upd, err = CheckForUpdate(client, "1.50.99", []string{noURLSrv.URL})
	if err != nil || upd == nil {
		t.Fatalf("expected fallback URL update, upd=%+v err=%v", upd, err)
	}
	if upd.DownloadURL != ReleasesPageURL {
		t.Fatalf("expected ReleasesPageURL fallback %q, got %q", ReleasesPageURL, upd.DownloadURL)
	}

	// 6. Invalid currentVersion returns error.
	if _, err := CheckForUpdate(client, "undefined", []string{stableSrv.URL}); err == nil {
		t.Fatalf("expected error for invalid currentVersion")
	}
}

func TestUpdateCheckFallbackDirectAndMITM(t *testing.T) {
	// Self-signed TLS server simulates corporate MITM or Win7 outdated root store.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"1.51.0","channel":"stable","windows":{"url":"https://download.lux.here.now/lux.exe","version":"1.51.0"}}`))
	}))
	defer tlsSrv.Close()

	// Ensure strict TLS client fails with a cert error.
	strictClient := NewUpdateHTTPClient("", false)
	if _, err := CheckForUpdate(strictClient, "1.50.143", []string{tlsSrv.URL}); err == nil || !isCertError(err) {
		t.Fatalf("expected cert error from strict client against self-signed server, got: %v", err)
	}

	// Fallback helper tries broken proxy first (when connected=true), falls back to direct,
	// and tolerates the MITM/self-signed certificate cleanly.
	upd, err := CheckForUpdateWithFallback("1.50.143", []string{tlsSrv.URL}, true, "http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("CheckForUpdateWithFallback failed: %v", err)
	}
	if upd == nil || upd.Version != "1.51.0" {
		t.Fatalf("expected 1.51.0 update via fallback, got %+v", upd)
	}

	// Also verify NewUpdateHTTPClient preserves TLS min version.
	c := NewUpdateHTTPClient(DefaultLocalProxyAddr, false)
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("unexpected transport config on proxied update client")
	}
}

func TestUpdateResolveAppcastURLs(t *testing.T) {
	dir := t.TempDir()

	// Default: checks both stable and beta feeds.
	urls := ResolveAppcastURLs(dir)
	if len(urls) != 2 || urls[0] != DefaultAppcastURL || urls[1] != DefaultBetaAppcastURL {
		t.Fatalf("unexpected default URLs: %v", urls)
	}

	// betaUpdatesEnabled: false -> stable only.
	if err := os.WriteFile(filepath.Join(dir, "lux_prefs.json"), []byte(`{"betaUpdatesEnabled":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	urls = ResolveAppcastURLs(dir)
	if len(urls) != 1 || urls[0] != DefaultAppcastURL {
		t.Fatalf("expected stable-only URLs, got: %v", urls)
	}

	// customAppcastUrl takes priority.
	if err := os.WriteFile(filepath.Join(dir, "lux_prefs.json"), []byte(`{"customAppcastUrl":"https://updates.example.com/appcast.json"}`), 0600); err != nil {
		t.Fatal(err)
	}
	urls = ResolveAppcastURLs(dir)
	if len(urls) != 1 || urls[0] != "https://updates.example.com/appcast.json" {
		t.Fatalf("expected custom appcast URL, got: %v", urls)
	}
}
