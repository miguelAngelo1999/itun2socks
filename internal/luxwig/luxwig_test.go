package luxwig

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLuxWig_DisabledByDefaultEasterEggAndZeroAllocFastPath(t *testing.T) {
	t.Setenv(EnvEnableKey, "")
	dir := t.TempDir()

	eng := NewEngine(dir)
	defer eng.Close()

	if eng.IsEnabled() {
		t.Fatalf("expected LuxWig to be disabled by default")
	}
	if _, err := os.Stat(filepath.Join(dir, ConfigFileName)); !os.IsNotExist(err) {
		t.Fatalf("expected luxwig.json NOT to be created when disabled by default")
	}

	// Verify zero-allocation fast-path when disabled.
	req := httptest.NewRequest(http.MethodPost, "https://mail.google.com/upload", strings.NewReader("secret=123"))
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/x-msdownload"}},
		Body:       io.NopCloser(strings.NewReader("payload")),
	}
	wsPayload := []byte("secret")
	allocs := testing.AllocsPerRun(200, func() {
		if eng.IsEnabled() {
			t.Fatal("should stay disabled")
		}
		_ = eng.ApplyTenantHeaders(req, "/usr/bin/curl")
		_ = eng.InspectRequest(req, "/usr/bin/curl")
		_ = eng.InspectResponse(req, resp, "/usr/bin/curl")
		_ = eng.InspectWSFrame("wss://chat.example.com", "chat.example.com", "client", wsPayload, "/usr/bin/curl")
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs on disabled fast path, got %v", allocs)
	}

	// Enable via luxwig.json persistence and reload in a fresh Engine.
	if err := eng.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ConfigFileName)); err != nil {
		t.Fatalf("expected luxwig.json to be written: %v", err)
	}
	eng2 := NewEngine(dir)
	defer eng2.Close()
	if !eng2.IsEnabled() {
		t.Fatalf("expected LuxWig to auto-enable from luxwig.json enabled=true")
	}

	// Enable via LUXWIG=1 easter-egg env var in a brand-new empty dir.
	t.Setenv(EnvEnableKey, "1")
	engEnv := NewEngine(t.TempDir())
	defer engEnv.Close()
	if !engEnv.IsEnabled() {
		t.Fatalf("expected LuxWig to auto-enable when LUXWIG=1")
	}
}

func TestLuxWig_TenantRestrictionsAndPresets(t *testing.T) {
	t.Setenv(EnvEnableKey, "")
	eng := NewEngine(t.TempDir())
	defer eng.Close()

	enabled := true
	rules := []HeaderRule{
		GoogleWorkspacePreset("corp.example.com", "subsidiary.example.com"),
		Microsoft365Preset([]string{"contoso.onmicrosoft.com", "fabrikam.onmicrosoft.com"}, "tenant-ctx-guid-123"),
		YouTubeRestrictPreset("Strict"),
		SafeSearchPreset(),
	}
	if _, err := eng.UpdateConfig(ConfigUpdate{Enabled: &enabled, TenantRules: &rules}, ""); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	// 1. Google Workspace + SafeSearch: overwrites spoofed client header!
	gReq := httptest.NewRequest(http.MethodGet, "https://mail.google.com/mail/u/0/", nil)
	gReq.Header.Set("X-GoogApps-Allowed-Domains", "personal-gmail-spoof.com")
	applied := eng.ApplyTenantHeaders(gReq, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
	if len(applied) == 0 {
		t.Fatalf("expected tenant rules to apply to mail.google.com")
	}
	if got := gReq.Header.Get("X-GoogApps-Allowed-Domains"); got != "corp.example.com, subsidiary.example.com" {
		t.Fatalf("unexpected X-GoogApps-Allowed-Domains: %q", got)
	}
	if got := gReq.Header.Get("Prefer"); got != "safe" {
		t.Fatalf("expected Prefer: safe, got %q", got)
	}

	// 2. Google Search query enforcement (safe=active).
	sReq := httptest.NewRequest(http.MethodGet, "https://www.google.com/search?q=golang", nil)
	eng.ApplyTenantHeaders(sReq, "")
	if got := sReq.URL.Query().Get("safe"); got != "active" {
		t.Fatalf("expected safe=active on google search, got %q (%s)", got, sReq.URL.String())
	}

	// 3. Microsoft 365 Tenant Restrictions.
	mReq := httptest.NewRequest(http.MethodGet, "https://login.microsoftonline.com/common/oauth2/authorize", nil)
	eng.ApplyTenantHeaders(mReq, "")
	if got := mReq.Header.Get("Restrict-Access-To-Tenants"); got != "contoso.onmicrosoft.com,fabrikam.onmicrosoft.com" {
		t.Fatalf("unexpected Restrict-Access-To-Tenants: %q", got)
	}
	if got := mReq.Header.Get("Restrict-Access-Context"); got != "tenant-ctx-guid-123" {
		t.Fatalf("unexpected Restrict-Access-Context: %q", got)
	}

	// 4. YouTube Restrict.
	ytReq := httptest.NewRequest(http.MethodGet, "https://www.youtube.com/watch?v=123", nil)
	eng.ApplyTenantHeaders(ytReq, "")
	if got := ytReq.Header.Get("YouTube-Restrict"); got != "Strict" {
		t.Fatalf("unexpected YouTube-Restrict: %q", got)
	}

	// 5. Unrelated host gets zero headers.
	otherReq := httptest.NewRequest(http.MethodGet, "https://example.org/", nil)
	if ids := eng.ApplyTenantHeaders(otherReq, ""); len(ids) != 0 {
		t.Fatalf("expected no rules applied to example.org, got %v", ids)
	}
	if otherReq.Header.Get("X-GoogApps-Allowed-Domains") != "" {
		t.Fatalf("tenant header leaked to unrelated host")
	}

	// 6. Verify audit events recorded for tenant_inject.
	events := eng.RecentAudit(20)
	foundTenant := false
	for _, ev := range events {
		if ev.Kind == "tenant_inject" && ev.Host == "mail.google.com" && ev.RuleID == "preset-google-workspace" {
			foundTenant = true
			if ev.Process == "" || ev.AppId == "" {
				t.Fatalf("expected Process and AppId populated, got %+v", ev)
			}
		}
	}
	if !foundTenant {
		t.Fatalf("expected tenant_inject audit event for mail.google.com, got %+v", events)
	}
}

func TestLuxWig_DLPRequestResponseAndWebSocket(t *testing.T) {
	t.Setenv(EnvEnableKey, "")
	eng := NewEngine(t.TempDir())
	defer eng.Close()

	enabled := true
	dlpRules := []DLPRule{
		{
			ID:           "dlp-block-ssn",
			Name:         "Block SSN Uploads",
			Directions:   []string{"request"},
			HostSuffixes: []string{"paste.example.com"},
			Patterns:     []string{`\b\d{3}-\d{2}-\d{4}\b`},
			Action:       "block",
			Message:      "SSN upload prohibited",
			Enabled:      true,
		},
		{
			ID:           "dlp-redact-apikey",
			Name:         "Redact API Keys",
			Directions:   []string{"request", "response", "ws_client"},
			HostSuffixes: []string{"api.example.com", "ws.example.com"},
			Patterns:     []string{`SK-[A-Z0-9]{8}`},
			Action:       "redact",
			Enabled:      true,
		},
		{
			ID:                "dlp-block-exe-upload",
			Name:              "Block EXE Upload",
			Directions:        []string{"request"},
			HostSuffixes:      []string{"upload.example.com"},
			BlockedExtensions: []string{".exe", "bat"},
			Action:            "block",
			Message:           "Executable uploads blocked",
			Enabled:           true,
		},
		{
			ID:                "dlp-block-exe-download",
			Name:              "Block EXE Download",
			Directions:        []string{"response"},
			BlockedExtensions: []string{".exe", ".dmg"},
			Action:            "block",
			Message:           "Executable downloads blocked",
			Enabled:           true,
		},
		{
			ID:           "dlp-block-mime",
			Name:         "Block MS Download MIME",
			Directions:   []string{"response"},
			ContentTypes: []string{"application/x-msdownload"},
			Action:       "block",
			Message:      "Executable MIME blocked",
			Enabled:      true,
		},
		{
			ID:             "dlp-ws-synthetic",
			Name:           "Block Prompt Secret WS",
			Directions:     []string{"ws_client"},
			HostSuffixes:   []string{"chat.example.com"},
			Patterns:       []string{`TOP_SECRET`},
			Action:         "block",
			Message:        "Secret blocked in chat",
			SyntheticReply: `{"error":"Blocked by corporate DLP"}`,
			Enabled:        true,
		},
		{
			ID:           "dlp-ws-close",
			Name:         "Hard Block Server Leak",
			Directions:   []string{"ws_server"},
			HostSuffixes: []string{"chat.example.com"},
			Patterns:     []string{`FORBIDDEN_SERVER_TOKEN`},
			Action:       "block",
			Message:      "Server leak blocked",
			Enabled:      true,
		},
		{
			ID:           "dlp-audit-confidential",
			Name:         "Audit Confidential",
			Directions:   []string{"request", "ws_server"},
			Patterns:     []string{`CONFIDENTIAL`},
			Action:       "audit",
			Enabled:      true,
		},
	}

	if _, err := eng.UpdateConfig(ConfigUpdate{Enabled: &enabled, DLPRules: &dlpRules}, ""); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	// 1. Request body SSN block.
	reqBlock := httptest.NewRequest(http.MethodPost, "https://paste.example.com/new", strings.NewReader("my ssn is 123-45-6789"))
	v := eng.InspectRequest(reqBlock, "/usr/bin/curl")
	if !v.Matched || v.Action != "block" || v.RuleID != "dlp-block-ssn" {
		t.Fatalf("expected SSN block verdict, got %+v", v)
	}

	// 2. Request body redaction updates body and Content-Length cleanly.
	origPayload := `{"key":"SK-12345678","ok":true}`
	reqRedact := httptest.NewRequest(http.MethodPost, "https://api.example.com/v1/test", strings.NewReader(origPayload))
	reqRedact.Header.Set("Content-Type", "application/json")
	reqRedact.Header.Set("Content-Length", "31")
	v = eng.InspectRequest(reqRedact, "")
	if !v.Matched || v.Action != "redact" || v.RuleID != "dlp-redact-apikey" {
		t.Fatalf("expected redact verdict, got %+v", v)
	}
	redactedBytes, _ := io.ReadAll(reqRedact.Body)
	if string(redactedBytes) != `{"key":"[REDACTED]","ok":true}` {
		t.Fatalf("unexpected redacted request body: %q", string(redactedBytes))
	}
	if reqRedact.ContentLength != int64(len(redactedBytes)) {
		t.Fatalf("expected updated ContentLength %d, got %d", len(redactedBytes), reqRedact.ContentLength)
	}

	// 3. Bounded >1MB request body preserves trailing bytes when allowed/audited.
	tail := bytes.Repeat([]byte("A"), MaxDLPInspectBodyBytes+128)
	copy(tail[:12], "CONFIDENTIAL")
	reqLarge := httptest.NewRequest(http.MethodPost, "https://safe.example.com/big", bytes.NewReader(tail))
	v = eng.InspectRequest(reqLarge, "")
	if !v.Matched || v.Action != "audit" {
		t.Fatalf("expected audit on CONFIDENTIAL large body, got %+v", v)
	}
	restored, _ := io.ReadAll(reqLarge.Body)
	if len(restored) != len(tail) {
		t.Fatalf("expected full %d bytes preserved after bounded inspection, got %d", len(tail), len(restored))
	}

	// 4. Multipart filename extension block on upload.
	mpBody := "--bound\r\nContent-Disposition: form-data; name=\"file\"; filename=\"dropper.EXE\"\r\n\r\nMZdata\r\n--bound--\r\n"
	reqMP := httptest.NewRequest(http.MethodPost, "https://upload.example.com/files", strings.NewReader(mpBody))
	reqMP.Header.Set("Content-Type", "multipart/form-data; boundary=bound")
	v = eng.InspectRequest(reqMP, "")
	if !v.Matched || v.Action != "block" || v.RuleID != "dlp-block-exe-upload" {
		t.Fatalf("expected multipart .exe upload block, got %+v", v)
	}

	// 5. Response Content-Disposition RFC 5987 filename extension block.
	dlReq := httptest.NewRequest(http.MethodGet, "https://cdn.example.com/item/42", nil)
	dlResp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type":        {"application/octet-stream"},
			"Content-Disposition": {"attachment; filename*=UTF-8''my%20installer.dmg"},
		},
		Body: io.NopCloser(strings.NewReader("binary")),
	}
	v = eng.InspectResponse(dlReq, dlResp, "")
	if !v.Matched || v.Action != "block" || v.RuleID != "dlp-block-exe-download" {
		t.Fatalf("expected .dmg response block, got %+v", v)
	}

	// 6. Response Content-Type MIME block.
	mimeResp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/x-msdownload"}},
		Body:       io.NopCloser(strings.NewReader("MZ")),
	}
	v = eng.InspectResponse(dlReq, mimeResp, "")
	if !v.Matched || v.Action != "block" || v.RuleID != "dlp-block-mime" {
		t.Fatalf("expected MIME block, got %+v", v)
	}

	// 7. Response body redaction + gzipped response audit/detection.
	apiReq := httptest.NewRequest(http.MethodGet, "https://api.example.com/secret", nil)
	apiResp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/plain"}, "Content-Length": {"17"}},
		ContentLength: 17,
		Body:          io.NopCloser(strings.NewReader("token=SK-ABCDEF12")),
	}
	v = eng.InspectResponse(apiReq, apiResp, "")
	if !v.Matched || v.Action != "redact" {
		t.Fatalf("expected response redact, got %+v", v)
	}
	gotRespBody, _ := io.ReadAll(apiResp.Body)
	if string(gotRespBody) != "token=[REDACTED]" {
		t.Fatalf("unexpected redacted response body: %q", string(gotRespBody))
	}

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte("hello SK-99999999"))
	_ = gzw.Close()
	gzResp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"gzip"}},
		Body:       io.NopCloser(bytes.NewReader(gzBuf.Bytes())),
	}
	v = eng.InspectResponse(apiReq, gzResp, "")
	if !v.Matched || v.RuleID != "dlp-redact-apikey" {
		t.Fatalf("expected gzipped response match, got %+v", v)
	}

	// 8. WebSocket frame redaction, synthetic block reply, and 1008 close block.
	wsv := eng.InspectWSFrame("wss://ws.example.com/stream", "ws.example.com", "client", []byte("key=SK-87654321"), "")
	if wsv.Block || string(wsv.RewrittenPayload) != "key=[REDACTED]" {
		t.Fatalf("expected WS redaction, got %+v", wsv)
	}
	wsv2 := eng.InspectWSFrame("wss://chat.example.com/ws", "chat.example.com", "client", []byte("here is TOP_SECRET"), "")
	if !wsv2.Block || string(wsv2.SyntheticReply) != `{"error":"Blocked by corporate DLP"}` {
		t.Fatalf("expected WS block with SyntheticReply, got %+v", wsv2)
	}
	wsv3 := eng.InspectWSFrame("wss://chat.example.com/ws", "chat.example.com", "server", []byte("FORBIDDEN_SERVER_TOKEN"), "")
	if !wsv3.Block || len(wsv3.SyntheticReply) != 0 || wsv3.Reason != "Server leak blocked" {
		t.Fatalf("expected WS close block without synthetic reply, got %+v", wsv3)
	}
}

func TestLuxWig_RemoteSignedPolicySyncETagAndOfflineCache(t *testing.T) {
	t.Setenv(EnvEnableKey, "")
	const secret = "super-secret-hmac-key"
	const etagV1 = `"policy-v1"`

	lockedTrue := true
	bundle := PolicyBundle{
		Version:     "2026.11.28",
		TenantRules: []HeaderRule{GoogleWorkspacePreset("corp.example.com")},
		DLPRules: []DLPRule{
			{
				ID:         "remote-dlp-1",
				Directions: []string{"request"},
				Patterns:   []string{`SECRET_TOKEN`},
				Action:     "block",
				Enabled:    true,
			},
		},
		Locked: &lockedTrue,
	}
	rawBundle, _ := json.Marshal(bundle)

	var sendBadSig atomic.Bool
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == etagV1 && !sendBadSig.Load() {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", etagV1)
		if sendBadSig.Load() {
			w.Header().Set(policySigHeader, "0000000000000000000000000000000000000000000000000000000000000000")
		} else {
			w.Header().Set(policySigHeader, SignPolicyPayload(rawBundle, secret))
		}
		_, _ = w.Write(rawBundle)
	}))
	defer srv.Close()

	dir := t.TempDir()
	eng := NewEngine(dir)
	defer eng.Close()

	enabled := true
	ps := PolicySyncConfig{
		URL:              srv.URL,
		HMACSecret:       secret,
		RequireSignature: true,
	}
	if _, err := eng.UpdateConfig(ConfigUpdate{Enabled: &enabled, PolicySync: &ps}, ""); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	// 1. Bad signature MUST be rejected!
	sendBadSig.Store(true)
	if _, err := eng.SyncNow(context.Background()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for bad HMAC, got %v", err)
	}
	if eng.Status().TenantRuleCount != 0 || eng.IsLocked() {
		t.Fatalf("bad signature must NOT mutate engine state")
	}

	// 2. Valid signature applies bundle, sets locked=true, writes luxwig_policy_cache.json!
	sendBadSig.Store(false)
	res, err := eng.SyncNow(context.Background())
	if err != nil {
		t.Fatalf("SyncNow valid failed: %v", err)
	}
	if !res.Synced || res.NotModified || res.TenantRuleCount != 1 || res.DLPRuleCount != 1 {
		t.Fatalf("unexpected sync result: %+v", res)
	}
	if !eng.IsLocked() {
		t.Fatalf("expected remote policy bundle locked=true to engage tamper lock")
	}
	cachePath := filepath.Join(dir, PolicyCacheFileName)
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("expected policy cache file %s to exist: %v", cachePath, err)
	}

	// 3. Subsequent SyncNow sends If-None-Match and handles 304 Not Modified!
	res304, err := eng.SyncNow(context.Background())
	if err != nil {
		t.Fatalf("SyncNow 304 failed: %v", err)
	}
	if !res304.NotModified || !res304.Synced {
		t.Fatalf("expected NotModified=true on 304, got %+v", res304)
	}

	// 4. Offline cache hydration on cold start with empty rules in luxwig.json.
	offlineDir := t.TempDir()
	if err := writePolicyCacheFile(filepath.Join(offlineDir, PolicyCacheFileName), rawBundle); err != nil {
		t.Fatalf("write cache: %v", err)
	}
	offlineCfg := DefaultConfig()
	offlineCfg.Enabled = true
	offlineCfg.PolicySync.URL = "http://127.0.0.1:1/unreachable"
	if err := saveConfigFile(filepath.Join(offlineDir, ConfigFileName), offlineCfg); err != nil {
		t.Fatalf("save offline config: %v", err)
	}
	offlineEng := NewEngine(offlineDir)
	defer offlineEng.Close()
	if st := offlineEng.Status(); st.TenantRuleCount != 1 || st.DLPRuleCount != 1 || !st.Locked {
		t.Fatalf("expected offline engine to hydrate from luxwig_policy_cache.json, got %+v", st)
	}
}

func TestLuxWig_TamperAdminPINLock(t *testing.T) {
	t.Setenv(EnvEnableKey, "")
	dir := t.TempDir()
	eng := NewEngine(dir)
	defer eng.Close()

	enabled := true
	tenants := []HeaderRule{GoogleWorkspacePreset("corp.example.com")}
	dlps := []DLPRule{{
		ID:         "dlp-1",
		Directions: []string{"request"},
		Patterns:   []string{`CONFIDENTIAL`},
		Action:     "block",
		Enabled:    true,
	}}
	if _, err := eng.UpdateConfig(ConfigUpdate{
		Enabled:     &enabled,
		TenantRules: &tenants,
		DLPRules:    &dlps,
	}, ""); err != nil {
		t.Fatalf("setup UpdateConfig: %v", err)
	}

	const adminPIN = "847291"
	if err := eng.SetLockPIN(adminPIN); err != nil {
		t.Fatalf("SetLockPIN: %v", err)
	}
	if err := eng.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if !eng.IsLocked() {
		t.Fatalf("expected IsLocked() == true")
	}

	// Plaintext PIN must NEVER appear in luxwig.json on disk!
	rawDisk, err := os.ReadFile(filepath.Join(dir, ConfigFileName))
	if err != nil {
		t.Fatalf("read luxwig.json: %v", err)
	}
	if strings.Contains(string(rawDisk), adminPIN) {
		t.Fatalf("plaintext PIN leaked into luxwig.json!")
	}

	// Disabling while locked without PIN -> ErrLocked.
	disabled := false
	if _, err := eng.UpdateConfig(ConfigUpdate{Enabled: &disabled}, ""); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked when disabling without PIN, got %v", err)
	}

	// Removing DLP rule while locked without PIN -> ErrLocked.
	emptyDLPs := []DLPRule{}
	if _, err := eng.UpdateConfig(ConfigUpdate{DLPRules: &emptyDLPs}, "wrong-pin"); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked when removing DLP rule with wrong PIN, got %v", err)
	}

	// Downgrading DLP action block -> audit while locked without PIN -> ErrLocked.
	weakDLPs := []DLPRule{{
		ID:         "dlp-1",
		Directions: []string{"request"},
		Patterns:   []string{`CONFIDENTIAL`},
		Action:     "audit",
		Enabled:    true,
	}}
	if _, err := eng.UpdateConfig(ConfigUpdate{DLPRules: &weakDLPs}, ""); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked when downgrading DLP action, got %v", err)
	}

	// Additive tightening (adding a second DLP rule while preserving dlp-1) IS allowed!
	stricterDLPs := append(append([]DLPRule(nil), dlps...), DLPRule{
		ID:         "dlp-2",
		Directions: []string{"response"},
		Patterns:   []string{`SECRET`},
		Action:     "block",
		Enabled:    true,
	})
	if _, err := eng.UpdateConfig(ConfigUpdate{DLPRules: &stricterDLPs}, ""); err != nil {
		t.Fatalf("expected additive tightening to succeed while locked, got %v", err)
	}

	// Valid PIN overrides tamper lock for loosening/disabling!
	if _, err := eng.UpdateConfig(ConfigUpdate{DLPRules: &emptyDLPs}, adminPIN); err != nil {
		t.Fatalf("expected valid PIN to authorize policy edit, got %v", err)
	}

	// Unlock fails with bad PIN and succeeds with correct PIN.
	if eng.Unlock("000000") {
		t.Fatalf("expected wrong PIN to fail Unlock")
	}
	if !eng.IsLocked() {
		t.Fatalf("expected engine to remain locked after wrong PIN")
	}
	if !eng.Unlock(adminPIN) || eng.IsLocked() {
		t.Fatalf("expected correct PIN to unlock engine")
	}
	if err := eng.SetEnabled(false); err != nil {
		t.Fatalf("expected disable to succeed once unlocked, got %v", err)
	}
}

func TestLuxWig_AuditShipperRingBufferBatchAndRetry(t *testing.T) {
	const bearer = "collector-token-xyz"
	const hmacSecret = "audit-hmac-secret"

	var failRequests atomic.Bool
	var receivedEvents atomic.Int64
	var authValid atomic.Bool
	var sigValid atomic.Bool

	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failRequests.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") == "Bearer "+bearer {
			authValid.Store(true)
		}
		if VerifyPolicySignature(body, r.Header.Get(policySigHeader), hmacSecret) {
			sigValid.Store(true)
		}
		var batch auditBatchPayload
		if err := json.Unmarshal(body, &batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receivedEvents.Add(int64(len(batch.Events)))
		w.WriteHeader(http.StatusAccepted)
	}))
	defer collector.Close()

	shipper := NewAuditShipper(AuditConfig{
		AuditURL:         collector.URL,
		BearerToken:      bearer,
		HMACSecret:       hmacSecret,
		BatchSize:        25,
		FlushIntervalSec: 60,
		RingSize:         50,
	}, collector.Client())

	// Flood 80 events (> RingSize 50) while offline -> non-blocking drop-oldest keeps exactly 50!
	failRequests.Store(true)
	for i := 0; i < 80; i++ {
		shipper.Record(AuditEvent{
			Kind:   "dlp_audit",
			Host:   "example.com",
			RuleID: "rule-1",
			Detail: "event",
		})
	}
	if got := len(shipper.Recent(0)); got != 50 {
		t.Fatalf("expected bounded ring buffer size 50, got %d", got)
	}
	if got := shipper.BufferedCount(); got != 50 {
		t.Fatalf("expected bounded pending queue size 50, got %d", got)
	}

	// Failed flush requeues batch without losing events.
	if sent, err := shipper.Flush(context.Background()); err == nil || sent != 0 {
		t.Fatalf("expected flush error when collector returns 503, got sent=%d err=%v", sent, err)
	}
	if got := shipper.BufferedCount(); got != 50 {
		t.Fatalf("expected 50 events requeued after failed flush, got %d", got)
	}

	// Collector recovers -> Flush ships all 50 in batches of 25 with valid Bearer & HMAC!
	failRequests.Store(false)
	sent, err := shipper.Flush(context.Background())
	if err != nil {
		t.Fatalf("Flush after recovery failed: %v", err)
	}
	if sent != 50 || shipper.SentCount() != 50 || shipper.BufferedCount() != 0 || receivedEvents.Load() != 50 {
		t.Fatalf("unexpected flush counts: sent=%d sentCount=%d buffered=%d received=%d",
			sent, shipper.SentCount(), shipper.BufferedCount(), receivedEvents.Load())
	}
	if !authValid.Load() || !sigValid.Load() {
		t.Fatalf("expected valid Bearer token and HMAC signature on audit POST (auth=%v sig=%v)", authValid.Load(), sigValid.Load())
	}
	// Ring buffer still preserves recent 50 events for GET /audit/recent!
	if got := len(shipper.Recent(10)); got != 10 {
		t.Fatalf("expected Recent(10) to return 10 events, got %d", got)
	}
}
