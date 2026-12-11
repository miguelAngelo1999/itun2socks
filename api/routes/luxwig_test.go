package routes

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/luxwig"
	"github.com/igoogolx/itun2socks/internal/mitm"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"golang.org/x/net/http2"
)

func swapDefaultLuxWigEngine(t *testing.T) *luxwig.Engine {
	t.Helper()
	t.Setenv(luxwig.EnvEnableKey, "")
	orig := luxwig.DefaultEngine
	eng := luxwig.NewEngine(t.TempDir())
	luxwig.DefaultEngine = eng
	t.Cleanup(func() {
		eng.Close()
		luxwig.DefaultEngine = orig
	})
	return eng
}

func TestLuxWig_HTTPControlAPI(t *testing.T) {
	eng := swapDefaultLuxWigEngine(t)
	router := luxwigRouter()

	// 1. GET /status -> disabled by default.
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status failed: %d %s", rec.Code, rec.Body.String())
	}
	var st luxwig.StatusSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.Enabled || st.Locked || st.TenantRuleCount != 0 || st.DLPRuleCount != 0 {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// 2. POST /config with invalid regex -> 400 Bad Request.
	badBody := `{"enabled":true,"dlpRules":[{"id":"bad","patterns":["[unclosed"],"action":"block","enabled":true}]}`
	req = httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(badBody))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid regex, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Audit collector + policy server fixtures.
	const hmacSecret = "route-test-hmac"
	const bearerToken = "route-test-bearer"
	var auditRecv atomic.Int64
	auditSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bearerToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var payload struct {
			Events []luxwig.AuditEvent `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		auditRecv.Add(int64(len(payload.Events)))
		w.WriteHeader(http.StatusOK)
	}))
	defer auditSrv.Close()

	bundle := luxwig.PolicyBundle{
		Version:     "v1",
		TenantRules: []luxwig.HeaderRule{luxwig.GoogleWorkspacePreset("corp.example.com")},
		DLPRules: []luxwig.DLPRule{{
			ID:         "dlp-secret",
			Directions: []string{"request"},
			Patterns:   []string{`TOPSECRET`},
			Action:     "block",
			Enabled:    true,
		}},
	}
	rawBundle, _ := json.Marshal(bundle)
	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("X-LuxWig-Sig", luxwig.SignPolicyPayload(rawBundle, hmacSecret))
		_, _ = w.Write(rawBundle)
	}))
	defer policySrv.Close()

	// 4. POST /config enables LuxWig, sets policy sync + audit collector secrets.
	cfgPayload := map[string]any{
		"enabled": true,
		"policySync": map[string]any{
			"url":              policySrv.URL,
			"hmacSecret":       hmacSecret,
			"requireSignature": true,
		},
		"audit": map[string]any{
			"auditUrl":    auditSrv.URL,
			"bearerToken": bearerToken,
			"hmacSecret":  hmacSecret,
		},
	}
	cfgBytes, _ := json.Marshal(cfgPayload)
	req = httptest.NewRequest(http.MethodPost, "/config", bytes.NewReader(cfgBytes))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /config failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. GET /config redacts raw secrets while exposing has* flags.
	req = httptest.NewRequest(http.MethodGet, "/config", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /config failed: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), hmacSecret) || strings.Contains(rec.Body.String(), bearerToken) {
		t.Fatalf("GET /config must not leak raw secrets: %s", rec.Body.String())
	}
	var pubCfg luxwig.PublicConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &pubCfg); err != nil {
		t.Fatalf("unmarshal public config: %v", err)
	}
	if !pubCfg.Enabled || !pubCfg.PolicySync.HasHMACSecret || !pubCfg.Audit.HasBearerToken {
		t.Fatalf("unexpected public config: %+v", pubCfg)
	}

	// 6. POST /policy/sync pulls signed bundle.
	req = httptest.NewRequest(http.MethodPost, "/policy/sync", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /policy/sync failed: %d %s", rec.Code, rec.Body.String())
	}
	if eng.Status().TenantRuleCount != 1 || eng.Status().DLPRuleCount != 1 {
		t.Fatalf("expected synced rules applied, got %+v", eng.Status())
	}

	// 7. POST /lock engages tamper lock with PIN.
	req = httptest.NewRequest(http.MethodPost, "/lock", strings.NewReader(`{"pin":"998877"}`))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /lock failed: %d %s", rec.Code, rec.Body.String())
	}
	if !eng.IsLocked() {
		t.Fatalf("expected engine locked after POST /lock")
	}

	// 8. POST /config disabling while locked without PIN -> 403 Forbidden!
	req = httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(`{"enabled":false}`))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when disabling while locked without PIN, got %d %s", rec.Code, rec.Body.String())
	}

	// 9. POST /config with valid X-LuxWig-Pin header -> 200 OK!
	req = httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(`{"tenantRules":[]}`))
	req.Header.Set("X-LuxWig-Pin", "998877")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid X-LuxWig-Pin, got %d %s", rec.Code, rec.Body.String())
	}

	// 10. POST /unlock with wrong PIN -> 403; with right PIN -> 200!
	req = httptest.NewRequest(http.MethodPost, "/unlock", strings.NewReader(`{"pin":"wrong"}`))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong unlock PIN, got %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/unlock", strings.NewReader(`{"pin":"998877"}`))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || eng.IsLocked() {
		t.Fatalf("expected unlock success, code=%d locked=%v", rec.Code, eng.IsLocked())
	}

	// 11. GET /audit/recent and POST /audit/flush.
	eng.RecordAudit(luxwig.AuditEvent{Kind: "dlp_block", Host: "paste.example.com", RuleID: "dlp-secret"})
	req = httptest.NewRequest(http.MethodGet, "/audit/recent?limit=5", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "dlp-secret") {
		t.Fatalf("GET /audit/recent unexpected: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/audit/flush", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /audit/flush failed: %d %s", rec.Code, rec.Body.String())
	}
	if auditRecv.Load() == 0 || eng.Status().AuditBuffered != 0 || eng.Status().AuditSent == 0 {
		t.Fatalf("expected audit events flushed to collector, recv=%d status=%+v", auditRecv.Load(), eng.Status())
	}
}

type routeTestRule struct{ policy constants.Policy }

func (r routeTestRule) Match(string) bool           { return true }
func (r routeTestRule) Value() string               { return "" }
func (r routeTestRule) GetPolicy() constants.Policy { return r.policy }
func (r routeTestRule) Type() constants.RuleType    { return constants.RuleBuiltIn }
func (r routeTestRule) Valid() bool                 { return true }
func (r routeTestRule) IsUserRule() bool            { return false }

func newLuxWigTestTLSOrigin(t *testing.T, dnsNames []string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LuxWig Origin CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: dnsNames[0]}, DNSNames: dnsNames,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)

	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return srv, pool
}

func TestLuxWig_MITMEndToEndH1H2AndWebSocket(t *testing.T) {
	lw := swapDefaultLuxWigEngine(t)

	// Setup isolated MITM engine trusting our mock origin.
	origin, originRoots := newLuxWigTestTLSOrigin(t, []string{"mail.google.com", "dl.example.test"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/download" {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="payload.exe"`)
			_, _ = w.Write([]byte("MZ-binary"))
			return
		}
		if r.URL.Path == "/echo" {
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Seen-Tenant", r.Header.Get("X-GoogApps-Allowed-Domains"))
			_, _ = w.Write(b)
			return
		}
		w.Header().Set("X-Seen-Tenant", r.Header.Get("X-GoogApps-Allowed-Domains"))
		_, _ = w.Write([]byte("ok"))
	}))

	mitmEng := mitm.NewEngine(t.TempDir())
	if err := mitmEng.CertManager.EnsureCA(); err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	mitmEng.SetCATrusted(true)
	mitmEng.UpdateConfig(mitm.Config{Enabled: true, Scope: "targeted", AutoSplice: true})
	mitmEng.SetRootCAsFunc(func() *x509.CertPool { return originRoots })
	re, _ := rule_engine.New("custom_rules", nil)
	mitmEng.SetCallbacks(
		func(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
		},
		re.MatchURL,
		func(p constants.Policy) string { return string(p) },
	)

	// When LuxWig is DISABLED, mail.google.com is NOT intercepted in targeted mode!
	if mitmEng.ShouldInterceptHost("mail.google.com", "443", constants.PolicyDirect) {
		t.Fatalf("expected mail.google.com NOT to be intercepted when LuxWig is disabled")
	}

	// Enable LuxWig with Google Workspace preset + DLP block/redact rules!
	enabled := true
	tenants := []luxwig.HeaderRule{luxwig.GoogleWorkspacePreset("acme.corp")}
	dlps := []luxwig.DLPRule{
		{
			ID:           "h2-redact",
			Directions:   []string{"request"},
			HostSuffixes: []string{"mail.google.com"},
			Patterns:     []string{`APIKEY-\d{4}`},
			Action:       "redact",
			Enabled:      true,
		},
		{
			ID:           "h2-block",
			Directions:   []string{"request"},
			HostSuffixes: []string{"mail.google.com"},
			Patterns:     []string{`FORBIDDEN_UPLOAD`},
			Action:       "block",
			Message:      "Upload blocked by LuxWig",
			Enabled:      true,
		},
		{
			ID:                "h1-dl-block",
			Directions:        []string{"response"},
			HostSuffixes:      []string{"dl.example.test"},
			BlockedExtensions: []string{".exe"},
			Action:            "block",
			Message:           "EXE download blocked",
			Enabled:           true,
		},
		{
			ID:           "ws-redact",
			Directions:   []string{"ws_client"},
			HostSuffixes: []string{"ws.example.test"},
			Patterns:     []string{`SECRET_WORD`},
			Action:       "redact",
			Enabled:      true,
		},
	}
	if _, err := lw.UpdateConfig(luxwig.ConfigUpdate{
		Enabled:     &enabled,
		TenantRules: &tenants,
		DLPRules:    &dlps,
	}, ""); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	// Now mail.google.com IS intercepted in targeted mode!
	if !mitmEng.ShouldInterceptHost("mail.google.com", "443", constants.PolicyDirect) {
		t.Fatalf("expected mail.google.com to be intercepted when LuxWig is enabled")
	}

	// Start MITM listener for H2 + H1 tests.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	acceptOnce := func(host string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			meta := &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443, ProcessPath: "/usr/bin/curl"}
			mitmEng.HandleConn(context.Background(), c, meta, routeTestRule{policy: constants.PolicyDirect})
		}()
	}

	mitmRoots := x509.NewCertPool()
	mitmRoots.AddCert(mitmEng.CertManager.CACertificate())

	// --- H2 Test: tenant header injection + request redaction + request DLP block ---
	acceptOnce("mail.google.com")
	h2Tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			tc := tls.Client(raw, &tls.Config{ServerName: "mail.google.com", RootCAs: mitmRoots, NextProtos: []string{"h2"}})
			if err := tc.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return tc, nil
		},
	}
	defer h2Tr.CloseIdleConnections()
	h2Client := &http.Client{Transport: h2Tr}

	// 1. H2 POST with APIKEY-9999 -> tenant header injected + secret redacted!
	resp, err := h2Client.Post("https://mail.google.com/echo", "text/plain", strings.NewReader("my APIKEY-9999 here"))
	if err != nil {
		t.Fatalf("H2 POST redact failed: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("X-Seen-Tenant") != "acme.corp" {
		t.Fatalf("expected X-GoogApps-Allowed-Domains=acme.corp on H2 upstream, got %q", resp.Header.Get("X-Seen-Tenant"))
	}
	if string(b) != "my [REDACTED] here" {
		t.Fatalf("expected redacted body over H2, got %q", string(b))
	}

	// 2. H2 POST with FORBIDDEN_UPLOAD -> 403 block page!
	resp, err = h2Client.Post("https://mail.google.com/echo", "text/plain", strings.NewReader("FORBIDDEN_UPLOAD"))
	if err != nil {
		t.Fatalf("H2 POST block failed: %v", err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "Upload blocked by LuxWig") {
		t.Fatalf("expected 403 LuxWig block over H2, got %d %s", resp.StatusCode, string(b))
	}
	h2Tr.CloseIdleConnections()

	// --- H1 Test: response .exe download blocked with 403 ---
	acceptOnce("dl.example.test")
	h1Conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName: "dl.example.test",
		RootCAs:    mitmRoots,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("H1 TLS dial failed: %v", err)
	}
	_, _ = io.WriteString(h1Conn, "GET /download HTTP/1.1\r\nHost: dl.example.test\r\nConnection: close\r\n\r\n")
	h1Resp, err := http.ReadResponse(bufio.NewReader(h1Conn), nil)
	if err != nil {
		t.Fatalf("H1 ReadResponse failed: %v", err)
	}
	h1Body, _ := io.ReadAll(h1Resp.Body)
	h1Resp.Body.Close()
	h1Conn.Close()
	if h1Resp.StatusCode != http.StatusForbidden || !strings.Contains(string(h1Body), "EXE download blocked") {
		t.Fatalf("expected 403 EXE download block over H1, got %d %s", h1Resp.StatusCode, string(h1Body))
	}
	wg.Wait()

	// --- WebSocket Test: LuxWig WS frame redaction through PipeWebSocketFrames ---
	var upstreamBuf bytes.Buffer
	var clientBackBuf bytes.Buffer
	clientFrame := mitm.BuildWSFrame(true, 0x01, []byte("send SECRET_WORD now"), &[4]byte{1, 2, 3, 4})
	err = mitm.PipeWebSocketFrames(
		&upstreamBuf,
		bytes.NewReader(clientFrame),
		&clientBackBuf,
		true,
		"wss://ws.example.test/chat",
		"ws.example.test",
		func(u, h, dir string, p []byte) mitm.WSFrameVerdict {
			v := lw.InspectWSFrame(u, h, dir, p, "/usr/bin/curl")
			return mitm.WSFrameVerdict{
				Block:            v.Block,
				Reason:           v.Reason,
				SyntheticReply:   v.SyntheticReply,
				RewrittenPayload: v.RewrittenPayload,
			}
		},
	)
	if err != nil && err != io.EOF {
		t.Fatalf("PipeWebSocketFrames error: %v", err)
	}
	// Decode the masked frame forwarded to upstream.
	raw := upstreamBuf.Bytes()
	if len(raw) < 6 {
		t.Fatalf("expected forwarded WS frame, got %d bytes", len(raw))
	}
	pLen := int(raw[1] & 0x7F)
	mask := raw[2:6]
	decoded := make([]byte, pLen)
	for i := 0; i < pLen; i++ {
		decoded[i] = raw[6+i] ^ mask[i%4]
	}
	if string(decoded) != "send [REDACTED] now" {
		t.Fatalf("expected WS frame redacted to 'send [REDACTED] now', got %q", string(decoded))
	}
}

func TestLuxWig_DefaultEngineWSFrameHookToggle(t *testing.T) {
	t.Setenv(luxwig.EnvEnableKey, "")

	// Re-initialize the real DefaultEngine against a temp dir so init() listeners
	// wired to mitm.DefaultEngine are exercised directly.
	tmpDir := t.TempDir()
	if err := luxwig.DefaultEngine.InitFromDir(tmpDir); err != nil {
		t.Fatalf("InitFromDir: %v", err)
	}
	t.Cleanup(func() {
		_ = luxwig.DefaultEngine.SetEnabled(false)
	})

	if luxwig.DefaultEngine.IsEnabled() {
		t.Fatalf("expected luxwig.DefaultEngine disabled by default")
	}
	if mitm.DefaultEngine.HasWSFrameHook() {
		t.Fatalf("expected mitm.DefaultEngine WSFrameHook to be nil when LuxWig is disabled (zero-copy)")
	}

	if err := luxwig.DefaultEngine.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}
	if !mitm.DefaultEngine.HasWSFrameHook() {
		t.Fatalf("expected mitm.DefaultEngine WSFrameHook to be registered when LuxWig is enabled")
	}

	if err := luxwig.DefaultEngine.SetEnabled(false); err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}
	if mitm.DefaultEngine.HasWSFrameHook() {
		t.Fatalf("expected mitm.DefaultEngine WSFrameHook to return to nil when LuxWig is disabled")
	}
}
