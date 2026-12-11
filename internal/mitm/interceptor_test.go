package mitm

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
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"golang.org/x/net/http2"
)

type testPolicyRule struct {
	policy constants.Policy
}

func (r testPolicyRule) Match(string) bool           { return true }
func (r testPolicyRule) Value() string               { return "" }
func (r testPolicyRule) GetPolicy() constants.Policy { return r.policy }
func (r testPolicyRule) Type() constants.RuleType    { return constants.RuleBuiltIn }
func (r testPolicyRule) Valid() bool                 { return true }
func (r testPolicyRule) IsUserRule() bool            { return false }

// newOriginTLSServer creates an HTTPS (H2 + H1) test origin server whose cert is
// valid for dnsName, returning the server and its root CA cert pool.
func newOriginTLSServer(t *testing.T, dnsName string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Origin Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		}},
		NextProtos: []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return srv, pool
}

func newTestEngine(t *testing.T, rules []string) *Engine {
	t.Helper()
	eng := NewEngine(t.TempDir())
	if err := eng.CertManager.EnsureCA(); err != nil {
		t.Fatalf("EnsureCA failed: %v", err)
	}
	eng.skipTrustCheck = true
	eng.UpdateConfig(Config{
		Enabled:            true,
		Scope:              "targeted",
		AutoSplice:         true,
		ProtectRejectRules: true,
		RedactUrlQuery:     true,
	})

	re, err := rule_engine.New("custom_rules", rules)
	if err != nil {
		t.Fatalf("rule_engine.New failed: %v", err)
	}
	targets, protected, unanchored := re.ExtractMITMTargets()
	eng.SetTargets(targets, protected, unanchored)
	eng.SetCallbacks(nil, re.MatchURL, func(p constants.Policy) string { return string(p) })
	return eng
}

func TestMITM_H2MultiPolicyRoutingAndGRPCTrailers(t *testing.T) {
	const host = "video.example.test"

	directOrigin, directPool := newOriginTLSServer(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Routed-Via", "DIRECT")
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			if !strings.EqualFold(r.Header.Get("TE"), "trailers") {
				http.Error(w, "missing TE: trailers", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("grpc-ok"))
			w.Header().Set("Grpc-Status", "0")
			return
		}
		_, _ = w.Write([]byte("direct:" + r.URL.Path))
	}))

	proxyOrigin, proxyPool := newOriginTLSServer(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Routed-Via", "PROXY")
		_, _ = w.Write([]byte("proxy:" + r.URL.Path))
	}))

	// Combined RootCAs trusting both mock origins.
	combinedRoots := x509.NewCertPool()
	combinedRoots.AddCert(directOrigin.Certificate())
	combinedRoots.AddCert(proxyOrigin.Certificate())
	_ = directPool
	_ = proxyPool

	// Trust both origin CAs via server cert chains.
	originPools := []*x509.CertPool{}
	for _, s := range []*httptest.Server{directOrigin, proxyOrigin} {
		for _, der := range s.TLS.Certificates[0].Certificate {
			if c, err := x509.ParseCertificate(der); err == nil {
				combinedRoots.AddCert(c)
			}
		}
	}
	_ = originPools

	eng := newTestEngine(t, []string{
		"URL-PREFIX,https://video.example.test/shorts/,REJECT",
		"URL-PREFIX,https://video.example.test/direct/,DIRECT",
		"URL-PREFIX,https://video.example.test/grpc.,DIRECT",
	})
	eng.SetRootCAsFunc(func() *x509.CertPool { return combinedRoots })

	re, _ := rule_engine.New("custom_rules", []string{
		"URL-PREFIX,https://video.example.test/shorts/,REJECT",
		"URL-PREFIX,https://video.example.test/direct/,DIRECT",
		"URL-PREFIX,https://video.example.test/grpc.,DIRECT",
	})
	eng.SetCallbacks(
		func(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error) {
			addr := proxyOrigin.Listener.Addr().String()
			if policy == constants.PolicyDirect {
				addr = directOrigin.Listener.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		re.MatchURL,
		func(p constants.Policy) string { return string(p) },
	)

	// Targeted mode check: video.example.test is targeted; other.example.test is NOT.
	if !eng.ShouldInterceptHost(host, "443", constants.PolicyProxy) {
		t.Fatalf("expected %s to be intercepted in targeted mode", host)
	}
	if eng.ShouldInterceptHost("other.example.test", "443", constants.PolicyProxy) {
		t.Fatalf("expected unrelated host NOT to be intercepted in targeted mode")
	}
	if !eng.ShouldBlockQuicForHost(host) || eng.ShouldBlockQuicForHost("other.example.test") {
		t.Fatalf("unexpected QUIC block scope")
	}

	// Wire a real TCP pair between an HTTP/2 client trusting Lux's MITM CA and Engine.HandleConn.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		meta := &C.Metadata{
			NetWork:     C.TCP,
			Host:        host,
			DstPort:     443,
			ProcessPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		}
		_, handled := eng.HandleConn(context.Background(), c, meta, testPolicyRule{policy: constants.PolicyProxy})
		if !handled {
			t.Errorf("expected MITM HandleConn to handle %s", host)
		}
	}()

	mitmRoots := x509.NewCertPool()
	mitmRoots.AddCert(eng.CertManager.CACertificate())

	h2Transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			tc := tls.Client(raw, &tls.Config{
				ServerName: host,
				RootCAs:    mitmRoots,
				NextProtos: []string{"h2"},
			})
			if err := tc.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return tc, nil
		},
	}
	defer h2Transport.CloseIdleConnections()
	client := &http.Client{Transport: h2Transport}

	// 1. /shorts/abc -> REJECT (Lux HTML 403 block page)
	resp, err := client.Get("https://" + host + "/shorts/abc?token=secret")
	if err != nil {
		t.Fatalf("shorts GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Lux-Blocked") != "1" {
		t.Fatalf("expected Lux 403 block page, got status=%d headers=%v", resp.StatusCode, resp.Header)
	}
	if !strings.Contains(string(body), "URL-PREFIX") || strings.Contains(string(body), "secret") {
		t.Fatalf("expected rule name and redacted query in block page, got: %s", string(body))
	}

	// 2. /direct/item -> routed to DIRECT origin over the SAME H2 connection!
	resp, err = client.Get("https://" + host + "/direct/item")
	if err != nil {
		t.Fatalf("direct GET failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("X-Routed-Via") != "DIRECT" || string(body) != "direct:/direct/item" {
		t.Fatalf("expected DIRECT routing, got hdr=%s body=%q", resp.Header.Get("X-Routed-Via"), string(body))
	}

	// 3. /watch -> fallback to PROXY origin over the SAME H2 connection!
	resp, err = client.Get("https://" + host + "/watch?v=1")
	if err != nil {
		t.Fatalf("watch GET failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("X-Routed-Via") != "PROXY" || string(body) != "proxy:/watch" {
		t.Fatalf("expected PROXY fallback routing, got hdr=%s body=%q", resp.Header.Get("X-Routed-Via"), string(body))
	}

	// 4. gRPC request -> preserves TE: trailers and forwards Grpc-Status trailer!
	grpcReq, _ := http.NewRequest(http.MethodPost, "https://"+host+"/grpc.Svc/Call", strings.NewReader("hello"))
	grpcReq.Header.Set("Content-Type", "application/grpc")
	grpcReq.Header.Set("TE", "trailers")
	resp, err = client.Do(grpcReq)
	if err != nil {
		t.Fatalf("gRPC request failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "grpc-ok" {
		t.Fatalf("unexpected gRPC response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
		t.Fatalf("expected Grpc-Status=0 trailer, got %q (all trailers=%v)", got, resp.Trailer)
	}

	h2Transport.CloseIdleConnections()
	wg.Wait()
}

func TestMITM_WebSocketUpgradeAndFrameHook(t *testing.T) {
	const host = "ws.example.test"

	// Raw TLS WebSocket echo server.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "WS Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)

	wsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wsLn.Close()

	go func() {
		for {
			c, err := wsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n")
				// Read one client masked text frame and echo it unmasked back.
				var hdr [2]byte
				if _, err := io.ReadFull(br, hdr[:]); err != nil {
					return
				}
				pLen := int(hdr[1] & 0x7F)
				var mask [4]byte
				if (hdr[1] & 0x80) != 0 {
					_, _ = io.ReadFull(br, mask[:])
				}
				payload := make([]byte, pLen)
				_, _ = io.ReadFull(br, payload)
				if (hdr[1] & 0x80) != 0 {
					for i := range payload {
						payload[i] ^= mask[i%4]
					}
				}
				_ = SendWSTextFrame(conn, append([]byte("echo:"), payload...))
			}(c)
		}
	}()

	originPool := x509.NewCertPool()
	originPool.AddCert(caCert)

	rules := []string{
		"URL-PREFIX,https://ws.example.test/blocked,REJECT",
		"URL-PREFIX,https://ws.example.test/chat,DIRECT",
	}
	eng := newTestEngine(t, rules)
	eng.SetRootCAsFunc(func() *x509.CertPool { return originPool })
	re, _ := rule_engine.New("bypass_cn", rules)
	eng.SetCallbacks(
		func(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", wsLn.Addr().String())
		},
		re.MatchURL,
		func(p constants.Policy) string { return string(p) },
	)
	eng.SetWSFrameHook(func(url, h, dir string, payload []byte) WSFrameVerdict {
		if dir == "client" && strings.Contains(string(payload), "secret") {
			return WSFrameVerdict{RewrittenPayload: []byte("redacted")}
		}
		return WSFrameVerdict{}
	})

	mitmLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mitmLn.Close()

	go func() {
		for {
			c, err := mitmLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				meta := &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443}
				eng.HandleConn(context.Background(), conn, meta, testPolicyRule{policy: constants.PolicyDirect})
			}(c)
		}
	}()

	mitmRoots := x509.NewCertPool()
	mitmRoots.AddCert(eng.CertManager.CACertificate())

	// Case A: wss://ws.example.test/chat -> 101 + rewritten text frame echoed back!
	tc, err := tls.Dial("tcp", mitmLn.Addr().String(), &tls.Config{
		ServerName: host,
		RootCAs:    mitmRoots,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("TLS dial failed: %v", err)
	}
	defer tc.Close()

	_, _ = io.WriteString(tc, "GET /chat HTTP/1.1\r\nHost: "+host+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got resp=%v err=%v", resp, err)
	}
	if err := SendWSClientMaskedTextFrame(tc, []byte("my secret msg")); err != nil {
		t.Fatalf("SendWSClientMaskedTextFrame failed: %v", err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read echoed WS header failed: %v", err)
	}
	echoLen := int(hdr[1] & 0x7F)
	echoPayload := make([]byte, echoLen)
	if _, err := io.ReadFull(br, echoPayload); err != nil {
		t.Fatalf("read echoed WS payload failed: %v", err)
	}
	if string(echoPayload) != "echo:redacted" {
		t.Fatalf("expected rewritten echo 'echo:redacted', got %q", string(echoPayload))
	}

	// Case B: wss://ws.example.test/blocked -> 403 Forbidden (URL-PREFIX REJECT)
	tc2, err := tls.Dial("tcp", mitmLn.Addr().String(), &tls.Config{
		ServerName: host,
		RootCAs:    mitmRoots,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("TLS dial 2 failed: %v", err)
	}
	defer tc2.Close()
	_, _ = io.WriteString(tc2, "GET /blocked HTTP/1.1\r\nHost: "+host+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	resp2, err := http.ReadResponse(bufio.NewReader(tc2), nil)
	if err != nil || resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked WS URL, got resp=%v err=%v", resp2, err)
	}
	resp2.Body.Close()
}

func TestMITM_ProcessScopedAutoSpliceAndNonWebALPN(t *testing.T) {
	eng := newTestEngine(t, []string{
		"URL-PREFIX,https://pinned.example.test/api,DIRECT",
		"URL-PREFIX,https://blocked.example.test/bad,REJECT",
	})
	// Bypass mTLS probe by returning error from dialPolicy (safe fallback).
	eng.SetCallbacks(
		func(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error) {
			return nil, io.EOF
		},
		nil,
		nil,
	)

	// 1. Non-web ALPN ("anydesk/9.7") -> spliced raw with verbatim ClientHello preserved!
	cClient, cServer := net.Pipe()
	var nonWebResult struct {
		passthrough net.Conn
		handled     bool
		done        chan struct{}
	}
	nonWebResult.done = make(chan struct{})
	go func() {
		defer close(nonWebResult.done)
		meta := &C.Metadata{NetWork: C.TCP, Host: "pinned.example.test", DstPort: 443}
		nonWebResult.passthrough, nonWebResult.handled = eng.HandleConn(context.Background(), cServer, meta, testPolicyRule{policy: constants.PolicyDirect})
	}()

	go func() {
		tc := tls.Client(cClient, &tls.Config{
			ServerName:         "pinned.example.test",
			InsecureSkipVerify: true,
			NextProtos:         []string{"anydesk/9.7"},
		})
		_ = tc.Handshake()
		_ = cClient.Close()
	}()

	<-nonWebResult.done
	if nonWebResult.handled || nonWebResult.passthrough == nil {
		t.Fatalf("expected non-web ALPN to return passthrough replayConn with handled=false")
	}
	replayed := CapturedBytes(nonWebResult.passthrough)
	if !LooksLikeTLSClientHello(replayed) {
		t.Fatalf("expected verbatim TLS ClientHello in replayConn, got %d bytes", len(replayed))
	}
	_ = cServer.Close()

	// 2. Cert-pinned app ("Slack") rejects MITM cert twice -> auto-splices ONLY Slack, not Chrome!
	emptyPool := x509.NewCertPool()
	runUntrustedClient := func(host, proc string) (handled bool) {
		cl, sv := net.Pipe()
		done := make(chan bool, 1)
		go func() {
			meta := &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443, ProcessPath: proc}
			_, h := eng.HandleConn(context.Background(), sv, meta, testPolicyRule{policy: constants.PolicyDirect})
			_ = sv.Close()
			done <- h
		}()
		tc := tls.Client(cl, &tls.Config{
			ServerName: host,
			RootCAs:    emptyPool, // deliberately untrusted -> client sends bad_certificate/unknown_ca alert
		})
		_ = tc.Handshake()
		_ = cl.Close()
		return <-done
	}

	// Fails 1 & 2 for Slack on pinned.example.test -> handled=true (cert rejection), activates auto-splice.
	if !runUntrustedClient("pinned.example.test", "/Applications/Slack.app/Contents/MacOS/Slack") {
		t.Fatalf("expected attempt 1 to be handled by MITM")
	}
	if !runUntrustedClient("pinned.example.test", "/Applications/Slack.app/Contents/MacOS/Slack") {
		t.Fatalf("expected attempt 2 to be handled by MITM and trigger auto-splice")
	}

	// Attempt 3 for Slack MUST return handled=false (pre-peek auto-splice!).
	cl3, sv3 := net.Pipe()
	_ = cl3.Close()
	_, handled3 := eng.HandleConn(context.Background(), sv3, &C.Metadata{
		NetWork: C.TCP, Host: "pinned.example.test", DstPort: 443,
		ProcessPath: "/Applications/Slack.app/Contents/MacOS/Slack",
	}, testPolicyRule{policy: constants.PolicyDirect})
	_ = sv3.Close()
	if handled3 {
		t.Fatalf("expected 3rd connection from Slack to auto-splice (handled=false)")
	}

	// Chrome on the SAME host must NOT be auto-spliced!
	if hit, _, _, _ := eng.AutoSplice.ShouldAutoSplice("Google Chrome", "127.0.0.1", "pinned.example.test", ""); hit {
		t.Fatalf("expected Chrome NOT to be auto-spliced by Slack's pinning failures")
	}

	// Protected REJECT host MUST NEVER auto-splice even after 3 rejections!
	for i := 0; i < 3; i++ {
		_ = runUntrustedClient("blocked.example.test", "/Applications/Slack.app/Contents/MacOS/Slack")
	}
	if hit, _, _, _ := eng.AutoSplice.ShouldAutoSplice("Slack", "127.0.0.1", "blocked.example.test", ""); hit {
		t.Fatalf("protected REJECT host must NEVER be auto-spliced")
	}

	// Verify query redaction & upstream proxy 403 detection helpers.
	if got := FormatURLForLog("https://example.com/path?token=supersecret&x=1#frag", true); got != "https://example.com/path?…" {
		t.Fatalf("unexpected redacted URL: %q", got)
	}
	if got := FormatURLForLog("https://example.com/path?token=1", false); got != "https://example.com/path?token=1" {
		t.Fatalf("unexpected unredacted URL: %q", got)
	}
	squidResp := &http.Response{
		StatusCode: http.StatusForbidden,
		Status:     "403 Forbidden",
		Header:     http.Header{"X-Squid-Error": {"ERR_ACCESS_DENIED 0"}},
	}
	if denied, hint := IsUpstreamHTTPProxyDenial(squidResp); !denied || hint != "ERR_ACCESS_DENIED 0" {
		t.Fatalf("expected Squid 403 detection, got (%v, %q)", denied, hint)
	}
	_ = bytes.NewReader
	_ = binary.BigEndian
}

func TestHandleConnTargetedScopeSkipsUntargeted(t *testing.T) {
	eng := newTestEngine(t, []string{
		"URL-PREFIX,https://targeted.example.test/api,DIRECT",
	})
	dialCalled := false
	eng.SetCallbacks(
		func(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error) {
			dialCalled = true
			return nil, io.EOF
		},
		nil,
		nil,
	)

	cl, sv := net.Pipe()
	defer cl.Close()
	defer sv.Close()

	meta := &C.Metadata{
		NetWork: C.TCP,
		Host:    "planos-saude-grupo.duckdns.org",
		DstPort: 443,
	}
	passthrough, handled := eng.HandleConn(context.Background(), sv, meta, testPolicyRule{policy: constants.PolicyDirect})
	if handled || passthrough != nil {
		t.Fatalf("expected untargeted host in targeted scope to return (nil, false), got (%v, %v)", passthrough, handled)
	}
	if dialCalled {
		t.Fatalf("expected dialPolicy NOT to be called for untargeted host")
	}
}

func TestHandleConnUpstreamTLSFailureFallsBackToRawSplice(t *testing.T) {
	const host = "dnat-fail.example.test"
	eng := NewEngine(t.TempDir())
	if err := eng.CertManager.EnsureCA(); err != nil {
		t.Fatalf("EnsureCA failed: %v", err)
	}
	eng.skipTrustCheck = true
	eng.UpdateConfig(Config{
		Enabled:            true,
		Scope:              "broad",
		AutoSplice:         true,
		ProtectRejectRules: true,
		RedactUrlQuery:     true,
	})
	eng.SetCallbacks(
		func(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error) {
			upClient, upServer := net.Pipe()
			go func() {
				// Simulate a broken/reset upstream TLS handshake (e.g. DNAT asymmetric path).
				_, _ = upServer.Write([]byte("NOT-TLS-GARBAGE\r\n"))
				_ = upServer.Close()
			}()
			return upClient, nil
		},
		nil,
		nil,
	)

	cClient, cServer := net.Pipe()
	defer cClient.Close()
	defer cServer.Close()

	type res struct {
		passthrough net.Conn
		handled     bool
	}
	resCh := make(chan res, 1)
	go func() {
		meta := &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 443}
		p, h := eng.HandleConn(context.Background(), cServer, meta, testPolicyRule{policy: constants.PolicyDirect})
		resCh <- res{passthrough: p, handled: h}
	}()

	go func() {
		tc := tls.Client(cClient, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		})
		_ = tc.Handshake()
	}()

	got := <-resCh
	if got.handled || got.passthrough == nil {
		t.Fatalf("expected upstream TLS failure to fall back to raw splice (passthrough != nil, handled == false), got (%v, %v)", got.passthrough, got.handled)
	}
	if !LooksLikeTLSClientHello(CapturedBytes(got.passthrough)) {
		t.Fatalf("expected captured ClientHello in passthrough conn, got %d bytes", len(CapturedBytes(got.passthrough)))
	}
	if _, ok := eng.Bypass.LookupMTLS(host); ok {
		t.Fatalf("expected transient upstream TLS failure NOT to cache mTLS bypass")
	}
}
