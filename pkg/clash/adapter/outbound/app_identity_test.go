package outbound

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"testing"

	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
)

func TestAppIdentityHeadersSentOnConnectByDefault(t *testing.T) {
	// Ensure clean global state after test.
	defer SetAppIdentityConfig(true, "")
	SetAppIdentityConfig(true, "top-secret-key")

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	reqCh := make(chan *http.Request, 1)
	go func() {
		defer serverConn.Close()
		req, err := http.ReadRequest(bufio.NewReader(serverConn))
		if err != nil {
			reqCh <- nil
			return
		}
		reqCh <- req
		_, _ = serverConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	}()

	proxy := NewHttp(HttpOption{
		Name:   "corp-proxy",
		Server: "127.0.0.1",
		Port:   8080,
	})
	meta := &C.Metadata{
		Host:        "api.example.com",
		DstPort:     443,
		ProcessPath: "/usr/bin/curl",
	}

	if err := proxy.shakeHand(meta, clientConn); err != nil {
		t.Fatalf("shakeHand failed: %v", err)
	}

	req := <-reqCh
	if req == nil {
		t.Fatalf("server did not receive CONNECT request")
	}
	if req.Method != http.MethodConnect {
		t.Fatalf("expected CONNECT, got %s", req.Method)
	}
	if got := req.Header.Get("X-Lux-App"); got != "curl" {
		t.Fatalf("expected X-Lux-App=curl, got %q", got)
	}
	if got := req.Header.Get("X-Lux-App-Id"); got != "curl" {
		t.Fatalf("expected X-Lux-App-Id=curl, got %q", got)
	}
	device := req.Header.Get("X-Lux-Device")
	ts := req.Header.Get("X-Lux-App-Ts")
	sig := req.Header.Get("X-Lux-App-Sig")
	if ts == "" || sig == "" {
		t.Fatalf("expected HMAC timestamp and signature headers when secret is configured")
	}

	// Independently verify HMAC-SHA256 signature.
	signer := req.Header.Get("X-Lux-App-Signer")
	mac := hmac.New(sha256.New, []byte("top-secret-key"))
	mac.Write([]byte(ts + "|curl|curl|" + signer + "|" + device + "|api.example.com:443"))
	wantSig := hex.EncodeToString(mac.Sum(nil))
	if sig != wantSig {
		t.Fatalf("HMAC mismatch: got %s want %s", sig, wantSig)
	}
}

func TestAppIdentityHeadersOptOutAndSanitization(t *testing.T) {
	defer SetAppIdentityConfig(true, "")
	SetAppIdentityConfig(false, "secret")

	hdr := make(http.Header)
	applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/usr/bin/curl"}, "example.com:443", nil, "")
	if len(hdr) != 0 {
		t.Fatalf("expected no headers when globally disabled, got %v", hdr)
	}

	// Per-proxy explicit opt-in overrides global disable, and CR/LF is stripped.
	yes := true
	applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/tmp/bad\r\nX-Injected: 1"}, "example.com:443", &yes, "")
	if v := hdr.Get("X-Lux-App"); strings.ContainsAny(v, "\r\n") {
		t.Fatalf("expected CR/LF stripped from X-Lux-App, got %q", v)
	}
	if hdr.Get("X-Injected") != "" {
		t.Fatalf("header injection succeeded")
	}
}
