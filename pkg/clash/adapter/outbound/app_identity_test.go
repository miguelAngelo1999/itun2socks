package outbound

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
)

var cleartextAppIdentityHeaders = []string{
	"X-Lux-App",
	"X-Lux-App-Id",
	"X-Lux-App-Signer",
	"X-Lux-Device",
	"X-Lux-App-Ts",
	"X-Lux-App-Sig",
}

// deriveProxyDeviceKey matches OpenSWG and squid-lux-helper's HKDF-SHA256 derivation.
func deriveProxyDeviceKey(t *testing.T, masterKey []byte, keyVer, deviceID string) []byte {
	t.Helper()
	salt := []byte("congregatio-lux-v1:" + keyVer)
	info := "device:" + strings.ToLower(strings.TrimSpace(deviceID))
	key, err := hkdf.Key(sha256.New, masterKey, salt, info, 32)
	if err != nil {
		t.Fatalf("hkdf.Key failed: %v", err)
	}
	return key
}

// verifyAndDecryptLuxToken implements the proxy-side X-Lux-Token v1 verifier.
func verifyAndDecryptLuxToken(t *testing.T, token string, masterKey []byte) (keyVer, deviceID string, nonce []byte, payload luxTokenPayload) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 5 {
		t.Fatalf("expected 5 dot-separated parts in X-Lux-Token, got %d: %q", len(parts), token)
	}
	if parts[0] != "v1" {
		t.Fatalf("expected version v1, got %q", parts[0])
	}
	keyVer = parts[1]
	deviceID = parts[2]
	if strings.Contains(parts[3], "=") || strings.Contains(parts[4], "=") {
		t.Fatalf("expected unpadded base64url segments, got nonce=%q ct=%q", parts[3], parts[4])
	}

	var err error
	nonce, err = base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	if len(nonce) != 12 {
		t.Fatalf("expected 12-byte nonce, got %d", len(nonce))
	}

	ct, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}

	derivedKey := deriveProxyDeviceKey(t, masterKey, keyVer, deviceID)
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}

	aad := []byte("v1|" + keyVer + "|" + deviceID)
	plain, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		t.Fatalf("AES-256-GCM open failed: %v", err)
	}
	// Sanity-check that wrong AAD is rejected.
	if _, err := aead.Open(nil, nonce, ct, []byte("v1|"+keyVer+"|wrong-device")); err == nil {
		t.Fatalf("expected GCM auth failure on mismatched AAD")
	}

	if err := json.Unmarshal(plain, &payload); err != nil {
		t.Fatalf("unmarshal decrypted payload %q: %v", string(plain), err)
	}
	return keyVer, deviceID, nonce, payload
}

func assertNoCleartextAppHeaders(t *testing.T, hdr http.Header) {
	t.Helper()
	for _, k := range cleartextAppIdentityHeaders {
		if got := hdr.Get(k); got != "" {
			t.Fatalf("cleartext header %s leaked alongside X-Lux-Token: %q", k, got)
		}
	}
}

func isolateNoDeviceIdentityFile(t *testing.T) {
	t.Helper()
	t.Setenv(deviceIdentityEnvVar, filepath.Join(t.TempDir(), "does-not-exist.json"))
	SetDeviceIdentityFile("")
	_ = SetDeviceIdentityKey("", "", nil)
	t.Cleanup(func() {
		SetDeviceIdentityFile("")
		_ = SetDeviceIdentityKey("", "", nil)
	})
}

func TestAppIdentityHeadersSentOnConnectByDefault(t *testing.T) {
	isolateNoDeviceIdentityFile(t)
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
	if req.Header.Get("X-Lux-Token") != "" {
		t.Fatalf("did not expect X-Lux-Token when no device identity file is loaded")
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
	isolateNoDeviceIdentityFile(t)
	defer SetAppIdentityConfig(true, "")
	SetAppIdentityConfig(false, "secret")

	hdr := make(http.Header)
	applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/usr/bin/curl"}, "example.com:443", "alice", nil, "")
	if len(hdr) != 0 {
		t.Fatalf("expected no headers when globally disabled, got %v", hdr)
	}

	// Per-proxy explicit opt-in overrides global disable, and CR/LF is stripped.
	yes := true
	applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/tmp/bad\r\nX-Injected: 1"}, "example.com:443", "alice", &yes, "")
	if v := hdr.Get("X-Lux-App"); strings.ContainsAny(v, "\r\n") {
		t.Fatalf("expected CR/LF stripped from X-Lux-App, got %q", v)
	}
	if hdr.Get("X-Injected") != "" {
		t.Fatalf("header injection succeeded")
	}
}

func TestLuxTokenV1_HKDFRoundTripAndNoCleartextLeak(t *testing.T) {
	isolateNoDeviceIdentityFile(t)
	defer SetAppIdentityConfig(true, "")
	// Even with a legacy HMAC secret configured, X-Lux-Token must suppress all cleartext headers.
	SetAppIdentityConfig(true, "legacy-shared-secret")

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(0xA0 + i)
	}
	const keyVer = "k1"
	const rawDeviceID = "Mac-Office-01"
	const wantDeviceID = "mac-office-01"

	deviceKey := deriveProxyDeviceKey(t, masterKey, keyVer, rawDeviceID)
	if err := SetDeviceIdentityKey(keyVer, rawDeviceID, deviceKey); err != nil {
		t.Fatalf("SetDeviceIdentityKey failed: %v", err)
	}

	fixedTime := time.Unix(1764345600, 0)
	prevNow := deviceIdentityNow
	deviceIdentityNow = func() time.Time { return fixedTime }
	defer func() { deviceIdentityNow = prevNow }()

	// 1. Direct round-trip on shakeHand (CONNECT with Basic auth user).
	t.Run("shakeHand CONNECT with Basic auth user", func(t *testing.T) {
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
			Name:     "openswg",
			Server:   "127.0.0.1",
			Port:     3128,
			UserName: "  alice  ",
			Password: "pw",
			Headers: map[string]string{
				// Pre-existing cleartext header must be stripped when emitting X-Lux-Token.
				"X-Lux-App": "spoofed",
			},
		})
		meta := &C.Metadata{
			Host:        "API.GitHub.COM",
			DstPort:     443,
			ProcessPath: "/usr/bin/curl",
		}
		if err := proxy.shakeHand(meta, clientConn); err != nil {
			t.Fatalf("shakeHand failed: %v", err)
		}

		req := <-reqCh
		if req == nil {
			t.Fatal("missing CONNECT request")
		}
		assertNoCleartextAppHeaders(t, req.Header)

		token := req.Header.Get("X-Lux-Token")
		if token == "" {
			t.Fatal("expected X-Lux-Token header")
		}
		gotVer, gotDev, _, payload := verifyAndDecryptLuxToken(t, token, masterKey)
		if gotVer != keyVer || gotDev != wantDeviceID {
			t.Fatalf("header segments got (%q, %q), want (%q, %q)", gotVer, gotDev, keyVer, wantDeviceID)
		}
		if payload.Ts != fixedTime.Unix() {
			t.Fatalf("ts = %d, want %d", payload.Ts, fixedTime.Unix())
		}
		if payload.App != "curl" || payload.AppID != "curl" {
			t.Fatalf("app/app_id = (%q, %q), want (curl, curl)", payload.App, payload.AppID)
		}
		if payload.Device != wantDeviceID {
			t.Fatalf("device = %q, want %q", payload.Device, wantDeviceID)
		}
		if payload.Target != "api.github.com:443" {
			t.Fatalf("target = %q, want %q", payload.Target, "api.github.com:443")
		}
		if payload.User != "alice" {
			t.Fatalf("user = %q, want %q", payload.User, "alice")
		}
	})

	// 2. connectVia (chained proxy CONNECT with h.viaUser).
	t.Run("connectVia CONNECT with viaUser", func(t *testing.T) {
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
			Name:        "inner-proxy",
			Server:      "Proxy.Corp.Local",
			Port:        8443,
			Via:         "127.0.0.1:3128",
			ViaUser:     " via-bob ",
			ViaPassword: "pw2",
		})
		meta := &C.Metadata{
			Host:        "example.org",
			DstPort:     443,
			ProcessPath: "/usr/bin/curl",
		}
		if err := proxy.connectVia(clientConn, meta); err != nil {
			t.Fatalf("connectVia failed: %v", err)
		}

		req := <-reqCh
		if req == nil {
			t.Fatal("missing CONNECT request")
		}
		assertNoCleartextAppHeaders(t, req.Header)
		_, _, _, payload := verifyAndDecryptLuxToken(t, req.Header.Get("X-Lux-Token"), masterKey)
		if payload.Target != "proxy.corp.local:8443" {
			t.Fatalf("target = %q, want %q", payload.Target, "proxy.corp.local:8443")
		}
		if payload.User != "via-bob" {
			t.Fatalf("user = %q, want %q", payload.User, "via-bob")
		}
	})

	// 3. IPv6 target normalization ([2001:DB8::1]:443 -> [2001:db8::1]:443).
	t.Run("IPv6 target normalization", func(t *testing.T) {
		hdr := make(http.Header)
		applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/usr/bin/curl"}, "[2001:DB8::1]:443", "alice", nil, "")
		assertNoCleartextAppHeaders(t, hdr)
		_, _, _, payload := verifyAndDecryptLuxToken(t, hdr.Get("X-Lux-Token"), masterKey)
		if payload.Target != "[2001:db8::1]:443" {
			t.Fatalf("IPv6 target = %q, want %q", payload.Target, "[2001:db8::1]:443")
		}
	})

	// 4. Full 7-field JSON payload including signer & 256-char app_id sanitization.
	t.Run("full payload with app, app_id, signer, device, target, user", func(t *testing.T) {
		dev := globalDeviceIdentity.get()
		if dev == nil {
			t.Fatal("expected active loaded device identity")
		}
		tok, err := buildEncryptedLuxToken(
			dev,
			sanitizeHeaderToken("Google Chrome\r\n", 128),
			sanitizeHeaderToken("com.google.Chrome", 256),
			sanitizeHeaderToken("EQHXZ8M8AV", 128),
			"API.GitHub.COM:443",
			" alice ",
		)
		if err != nil {
			t.Fatalf("buildEncryptedLuxToken: %v", err)
		}
		_, _, _, payload := verifyAndDecryptLuxToken(t, tok, masterKey)
		if payload.Ts != fixedTime.Unix() ||
			payload.App != "Google Chrome" ||
			payload.AppID != "com.google.Chrome" ||
			payload.Signer != "EQHXZ8M8AV" ||
			payload.Device != wantDeviceID ||
			payload.Target != "api.github.com:443" ||
			payload.User != "alice" {
			t.Fatalf("unexpected decrypted payload: %+v", payload)
		}
	})

	// 5. Per-proxy opt-out suppresses X-Lux-Token completely.
	t.Run("per-proxy disable suppresses X-Lux-Token", func(t *testing.T) {
		no := false
		hdr := make(http.Header)
		applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/usr/bin/curl"}, "api.github.com:443", "alice", &no, "")
		if len(hdr) != 0 {
			t.Fatalf("expected zero headers when disabled, got %v", hdr)
		}
	})
}

func TestLuxTokenV1_DistinctRandomNonces(t *testing.T) {
	isolateNoDeviceIdentityFile(t)
	defer SetAppIdentityConfig(true, "")
	SetAppIdentityConfig(true, "")

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	deviceKey := deriveProxyDeviceKey(t, masterKey, "k1", "mac-office-01")
	if err := SetDeviceIdentityKey("k1", "mac-office-01", deviceKey); err != nil {
		t.Fatalf("SetDeviceIdentityKey failed: %v", err)
	}

	seenNonces := make(map[string]struct{})
	meta := &C.Metadata{ProcessPath: "/usr/bin/curl"}
	for i := 0; i < 8; i++ {
		hdr := make(http.Header)
		applyAppIdentityHeaders(hdr, meta, "api.github.com:443", "alice", nil, "")
		tok := hdr.Get("X-Lux-Token")
		if tok == "" {
			t.Fatalf("iteration %d: missing X-Lux-Token", i)
		}
		_, _, nonce, _ := verifyAndDecryptLuxToken(t, tok, masterKey)
		key := hex.EncodeToString(nonce)
		if _, dup := seenNonces[key]; dup {
			t.Fatalf("duplicate nonce detected on iteration %d: %s", i, key)
		}
		seenNonces[key] = struct{}{}
	}
}

func TestLuxTokenV1_FileLoaderFormatsAndHotReload(t *testing.T) {
	isolateNoDeviceIdentityFile(t)
	defer SetAppIdentityConfig(true, "")
	SetAppIdentityConfig(true, "")

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "device-identity.json")
	t.Setenv(deviceIdentityEnvVar, keyPath)

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(0x55 ^ i)
	}

	clock := time.Unix(1764345600, 0)
	prevNow := deviceIdentityNow
	deviceIdentityNow = func() time.Time { return clock }
	defer func() { deviceIdentityNow = prevNow }()

	// 1. Write hex-encoded k1 file and verify load + decrypt.
	k1Key := deriveProxyDeviceKey(t, masterKey, "k1", "mac-office-01")
	writeJSON := func(keyVer, devID, devKey string, modTime time.Time) {
		t.Helper()
		b, err := json.Marshal(deviceIdentityFileJSON{
			KeyVer:    keyVer,
			DeviceID:  devID,
			DeviceKey: devKey,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(keyPath, modTime, modTime); err != nil {
			t.Fatal(err)
		}
	}

	writeJSON("k1", "Mac-Office-01", "hex:"+hex.EncodeToString(k1Key), clock)

	hdr := make(http.Header)
	applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/usr/bin/curl"}, "api.github.com:443", "alice", nil, "")
	assertNoCleartextAppHeaders(t, hdr)
	ver, devID, _, payload := verifyAndDecryptLuxToken(t, hdr.Get("X-Lux-Token"), masterKey)
	if ver != "k1" || devID != "mac-office-01" || payload.Device != "mac-office-01" {
		t.Fatalf("unexpected k1 load result: ver=%q dev=%q payload=%+v", ver, devID, payload)
	}

	// 2. Overwrite with b64-encoded k2 inside the 30s throttle window -> stays on k1.
	k2Key := deriveProxyDeviceKey(t, masterKey, "k2", "mac-office-01")
	writeJSON("k2", "mac-office-01", "b64:"+base64.StdEncoding.EncodeToString(k2Key), clock.Add(5*time.Second))

	clock = clock.Add(10 * time.Second)
	hdr = make(http.Header)
	applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/usr/bin/curl"}, "api.github.com:443", "alice", nil, "")
	ver, _, _, _ = verifyAndDecryptLuxToken(t, hdr.Get("X-Lux-Token"), masterKey)
	if ver != "k1" {
		t.Fatalf("expected throttled cache to keep k1 within 30s, got %q", ver)
	}

	// 3. Advance clock past 30s -> hot-reloads k2 (standard base64).
	clock = clock.Add(31 * time.Second)
	hdr = make(http.Header)
	applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/usr/bin/curl"}, "api.github.com:443", "alice", nil, "")
	ver, _, _, _ = verifyAndDecryptLuxToken(t, hdr.Get("X-Lux-Token"), masterKey)
	if ver != "k2" {
		t.Fatalf("expected hot-reload to switch to k2 after 30s, got %q", ver)
	}

	// 4. Corrupt the file (transient parse error) -> preserves last known good k2 key.
	if err := os.WriteFile(keyPath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(keyPath, clock.Add(2*time.Second), clock.Add(2*time.Second))
	clock = clock.Add(35 * time.Second)

	hdr = make(http.Header)
	applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/usr/bin/curl"}, "api.github.com:443", "alice", nil, "")
	ver, _, _, _ = verifyAndDecryptLuxToken(t, hdr.Get("X-Lux-Token"), masterKey)
	if ver != "k2" {
		t.Fatalf("expected last known good k2 key preserved on corrupt file, got %q", ver)
	}

	// 5. Recover with RawURL base64 k3 -> hot-reloads cleanly.
	k3Key := deriveProxyDeviceKey(t, masterKey, "k3", "mac-office-01")
	writeJSON("k3", "mac-office-01", "b64:"+base64.RawURLEncoding.EncodeToString(k3Key), clock.Add(5*time.Second))
	clock = clock.Add(35 * time.Second)

	hdr = make(http.Header)
	applyAppIdentityHeaders(hdr, &C.Metadata{ProcessPath: "/usr/bin/curl"}, "api.github.com:443", "alice", nil, "")
	ver, _, _, _ = verifyAndDecryptLuxToken(t, hdr.Get("X-Lux-Token"), masterKey)
	if ver != "k3" {
		t.Fatalf("expected RawURL base64 k3 reload, got %q", ver)
	}
}

func TestDeviceIdentityValidation(t *testing.T) {
	validKey := make([]byte, 32)
	for i := range validKey {
		validKey[i] = byte('a' + (i % 26))
	}

	// Raw 32-byte key decoding succeeds.
	if got, err := decodeDeviceKey(string(validKey)); err != nil || len(got) != 32 {
		t.Fatalf("raw 32-byte key decode failed: len=%d err=%v", len(got), err)
	}
	// Wrong key lengths are rejected across all formats.
	if _, err := decodeDeviceKey("hex:deadbeef"); err == nil {
		t.Fatal("expected error for short hex key")
	}
	if _, err := decodeDeviceKey("b64:" + base64.StdEncoding.EncodeToString(validKey[:16])); err == nil {
		t.Fatal("expected error for short b64 key")
	}
	if _, err := decodeDeviceKey("short-raw-key"); err == nil {
		t.Fatal("expected error for short raw key")
	}

	// Invalid key_ver / device_id characters (dots, whitespace, >64 chars, empty) are rejected.
	badCases := []struct {
		keyVer   string
		deviceID string
		key      []byte
	}{
		{"k1.bad", "mac-01", validKey},
		{"k1 bad", "mac-01", validKey},
		{"", "mac-01", validKey},
		{strings.Repeat("a", 65), "mac-01", validKey},
		{"k1", "mac.office.01", validKey},
		{"k1", "mac office", validKey},
		{"k1", "", validKey},
		{"k1", strings.Repeat("d", 65), validKey},
		{"k1", "mac-01", validKey[:31]},
	}
	for _, tc := range badCases {
		if _, err := buildLoadedDeviceIdentity(tc.keyVer, tc.deviceID, tc.key); err == nil {
			t.Fatalf("expected validation error for keyVer=%q deviceID=%q keyLen=%d", tc.keyVer, tc.deviceID, len(tc.key))
		}
	}
}

func TestHasDeviceIdentityKey(t *testing.T) {
	isolateNoDeviceIdentityFile(t)
	if HasDeviceIdentityKey() {
		t.Fatal("expected HasDeviceIdentityKey() == false when no device identity key is loaded")
	}

	key := make([]byte, 32)
	if err := SetDeviceIdentityKey("k1", "dev-1", key); err != nil {
		t.Fatalf("SetDeviceIdentityKey failed: %v", err)
	}
	if !HasDeviceIdentityKey() {
		t.Fatal("expected HasDeviceIdentityKey() == true after SetDeviceIdentityKey")
	}

	if err := SetDeviceIdentityKey("", "", nil); err != nil {
		t.Fatalf("reset SetDeviceIdentityKey failed: %v", err)
	}
	if HasDeviceIdentityKey() {
		t.Fatal("expected HasDeviceIdentityKey() == false after reset")
	}
}
