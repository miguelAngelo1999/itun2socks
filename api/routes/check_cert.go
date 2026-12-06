package routes

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/render"
	"github.com/igoogolx/itun2socks/internal/pac"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter"
	"github.com/igoogolx/itun2socks/pkg/clash/component/dialer"
	neturl "net/url"

	"github.com/igoogolx/itun2socks/pkg/log"
	"github.com/igoogolx/itun2socks/pkg/sysproxy"
)

func init() {
	adapter.SetURLTestRootCAsProvider(buildVerifyRootPool)
}

var (
	extraRootsMu  sync.RWMutex
	extraRootsPEM []byte
)

// AddExtraRoot appends PEM certificate bytes to in-memory roots so newly installed
// certificates are recognized immediately without restarting lux_core.
func AddExtraRoot(pemBytes []byte) {
	extraRootsMu.Lock()
	defer extraRootsMu.Unlock()
	extraRootsPEM = append(extraRootsPEM, append([]byte("\n"), pemBytes...)...)
}

// CertCheckResult describes the TLS interceptor (if any) seen through a proxy.
// Intercepted is true ONLY when an UNTRUSTED MITM CA is detected (so the UI
// prompts the user to trust it). BumpDetected is true whenever SSL interception
// is present — whether untrusted OR already trusted in the OS root store — so
// the UI can still extract the organization name from Issuer cleanly.
type CertCheckResult struct {
	Intercepted       bool     `json:"intercepted"`
	BumpDetected      bool     `json:"bumpDetected"`
	SystemTrusted     bool     `json:"systemTrusted"`
	NodeBundleTrusted bool     `json:"nodeBundleTrusted"`
	RuntimeEnvReady   bool     `json:"runtimeEnvReady"`
	MissingEnvVars    []string `json:"missingEnvVars,omitempty"`
	RuntimeTrustIssue string   `json:"runtimeTrustIssue,omitempty"`
	Issuer            string   `json:"issuer"`
	Subject           string   `json:"subject"`
	NotBefore         string   `json:"notBefore"`
	NotAfter          string   `json:"notAfter"`
	SHA256            string   `json:"sha256"`
	PEM               string   `json:"pem"`
	Error             string   `json:"error,omitempty"`
}

// toLatin1UTF8 re-decodes a string that contains raw Latin-1 bytes as proper UTF-8.
// Older CA certs (common in Brazil) store accented characters as ISO-8859-1.
func toLatin1UTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	runes := make([]rune, len(s))
	for i := 0; i < len(s); i++ {
		runes[i] = rune(s[i])
	}
	return string(runes)
}

// certIssuerName returns a human-readable name from a cert's issuer,
// preferring Organization over CommonName, with Latin-1 handling.
func certIssuerName(name pkix.Name) string {
	parts := []string{}
	if len(name.Organization) > 0 {
		parts = append(parts, "O="+toLatin1UTF8(name.Organization[0]))
	}
	if name.CommonName != "" {
		parts = append(parts, "CN="+toLatin1UTF8(name.CommonName))
	}
	if len(parts) > 0 {
		return strings.Join(parts, ", ")
	}
	return toLatin1UTF8(name.String())
}

// isCertInSystemStore checks if the certificate is already present (and on macOS,
// genuinely SSL-trusted) in the OS root store.
// Target Store: Cert:\LocalMachine\Root (Windows) or System.keychain (macOS).
func isCertInSystemStore(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	sha1Bytes := sha1.Sum(cert.Raw)
	sha1Thumbprint := strings.ToUpper(hex.EncodeToString(sha1Bytes[:]))

	if runtime.GOOS == "windows" {
		cmd := exec.Command("certutil.exe", "-verifystore", "Root", sha1Thumbprint)
		if err := cmd.Run(); err == nil {
			return true
		}
		psCmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
			fmt.Sprintf("(Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object { $_.Thumbprint -eq '%s' }).Count", sha1Thumbprint))
		if out, err := psCmd.Output(); err == nil {
			trimmed := strings.TrimSpace(string(out))
			if trimmed != "" && trimmed != "0" {
				return true
			}
		}
		return false
	} else if runtime.GOOS == "darwin" {
		if strings.Contains(darwinSystemKeychainThumbprints(), sha1Thumbprint) {
			// Presence in System.keychain alone is not enough on macOS: a cert
			// imported without trustRoot ("Always Trust") fails Safari/SecTrust.
			// Verify actual SSL trust via security verify-cert (-p ssl -L).
			return isDarwinCertSSLTrusted(cert)
		}
	}
	return false
}

// isCertPresentInSystemStore checks physical presence of cert in OS stores
// (Root or CA intermediate store on Windows; System.keychain on macOS).
func isCertPresentInSystemStore(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	sha1Bytes := sha1.Sum(cert.Raw)
	sha1Thumbprint := strings.ToUpper(hex.EncodeToString(sha1Bytes[:]))

	if runtime.GOOS == "windows" {
		for _, store := range []string{"Root", "CA"} {
			if exec.Command("certutil.exe", "-verifystore", store, sha1Thumbprint).Run() == nil {
				return true
			}
		}
		psCmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
			fmt.Sprintf("@(Get-ChildItem Cert:\\LocalMachine\\Root,Cert:\\LocalMachine\\CA -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq '%s' }).Count", sha1Thumbprint))
		if out, err := psCmd.Output(); err == nil {
			trimmed := strings.TrimSpace(string(out))
			if trimmed != "" && trimmed != "0" {
				return true
			}
		}
		return false
	} else if runtime.GOOS == "darwin" {
		return strings.Contains(darwinSystemKeychainThumbprints(), sha1Thumbprint)
	}
	return false
}

// areCertsInstalledInSystemStore verifies that rootCA is trusted in the system
// root store AND every certificate in the bundle is present in the OS store.
func areCertsInstalledInSystemStore(certs []*x509.Certificate, rootCA *x509.Certificate) bool {
	if rootCA == nil || !isCertInSystemStore(rootCA) {
		return false
	}
	if runtime.GOOS == "darwin" {
		dump := darwinSystemKeychainThumbprints()
		for _, c := range certs {
			if c == nil {
				continue
			}
			sum := sha1.Sum(c.Raw)
			if !strings.Contains(dump, strings.ToUpper(hex.EncodeToString(sum[:]))) {
				return false
			}
		}
		return true
	}
	for _, c := range certs {
		if c == nil || c == rootCA {
			continue
		}
		if !isCertPresentInSystemStore(c) {
			return false
		}
	}
	return true
}

func darwinSystemKeychainThumbprints() string {
	out, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-Z", "/Library/Keychains/System.keychain").Output()
	if err != nil {
		return ""
	}
	return strings.ToUpper(string(out))
}

func writeTempCertPEM(cert *x509.Certificate, pattern string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if _, err := f.Write(pemBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

// isDarwinCertSSLTrusted checks whether macOS SecTrust actually trusts cert for
// SSL (not merely whether it is present in System.keychain without trustRoot).
func isDarwinCertSSLTrusted(cert *x509.Certificate) bool {
	if cert == nil || len(cert.Raw) == 0 {
		return false
	}
	tmpPath, err := writeTempCertPEM(cert, "lux-verify-ca-*.pem")
	if err != nil {
		return false
	}
	defer os.Remove(tmpPath)

	if exec.Command("/usr/bin/security", "verify-cert", "-c", tmpPath, "-p", "ssl", "-L").Run() == nil {
		return true
	}

	// Non-self-signed intermediate/sub-CA certs can trigger Apple's 825-day TLS
	// leaf validity limit (CSSMERR_TP_CERT_SUSPENDED / OtherTrustValidityPeriod)
	// under -p ssl even when properly anchored to an SSL-trusted root.
	if cert.CheckSignatureFrom(cert) != nil {
		out, err := exec.Command("/usr/bin/security", "verify-cert", "-c", tmpPath, "-p", "basic", "-P", "-L").Output()
		if err != nil {
			return false
		}
		chain, _ := parseCertificatesFromBytes(out)
		if len(chain) >= 2 {
			anchor := chain[len(chain)-1]
			if !bytes.Equal(anchor.Raw, cert.Raw) {
				return isDarwinCertSSLTrusted(anchor)
			}
			return false
		}
		if len(chain) == 1 {
			vOut, _ := exec.Command("/usr/bin/security", "verify-cert", "-v", "-c", tmpPath, "-p", "ssl", "-L").CombinedOutput()
			text := string(vOut)
			return strings.Contains(text, "OtherTrustValidityPeriod") && !strings.Contains(text, "CSSMERR_TP_NOT_TRUSTED")
		}
	}
	return false
}

// encodeCertsPEM encodes one or more X.509 certificates as canonical PEM.
func encodeCertsPEM(certs []*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, c := range certs {
		if c == nil || len(c.Raw) == 0 {
			continue
		}
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return buf.Bytes()
}

// certsVerifyLeafChain verifies whether candidateCerts (together with any
// intermediates from the TLS handshake) form a valid signing chain to leaf.
func certsVerifyLeafChain(leaf *x509.Certificate, handshakeIntermediates []*x509.Certificate, candidateCerts []*x509.Certificate) bool {
	if leaf == nil || len(candidateCerts) == 0 {
		return false
	}
	roots := x509.NewCertPool()
	inter := x509.NewCertPool()
	for _, c := range handshakeIntermediates {
		if c != nil {
			inter.AddCert(c)
		}
	}
	hasSelfSigned := false
	for _, c := range candidateCerts {
		if c == nil {
			continue
		}
		if c.CheckSignatureFrom(c) == nil {
			roots.AddCert(c)
			hasSelfSigned = true
		} else {
			inter.AddCert(c)
		}
	}
	if !hasSelfSigned {
		for _, c := range candidateCerts {
			if c != nil {
				roots.AddCert(c)
			}
		}
	}
	verifyTime := leaf.NotBefore
	if !verifyTime.IsZero() {
		verifyTime = verifyTime.Add(time.Second)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   verifyTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err == nil
}

// parseCertificatesFromBytes decodes one or more X.509 certificates from PEM or
// raw DER bytes and returns the parsed certificates along with canonical PEM.
func parseCertificatesFromBytes(body []byte) ([]*x509.Certificate, []byte) {
	var certs []*x509.Certificate
	var pemBytes []byte
	rest := body
	if bytes.Contains(rest, []byte("-----END CERTIFICATE-----")) {
		// Ensure BEGIN/END markers sit on their own lines (e.g., `security verify-cert -P`
		// appends the next chain index immediately after `-----END CERTIFICATE-----`).
		rest = bytes.ReplaceAll(rest, []byte("-----BEGIN CERTIFICATE-----"), []byte("\n-----BEGIN CERTIFICATE-----"))
		rest = bytes.ReplaceAll(rest, []byte("-----END CERTIFICATE-----"), []byte("-----END CERTIFICATE-----\n"))
	}
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				certs = append(certs, c)
				pemBytes = append(pemBytes, pem.EncodeToMemory(block)...)
			}
		}
	}

	if len(certs) == 0 {
		if parsed, err := x509.ParseCertificates(body); err == nil && len(parsed) > 0 {
			certs = parsed
			for _, c := range certs {
				pemBytes = append(pemBytes, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
			}
		}
	}
	return certs, pemBytes
}

// selectRootCA picks the self-signed root CA from a certificate bundle, falling
// back to any CA certificate and finally the last certificate in the chain.
func selectRootCA(certs []*x509.Certificate) *x509.Certificate {
	if len(certs) == 0 {
		return nil
	}
	for _, c := range certs {
		if c.CheckSignatureFrom(c) == nil {
			return c
		}
	}
	for _, c := range certs {
		if c.IsCA {
			return c
		}
	}
	return certs[len(certs)-1]
}

// fetchDirectCA fetches the CA certificate directly from the upstream proxy host
// via plain HTTP, explicitly disabling any HTTP proxy to prevent chicken-and-egg interception.
// Candidate endpoints are probed in parallel with a tight timeout so an unreachable
// port 80 never delays fallback to :9876/download/cas:
//   - http://<proxy_host>/root-ca
//   - http://<proxy_host>:<port>/root-ca (when a custom port is provided)
//   - http://<proxy_host>:9876/download/cas (proxy-worker API)
func fetchDirectCA(proxyHost string) (*x509.Certificate, []byte, error) {
	host := proxyHost
	port := ""
	if h, p, err := net.SplitHostPort(proxyHost); err == nil {
		host = h
		port = p
	}

	urls := []string{
		fmt.Sprintf("http://%s/root-ca", host),
	}
	if port != "" && port != "80" && port != "9876" {
		urls = append(urls, fmt.Sprintf("http://%s:%s/root-ca", host, port))
	}
	urls = append(urls, fmt.Sprintf("http://%s:9876/download/cas", host))

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	type fetchOutcome struct {
		url      string
		ca       *x509.Certificate
		pemBytes []byte
		err      error
	}

	results := make(chan fetchOutcome, len(urls))
	var wg sync.WaitGroup
	for _, u := range urls {
		u := u
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := &http.Client{
				Transport: &http.Transport{
					Proxy: nil, // NEVER use proxy for CA retrieval
					DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
						c, err := dialProxyReachable(addr)
						if err == nil {
							return c, nil
						}
						return (&net.Dialer{Timeout: 2500 * time.Millisecond}).DialContext(dctx, network, addr)
					},
					ResponseHeaderTimeout: 3 * time.Second,
					DisableKeepAlives:     true,
				},
				Timeout: 3500 * time.Millisecond,
			}

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				results <- fetchOutcome{url: u, err: err}
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				results <- fetchOutcome{url: u, err: err}
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if err != nil {
				results <- fetchOutcome{url: u, err: err}
				return
			}
			if resp.StatusCode != http.StatusOK {
				results <- fetchOutcome{url: u, err: fmt.Errorf("endpoint %s returned HTTP %d", u, resp.StatusCode)}
				return
			}
			if len(body) == 0 {
				results <- fetchOutcome{url: u, err: fmt.Errorf("endpoint %s returned empty body", u)}
				return
			}

			certs, pemBytes := parseCertificatesFromBytes(body)
			if len(certs) > 0 {
				targetCA := selectRootCA(certs)
				results <- fetchOutcome{url: u, ca: targetCA, pemBytes: pemBytes}
				return
			}
			results <- fetchOutcome{url: u, err: fmt.Errorf("endpoint %s returned no valid certificates", u)}
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	var lastErr error
	for out := range results {
		if out.ca != nil {
			cancel()
			log.Infoln("[check-cert] Successfully retrieved CA from %s (subject: %s)", out.url, out.ca.Subject.CommonName)
			// Drain remaining outcomes asynchronously so goroutines don't block.
			go func() {
				for range results {
				}
			}()
			return out.ca, out.pemBytes, nil
		}
		if out.err != nil {
			lastErr = out.err
		}
	}

	return nil, nil, fmt.Errorf("could not fetch CA from endpoints: %v", lastErr)
}

var defaultCertProbeTargets = []string{
	"www.google.com:443",    // widely allowed even on strict corporate proxies
	"www.microsoft.com:443", // widely allowed fallback
	"example.com:443",       // IANA reserved fallback
	"1.1.1.1:443",           // IP literal fallback (often blocked by policy, try last)
}

func probeCertTargetsForURL(testURL string) []string {
	if strings.TrimSpace(testURL) == "" {
		return defaultCertProbeTargets
	}
	u, err := neturl.Parse(strings.TrimSpace(testURL))
	if err != nil || u.Scheme == "" {
		return defaultCertProbeTargets
	}
	if strings.EqualFold(u.Scheme, "http") {
		h := strings.ToLower(u.Hostname())
		if h == "127.0.0.1" || h == "::1" || h == "localhost" {
			// Explicit loopback plain-HTTP test target in unit tests.
			return nil
		}
		return defaultCertProbeTargets
	}
	if strings.EqualFold(u.Scheme, "https") && u.Host != "" {
		hostPort := u.Host
		if !strings.Contains(hostPort, ":") {
			hostPort = net.JoinHostPort(hostPort, "443")
		}
		h := strings.ToLower(u.Hostname())
		if h == "127.0.0.1" || h == "::1" || h == "localhost" {
			return []string{hostPort}
		}
		if hostPort != defaultCertProbeTargets[0] {
			out := make([]string, 0, len(defaultCertProbeTargets)+1)
			out = append(out, hostPort)
			out = append(out, defaultCertProbeTargets...)
			return out
		}
	}
	return defaultCertProbeTargets
}

func probeCertWithTargets(proxyAddr, username, password string, targets []string, deadlineDur time.Duration) *CertCheckResult {
	if len(targets) == 0 {
		return nil
	}
	var lastErr string
	deadline := time.Now().Add(deadlineDur)
	for _, target := range targets {
		if time.Now().After(deadline) {
			lastErr = "certificate probe timed out"
			break
		}
		result, dialFailed := probeCert(proxyAddr, target, username, password)
		if dialFailed {
			// Proxy TCP address itself is unreachable — no point repeating across targets.
			lastErr = "connection failed"
			break
		}
		if result == nil {
			lastErr = "connection failed"
			continue
		}
		if result.Error != "" && strings.Contains(result.Error, "407") {
			return &CertCheckResult{Error: result.Error}
		}
		if result.Error != "" {
			lastErr = result.Error
			continue
		}
		return result
	}
	return &CertCheckResult{Error: "could not establish CONNECT tunnel through proxy: " + lastErr}
}

// checkCert connects through the configured proxy to capture the Squid MITM
// certificate. The target host for CONNECT doesn't matter — Squid presents
// its own TLS bump cert in the handshake regardless of destination. We try
// several targets in order until one gets a 200 from the proxy.
//
// POST /proxies/check-cert
// Body: {"server": "10.8.0.1", "port": 8082, "username": "...", "password": "..."}
func checkCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Server   string `json:"server"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, NewError("invalid request body"))
		return
	}

	req.Server = strings.TrimSpace(req.Server)
	req.Username = strings.TrimSpace(req.Username)
	if req.Server == "" || req.Port == 0 {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, NewError("server and port required"))
		return
	}

	proxyAddr := net.JoinHostPort(req.Server, fmt.Sprintf("%d", req.Port))
	result := probeCertWithTargets(proxyAddr, req.Username, req.Password, defaultCertProbeTargets, 12*time.Second)
	if result == nil {
		render.JSON(w, r, CertCheckResult{Error: "could not establish CONNECT tunnel through proxy"})
		return
	}
	render.JSON(w, r, result)
}

// verifyChainAgainstPEMBundle checks whether leaf verifies for sni against
// the certificates present in bundlePEM (used to verify proxy_ca_bundle.pem for
// Node.js, Electron, Python, OpenSSL, and curl).
func verifyChainAgainstPEMBundle(leaf *x509.Certificate, handshakeIntermediates []*x509.Certificate, sni string, bundlePEM []byte) bool {
	if leaf == nil || len(bundlePEM) == 0 {
		return false
	}
	bundleCerts, _ := parseCertificatesFromBytes(bundlePEM)
	if len(bundleCerts) == 0 {
		return false
	}
	roots := x509.NewCertPool()
	inter := x509.NewCertPool()
	for _, c := range handshakeIntermediates {
		if c != nil {
			inter.AddCert(c)
		}
	}
	for _, c := range bundleCerts {
		if c == nil {
			continue
		}
		roots.AddCert(c)
		if c.CheckSignatureFrom(c) != nil {
			inter.AddCert(c)
		}
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       sni,
		Roots:         roots,
		Intermediates: inter,
	})
	return err == nil
}

func formatRuntimeTrustIssue(bundleTrusted, envReady bool, missing []string) string {
	switch {
	case !bundleTrusted && !envReady:
		if len(missing) > 0 {
			return fmt.Sprintf("Proxy CA missing from Node.js/Electron trust bundle and env vars not configured (%s)", strings.Join(missing, ", "))
		}
		return "Proxy CA missing from Node.js/Electron trust bundle and env vars not configured"
	case !bundleTrusted:
		return "Proxy CA not found in Node.js/Electron trust bundle (proxy_ca_bundle.pem)"
	case !envReady:
		if len(missing) > 0 {
			return fmt.Sprintf("Node.js/Electron CA env vars not set (%s)", strings.Join(missing, ", "))
		}
		return "Node.js/Electron CA env vars not set"
	default:
		return ""
	}
}

func evaluateRuntimeCertTrust(leaf *x509.Certificate, handshakeIntermediates []*x509.Certificate, sni string) (bundleTrusted bool, envReady bool, missing []string, issue string) {
	st := sysproxy.CheckCAEnvStatus()
	missing = append(missing, st.MissingEnvVars...)
	missing = append(missing, st.MismatchedVars...)
	envReady = st.EnvConfigured

	if st.BundleExists && st.BundlePath != "" {
		if data, err := os.ReadFile(st.BundlePath); err == nil && len(data) > 0 {
			bundleTrusted = verifyChainAgainstPEMBundle(leaf, handshakeIntermediates, sni, data)
		}
	}
	// If the CA is already in proxy_ca_bundle.pem and only session env vars
	// weren't applied yet (e.g. startup/reboot race), populate them immediately
	// so the UI doesn't flash a false "untrusted certificate" warning.
	if bundleTrusted && !envReady {
		if sysproxy.EnsureCAEnvVars() {
			st = sysproxy.CheckCAEnvStatus()
			missing = append([]string(nil), st.MissingEnvVars...)
			missing = append(missing, st.MismatchedVars...)
			envReady = st.EnvConfigured
		}
	}
	issue = formatRuntimeTrustIssue(bundleTrusted, envReady, missing)
	return bundleTrusted, envReady, missing, issue
}

// fetchRootCA handles direct CA retrieval without requiring a full TLS probe.
//
// POST /proxies/fetch-root-ca
// Body: {"host": "10.8.0.1"}
func fetchRootCA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host string `json:"host"`
	}
	if err := render.DecodeJSON(r.Body, &req); err != nil || req.Host == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, NewError("host is required"))
		return
	}

	ca, pemBytes, err := fetchDirectCA(req.Host)
	if err != nil {
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, NewError(fmt.Sprintf("Could not reach the proxy certificate endpoint at http://%s/root-ca. Verify your local network connection.", req.Host)))
		return
	}

	certs, _ := parseCertificatesFromBytes(pemBytes)
	installed := areCertsInstalledInSystemStore(certs, ca)
	fingerprint := sha256.Sum256(ca.Raw)
	render.JSON(w, r, render.M{
		"success":   true,
		"installed": installed,
		"pem":       string(pemBytes),
		"issuer":    certIssuerName(ca.Issuer),
		"subject":   certIssuerName(ca.Subject),
		"notBefore": ca.NotBefore.Format("2006-01-02"),
		"notAfter":  ca.NotAfter.Format("2006-01-02"),
		"sha256":    fmt.Sprintf("%x", fingerprint),
	})
}

// dialProxyReachable connects to proxyAddr, trying the OS default route first
// and falling back to active non-TUN physical interfaces in parallel (e.g. a
// multi-homed laptop with Ethernet as default route plus corporate Wi-Fi where
// the detected proxy lives).
func dialProxyReachable(proxyAddr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 2500*time.Millisecond)
	if err == nil {
		return conn, nil
	}

	ifaces, ifErr := net.Interfaces()
	if ifErr != nil {
		return nil, err
	}

	var candidates []string
	for _, nif := range ifaces {
		if nif.Flags&net.FlagUp == 0 || nif.Flags&net.FlagLoopback != 0 {
			continue
		}
		if pac.IsExcludedTunIface(nif.Name) || strings.HasPrefix(nif.Name, "bridge") {
			continue
		}
		// Only try interfaces with a real non-loopback IPv4 address.
		addrs, _ := nif.Addrs()
		hasV4 := false
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ip4 := ipn.IP.To4()
				if ip4 != nil && !ip4.IsLoopback() && !(ip4[0] == 10 && ip4[1] == 255) && !(ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)) {
					hasV4 = true
					break
				}
			}
		}
		if hasV4 {
			candidates = append(candidates, nif.Name)
		}
	}
	if len(candidates) == 0 {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()

	type dialRes struct {
		c net.Conn
	}
	ch := make(chan dialRes, len(candidates))
	var wg sync.WaitGroup
	for _, name := range candidates {
		name := name
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, dErr := dialer.DialContext(ctx, "tcp4", proxyAddr, dialer.WithInterface(name))
			if dErr == nil && c != nil {
				select {
				case ch <- dialRes{c: c}:
					cancel()
				default:
					_ = c.Close()
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(ch)
	}()

	if res, ok := <-ch; ok && res.c != nil {
		// Drain any duplicate winner cleanly.
		go func() {
			for extra := range ch {
				if extra.c != nil {
					_ = extra.c.Close()
				}
			}
		}()
		return res.c, nil
	}
	return nil, err
}

// probeCert connects through a proxy to testHost and checks if the cert is MITM'd.
// Returns (nil, true) if TCP connection to the proxy itself failed, or (nil, false)
// if this specific testHost failed and another target should be tried.
func probeCert(proxyAddr, testHost, username, password string) (*CertCheckResult, bool) {
	conn, err := dialProxyReachable(proxyAddr)
	if err != nil {
		return nil, true
	}
	defer conn.Close()

	sni := testHost
	if host, _, err := net.SplitHostPort(testHost); err == nil {
		sni = host
	}

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", testHost, testHost)
	if username != "" {
		auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		connectReq += "Proxy-Authorization: Basic " + auth + "\r\n"
	}
	connectReq += "\r\n"

	if _, err := conn.Write([]byte(connectReq)); err != nil {
		return nil, false
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, false
	}
	resp.Body.Close()

	if resp.StatusCode != 200 {
		return &CertCheckResult{Error: fmt.Sprintf("proxy returned %d", resp.StatusCode)}, false
	}

	conn.SetDeadline(time.Now().Add(4 * time.Second))
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	})
	if err := tlsConn.Handshake(); err != nil {
		return nil, false
	}
	conn.SetDeadline(time.Time{})
	defer tlsConn.Close()

	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, false
	}

	leaf := certs[0]
	// On macOS and Windows, verify against live native OS trust (SecTrust /
	// Win32 CryptAPI) so stale entries in proxy_ca_bundle.pem or extraRootsPEM
	// never mask an untrusted certificate.
	var systemRoots *x509.CertPool
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		systemRoots = buildVerifyRootPool()
	}

	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}

	verifiedChains, verifyErr := leaf.Verify(x509.VerifyOptions{
		DNSName:       sni,
		Roots:         systemRoots,
		Intermediates: intermediates,
	})

	proxyHost := proxyAddr
	if h, _, err := net.SplitHostPort(proxyAddr); err == nil {
		proxyHost = h
	}

	if verifyErr == nil {
		bump := isTrustedBumpCert(leaf, verifiedChains, intermediates, sni)
		bundleTrusted := true
		envReady := true
		var missing []string
		var issue, repairPEM string
		if bump {
			bundleTrusted, envReady, missing, issue = evaluateRuntimeCertTrust(leaf, certs[1:], sni)
			if !bundleTrusted || !envReady {
				if len(verifiedChains) > 0 && len(verifiedChains[0]) > 1 {
					repairPEM = string(encodeCertsPEM(verifiedChains[0][1:]))
				} else if len(certs) > 1 {
					repairPEM = string(encodeCertsPEM(certs[1:]))
				} else if _, directPEM, dErr := fetchDirectCA(proxyHost); dErr == nil && len(directPEM) > 0 {
					repairPEM = string(directPEM)
				}
			}
		}
		return &CertCheckResult{
			Intercepted:       false,
			BumpDetected:      bump,
			SystemTrusted:     true,
			NodeBundleTrusted: bundleTrusted,
			RuntimeEnvReady:   envReady,
			MissingEnvVars:    missing,
			RuntimeTrustIssue: issue,
			PEM:               repairPEM,
			Issuer:            certIssuerName(leaf.Issuer),
			Subject:           certIssuerName(leaf.Subject),
		}, false
	}

	// Leaf verification failed — attempt direct CA retrieval from upstream proxy host
	// Primary: http://<proxy_host>/root-ca
	// Fallback: http://<proxy_host>:9876/download/cas
	directCA, directPEM, err := fetchDirectCA(proxyHost)
	if err == nil && directCA != nil {
		directCerts, _ := parseCertificatesFromBytes(directPEM)
		// Pre-check: only suppress the prompt if the full bundle is installed/trusted
		// AND actually signs the intercepted leaf presented by the proxy.
		if areCertsInstalledInSystemStore(directCerts, directCA) {
			if certsVerifyLeafChain(leaf, certs[1:], directCerts) {
				log.Infoln("[check-cert] Root CA (%s) is already installed in system store", directCA.Subject.CommonName)
				AddExtraRoot(directPEM)
				bundleTrusted, envReady, missing, issue := evaluateRuntimeCertTrust(leaf, certs[1:], sni)
				var repairPEM string
				if !bundleTrusted || !envReady {
					repairPEM = string(directPEM)
				}
				return &CertCheckResult{
					Intercepted:       false,
					BumpDetected:      true,
					SystemTrusted:     true,
					NodeBundleTrusted: bundleTrusted,
					RuntimeEnvReady:   envReady,
					MissingEnvVars:    missing,
					RuntimeTrustIssue: issue,
					PEM:               repairPEM,
					Issuer:            certIssuerName(directCA.Issuer),
					Subject:           certIssuerName(directCA.Subject),
				}, false
			}
			log.Infoln("[check-cert] Direct CA endpoint (%s) is already trusted but did not sign leaf (%s); falling back to handshake CA", directCA.Subject.CommonName, leaf.Issuer.CommonName)
		} else {
			fingerprint := sha256.Sum256(directCA.Raw)
			envStatus := sysproxy.CheckCAEnvStatus()
			missing := append(append([]string(nil), envStatus.MissingEnvVars...), envStatus.MismatchedVars...)
			log.Infoln("[check-cert] Untrusted root CA detected via direct HTTP endpoint: %s", directCA.Subject.CommonName)
			return &CertCheckResult{
				Intercepted:       true,
				BumpDetected:      true,
				SystemTrusted:     false,
				NodeBundleTrusted: false,
				RuntimeEnvReady:   envStatus.EnvConfigured,
				MissingEnvVars:    missing,
				Issuer:            certIssuerName(directCA.Issuer),
				Subject:           certIssuerName(directCA.Subject),
				NotBefore:         directCA.NotBefore.Format("2006-01-02"),
				NotAfter:          directCA.NotAfter.Format("2006-01-02"),
				SHA256:            fmt.Sprintf("%x", fingerprint),
				PEM:               string(directPEM),
			}, false
		}
	}

	// Fallback 2: Proxy only exposes cert via TLS intercept (extract from handshake)
	var handshakeCAs []*x509.Certificate
	var issuingCA *x509.Certificate
	if len(certs) > 1 {
		handshakeCAs = certs[1:]
		issuingCA = selectRootCA(handshakeCAs)
	} else {
		handshakeCAs = []*x509.Certificate{leaf}
		issuingCA = leaf
	}
	handshakePEM := encodeCertsPEM(handshakeCAs)

	// Pre-check for handshake cert bundle against OS root store
	if areCertsInstalledInSystemStore(handshakeCAs, issuingCA) {
		log.Infoln("[check-cert] Handshake CA (%s) is already installed in system store", issuingCA.Subject.CommonName)
		AddExtraRoot(handshakePEM)
		bundleTrusted, envReady, missing, issue := evaluateRuntimeCertTrust(leaf, certs[1:], sni)
		var repairPEM string
		if !bundleTrusted || !envReady {
			repairPEM = string(handshakePEM)
		}
		return &CertCheckResult{
			Intercepted:       false,
			BumpDetected:      true,
			SystemTrusted:     true,
			NodeBundleTrusted: bundleTrusted,
			RuntimeEnvReady:   envReady,
			MissingEnvVars:    missing,
			RuntimeTrustIssue: issue,
			PEM:               repairPEM,
			Issuer:            certIssuerName(issuingCA.Issuer),
			Subject:           certIssuerName(issuingCA.Subject),
		}, false
	}

	fingerprint := sha256.Sum256(issuingCA.Raw)
	envStatus := sysproxy.CheckCAEnvStatus()
	missing := append(append([]string(nil), envStatus.MissingEnvVars...), envStatus.MismatchedVars...)

	log.Infoln("[check-cert] Direct CA fetch failed (%v); MITM detected via %s TLS handshake: issuer=%s", err, testHost, issuingCA.Issuer.CommonName)

	return &CertCheckResult{
		Intercepted:       true,
		BumpDetected:      true,
		SystemTrusted:     false,
		NodeBundleTrusted: false,
		RuntimeEnvReady:   envStatus.EnvConfigured,
		MissingEnvVars:    missing,
		Issuer:            certIssuerName(issuingCA.Issuer),
		Subject:           certIssuerName(issuingCA.Subject),
		NotBefore:         issuingCA.NotBefore.Format("2006-01-02"),
		NotAfter:          issuingCA.NotAfter.Format("2006-01-02"),
		SHA256:            fmt.Sprintf("%x", fingerprint),
		PEM:               string(handshakePEM),
	}, false
}
