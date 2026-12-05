package routes

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// generateTestCACert generates a self-signed root CA certificate for testing.
func generateTestCACert(commonName string) (*x509.Certificate, []byte, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Lux Test CA Corp"},
			CommonName:   commonName,
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, nil, err
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: derBytes,
	})

	return cert, pemBytes, nil
}

func TestFetchDirectCA_Primary(t *testing.T) {
	_, caPem, err := generateTestCACert("Primary Root CA")
	if err != nil {
		t.Fatalf("generateTestCACert failed: %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/root-ca" {
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.WriteHeader(http.StatusOK)
			w.Write(caPem)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	// Extract host:port
	hostPort := strings.TrimPrefix(server.URL, "http://")
	ca, pemBytes, err := fetchDirectCA(hostPort)
	if err != nil {
		t.Fatalf("fetchDirectCA failed: %v", err)
	}

	if ca.Subject.CommonName != "Primary Root CA" {
		t.Errorf("expected CommonName 'Primary Root CA', got %q", ca.Subject.CommonName)
	}
	if !strings.Contains(string(pemBytes), "-----BEGIN CERTIFICATE-----") {
		t.Errorf("expected PEM block, got %s", string(pemBytes))
	}
}

func TestFetchDirectCA_Fallback9876(t *testing.T) {
	_, caPem, err := generateTestCACert("Fallback 9876 Root CA")
	if err != nil {
		t.Fatalf("generateTestCACert failed: %v", err)
	}

	// Listen on 127.0.0.1:9876 if available, or test handler directly
	l, err := net.Listen("tcp", "127.0.0.1:9876")
	if err != nil {
		t.Skipf("cannot bind port 9876 on this host: %v", err)
	}
	defer l.Close()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/download/cas" {
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.WriteHeader(http.StatusOK)
			w.Write(caPem)
			return
		}
		http.NotFound(w, r)
	}))
	server.Listener = l
	server.Start()
	defer server.Close()

	ca, pemBytes, err := fetchDirectCA("127.0.0.1")
	if err != nil {
		t.Fatalf("fetchDirectCA fallback failed: %v", err)
	}

	if ca.Subject.CommonName != "Fallback 9876 Root CA" {
		t.Errorf("expected CommonName 'Fallback 9876 Root CA', got %q", ca.Subject.CommonName)
	}
	if !strings.Contains(string(pemBytes), "-----BEGIN CERTIFICATE-----") {
		t.Errorf("expected PEM block, got %s", string(pemBytes))
	}
}

func TestParseCertificatesFromBytes_MultiCertBundleSelectsSelfSignedRoot(t *testing.T) {
	// Generate a self-signed root CA and an intermediate CA signed by that root.
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Corporate Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}

	interKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen inter key: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "Corporate Intermediate CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create inter: %v", err)
	}

	// Put intermediate FIRST, root SECOND (typical server chain order).
	bundle := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...,
	)

	certs, canonical := parseCertificatesFromBytes(bundle)
	if len(certs) != 2 {
		t.Fatalf("expected 2 certs parsed from bundle, got %d", len(certs))
	}
	if strings.Count(string(canonical), "-----BEGIN CERTIFICATE-----") != 2 {
		t.Fatalf("expected 2 PEM blocks in canonical output")
	}
	root := selectRootCA(certs)
	if root == nil || root.Subject.CommonName != "Corporate Root CA" {
		t.Fatalf("expected selectRootCA to pick 'Corporate Root CA', got %v", root)
	}
}

func TestBuildVerifyRootPool_IncludesExtraRoots(t *testing.T) {
	ca, caPEM, err := generateTestCACert("Dynamic Extra Root CA")
	if err != nil {
		t.Fatalf("generateTestCACert: %v", err)
	}
	// Reset extraRootsPEM cleanly on test end.
	extraRootsMu.Lock()
	orig := append([]byte(nil), extraRootsPEM...)
	extraRootsMu.Unlock()
	t.Cleanup(func() {
		extraRootsMu.Lock()
		extraRootsPEM = orig
		extraRootsMu.Unlock()
	})

	AddExtraRoot(caPEM)
	pool := buildVerifyRootPool()
	if _, err := ca.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("expected CA added via AddExtraRoot to verify against buildVerifyRootPool: %v", err)
	}
}

func TestIsDarwinCertSSLTrusted_RejectsUntrustedRoot(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS SecTrust verification test")
	}
	ca, _, err := generateTestCACert("Untrusted Ephemeral Test CA")
	if err != nil {
		t.Fatalf("generateTestCACert: %v", err)
	}
	if isDarwinCertSSLTrusted(ca) {
		t.Fatalf("expected untrusted self-signed CA to return false from isDarwinCertSSLTrusted")
	}
	if isCertInSystemStore(ca) {
		t.Fatalf("expected untrusted self-signed CA to return false from isCertInSystemStore")
	}
}

func TestIsDarwinCertSSLTrusted_IntermediateChainedToTrustedRoot(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS SecTrust verification test")
	}

	// Untrusted intermediate signed by an untrusted root must be rejected.
	rootKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Untrusted Chain Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)

	interKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "Untrusted Long Intermediate CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, _ := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	interCert, _ := x509.ParseCertificate(interDER)

	if isDarwinCertSSLTrusted(interCert) {
		t.Fatalf("expected untrusted intermediate CA to return false from isDarwinCertSSLTrusted")
	}

	// If this machine has the real 5-year test-proxy Intercept CA anchored to
	// trusted Congregatio Root CA in System.keychain, verify it succeeds despite
	// Apple's 825-day -p ssl leaf validity warning.
	out, err := exec.Command("/usr/bin/security", "find-certificate", "-c", "test-proxy Intercept CA", "-p", "/Library/Keychains/System.keychain").Output()
	if err == nil && len(out) > 0 {
		found, _ := parseCertificatesFromBytes(out)
		if len(found) > 0 {
			c := found[0]
			sum := sha1.Sum(c.Raw)
			if strings.Contains(darwinSystemKeychainThumbprints(), strings.ToUpper(hex.EncodeToString(sum[:]))) {
				if !isDarwinCertSSLTrusted(c) {
					t.Fatalf("expected intermediate %q anchored to trusted root to pass isDarwinCertSSLTrusted", c.Subject.CommonName)
				}
			}
		}
	}
}

func TestCertsVerifyLeafChain(t *testing.T) {
	rootKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: "Corporate Root A"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootADER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootA, _ := x509.ParseCertificate(rootADER)

	interKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(201),
		Subject:               pkix.Name{CommonName: "Corporate Inter A"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interADER, _ := x509.CreateCertificate(rand.Reader, interTmpl, rootA, &interKey.PublicKey, rootKey)
	interA, _ := x509.ParseCertificate(interADER)

	leafKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(202),
		Subject:      pkix.Name{CommonName: "www.example.com"},
		DNSNames:     []string{"www.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, interA, &leafKey.PublicKey, interKey)
	leafA, _ := x509.ParseCertificate(leafDER)

	rootB, _, err := generateTestCACert("Unrelated Root B")
	if err != nil {
		t.Fatalf("generateTestCACert: %v", err)
	}

	if !certsVerifyLeafChain(leafA, []*x509.Certificate{interA}, []*x509.Certificate{rootA}) {
		t.Fatalf("expected matching rootA + handshake intermediate to verify leafA")
	}
	if !certsVerifyLeafChain(leafA, nil, []*x509.Certificate{interA, rootA}) {
		t.Fatalf("expected [interA, rootA] bundle to verify leafA without handshake intermediates")
	}
	if !certsVerifyLeafChain(leafA, nil, []*x509.Certificate{interA}) {
		t.Fatalf("expected standalone intermediate interA to verify leafA")
	}
	if certsVerifyLeafChain(leafA, []*x509.Certificate{interA, rootA}, []*x509.Certificate{rootB}) {
		t.Fatalf("expected unrelated rootB not to verify leafA even if handshake included rootA")
	}
}
