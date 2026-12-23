package mitm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/internal/policy"
)

const (
	caCertFilename = "lux_mitm_ca.crt"
	caKeyFilename  = "lux_mitm_ca.key"
	defaultCAOrg   = "Lux Local Security"
	defaultCACN    = "Lux Local MITM Root CA"
)

// CertManager manages a unique per-device ECDSA P-256 Root CA and dynamically
// mints short-lived (30d) leaf certificates with a local CRL Distribution Point
// so Windows Schannel and macOS ATS validate bumped leaves cleanly.
type CertManager struct {
	dir        string
	crlBaseURL string

	mu          sync.RWMutex
	caCert      *x509.Certificate
	caKey       crypto.Signer
	certCache   sync.Map // host (string) -> *tls.Certificate
	cachedCRL   []byte
	cachedCRLAt time.Time
}

// NewCertManager creates a CertManager storing CA material in dir.
// If an existing CA exists on disk it is loaded immediately; otherwise it is
// generated lazily via EnsureCA() or explicitly via GenerateCA().
func NewCertManager(dir string) *CertManager {
	cm := &CertManager{
		dir:        dir,
		crlBaseURL: "http://127.0.0.1:8000",
	}
	_ = cm.LoadExisting()
	return cm
}

// SetCRLBase sets the base URL (e.g. "http://127.0.0.1:8000") advertised in
// leaf cert CRLDistributionPoints and OCSPServer URIs. Clears cached leaves
// when changed so newly minted leaves advertise the active API port.
func (cm *CertManager) SetCRLBase(baseURL string) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return
	}
	cm.mu.Lock()
	if cm.crlBaseURL != baseURL {
		cm.crlBaseURL = baseURL
		cm.certCache.Range(func(k, _ any) bool {
			cm.certCache.Delete(k)
			return true
		})
	}
	cm.mu.Unlock()
}

// CertPath returns the on-disk PEM path of the per-device Root CA certificate.
func (cm *CertManager) CertPath() string {
	return filepath.Join(cm.dir, caCertFilename)
}

// KeyPath returns the on-disk PEM path of the per-device Root CA private key.
func (cm *CertManager) KeyPath() string {
	return filepath.Join(cm.dir, caKeyFilename)
}

// HasCA reports whether a Root CA certificate + key are currently loaded.
func (cm *CertManager) HasCA() bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.caCert != nil && cm.caKey != nil
}

// LoadExisting loads an existing CA from disk if present.
func (cm *CertManager) LoadExisting() error {
	certPEM, err := os.ReadFile(cm.CertPath())
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(cm.KeyPath())
	if err != nil {
		return err
	}
	caCert, caKey, err := parseCAPEM(certPEM, keyPEM)
	if err != nil {
		return err
	}
	cm.mu.Lock()
	cm.caCert = caCert
	cm.caKey = caKey
	cm.cachedCRL = nil
	cm.mu.Unlock()
	return nil
}

// EnsureCA loads the CA from disk or generates and persists a unique per-device
// ECDSA P-256 Root CA if none exists yet.
func (cm *CertManager) EnsureCA() error {
	if cm.HasCA() {
		return nil
	}
	if err := cm.LoadExisting(); err == nil {
		return nil
	}
	return cm.RegenerateCA()
}

// RegenerateCA creates a brand-new random per-device ECDSA P-256 Root CA,
// writes it to disk with 0644 (cert) / 0600 (key) permissions, and clears caches.
func (cm *CertManager) RegenerateCA() error {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating CA private key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("generating CA serial: %w", err)
	}

	now := time.Now()
	// Include a short random suffix in the CN so regenerating a CA creates a
	// clearly distinct root identity in OS trust stores.
	var idBytes [3]byte
	_, _ = rand.Read(idBytes[:])
	cn := fmt.Sprintf("%s (%s)", defaultCACN, strings.ToUpper(hex.EncodeToString(idBytes[:])))

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{defaultCAOrg},
			CommonName:   cn,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		return fmt.Errorf("creating CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return fmt.Errorf("parsing CA cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return fmt.Errorf("marshaling CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if cm.dir != "" {
		if err := os.MkdirAll(cm.dir, 0755); err != nil {
			return fmt.Errorf("creating CA dir: %w", err)
		}
		policy.ChownToSudoUser(cm.dir)
		if err := os.WriteFile(cm.CertPath(), certPEM, 0644); err != nil {
			return fmt.Errorf("writing CA cert: %w", err)
		}
		policy.ChownToSudoUser(cm.CertPath())
		if err := os.WriteFile(cm.KeyPath(), keyPEM, 0600); err != nil {
			return fmt.Errorf("writing CA key: %w", err)
		}
		policy.ChownToSudoUser(cm.KeyPath())
	}

	cm.mu.Lock()
	cm.caCert = caCert
	cm.caKey = privKey
	cm.cachedCRL = nil
	cm.cachedCRLAt = time.Time{}
	cm.certCache.Range(func(k, _ any) bool {
		cm.certCache.Delete(k)
		return true
	})
	cm.mu.Unlock()
	return nil
}

// CACertificate returns the loaded Root CA certificate, or nil if absent.
func (cm *CertManager) CACertificate() *x509.Certificate {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.caCert
}

// CACertPEM returns the PEM-encoded Root CA certificate, or nil if absent.
func (cm *CertManager) CACertPEM() []byte {
	cert := cm.CACertificate()
	if cert == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
}

// FingerprintSHA256 returns the uppercase colon-separated SHA-256 fingerprint
// of the Root CA certificate, or "" if no CA is loaded.
func (cm *CertManager) FingerprintSHA256() string {
	cert := cm.CACertificate()
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// GenerateCert mints (or returns from cache) an ECDSA P-256 leaf TLS cert for
// host, valid for 30 days with a -1h backdate and local CRL DP.
func (cm *CertManager) GenerateCert(host string) (*tls.Certificate, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "" {
		return nil, fmt.Errorf("empty host for leaf cert")
	}

	// Fast-path cache hit (re-mint if within 1h of expiry).
	if val, ok := cm.certCache.Load(host); ok {
		cached := val.(*tls.Certificate)
		if cached.Leaf != nil && time.Now().Before(cached.Leaf.NotAfter.Add(-1*time.Hour)) {
			return cached, nil
		}
		cm.certCache.Delete(host)
	}

	cm.mu.Lock()
	defer cm.mu.Unlock()

	if cm.caCert == nil || cm.caKey == nil {
		return nil, fmt.Errorf("MITM CA not initialized")
	}
	if val, ok := cm.certCache.Load(host); ok {
		cached := val.(*tls.Certificate)
		if cached.Leaf != nil && time.Now().Before(cached.Leaf.NotAfter.Add(-1*time.Hour)) {
			return cached, nil
		}
		cm.certCache.Delete(host)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating leaf key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generating leaf serial: %w", err)
	}

	org := defaultCAOrg
	if len(cm.caCert.Subject.Organization) > 0 {
		org = cm.caCert.Subject.Organization[0]
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{org},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		CRLDistributionPoints: []string{cm.crlBaseURL + "/crl.der"},
		OCSPServer:            []string{cm.crlBaseURL + "/ocsp"},
	}

	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
		parts := strings.Split(host, ".")
		if len(parts) > 2 {
			template.DNSNames = append(template.DNSNames, "*."+strings.Join(parts[1:], "."))
		}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, cm.caCert, &leafKey.PublicKey, cm.caKey)
	if err != nil {
		return nil, fmt.Errorf("signing leaf cert: %w", err)
	}
	leafCert, _ := x509.ParseCertificate(certDER)
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{certDER, cm.caCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	cm.certCache.Store(host, tlsCert)
	return tlsCert, nil
}

// BuildCRL returns a valid, signed, EMPTY CRL in DER format (refreshed every 12h).
// Windows Schannel fetches <crlBaseURL>/crl.der to satisfy revocation checks.
func (cm *CertManager) BuildCRL() ([]byte, error) {
	cm.mu.RLock()
	if cm.cachedCRL != nil && time.Since(cm.cachedCRLAt) < 12*time.Hour {
		out := append([]byte(nil), cm.cachedCRL...)
		cm.mu.RUnlock()
		return out, nil
	}
	cm.mu.RUnlock()

	cm.mu.Lock()
	defer cm.mu.Unlock()
	if cm.caCert == nil || cm.caKey == nil {
		return nil, fmt.Errorf("MITM CA not initialized")
	}
	if cm.cachedCRL != nil && time.Since(cm.cachedCRLAt) < 12*time.Hour {
		return append([]byte(nil), cm.cachedCRL...), nil
	}

	now := time.Now()
	template := &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                now.Add(-5 * time.Minute),
		NextUpdate:                now.Add(24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{},
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, cm.caCert, cm.caKey)
	if err != nil {
		return nil, fmt.Errorf("creating CRL: %w", err)
	}
	cm.cachedCRL = der
	cm.cachedCRLAt = now
	return append([]byte(nil), der...), nil
}

func parseCAPEM(certPEM, keyPEM []byte) (*x509.Certificate, crypto.Signer, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("failed to decode CA cert PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA cert: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, fmt.Errorf("failed to decode CA key PEM")
	}
	var signer crypto.Signer
	if k, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			signer = s
		}
	} else if k, err := x509.ParseECPrivateKey(keyBlock.Bytes); err == nil {
		signer = k
	} else if k, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
		signer = k
	}
	if signer == nil {
		return nil, nil, fmt.Errorf("unsupported CA private key format")
	}
	return caCert, signer, nil
}
