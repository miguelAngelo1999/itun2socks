//go:build darwin && !ios

package sysproxy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestLooksLikeDeviceName(t *testing.T) {
	devices := []string{"en0", "en1", "utun3", "bridge0", "awdl0", "llw0", "anpi1"}
	for _, d := range devices {
		if !looksLikeDeviceName(d) {
			t.Errorf("%q should be recognised as a device name", d)
		}
	}
	services := []string{"Wi-Fi", "Ethernet", "Thunderbolt Bridge", "USB 10/100/1000 LAN", "iPhone USB"}
	for _, s := range services {
		if looksLikeDeviceName(s) {
			t.Errorf("%q is a service name, not a device", s)
		}
	}
}

// A service name supplied by the caller is used verbatim.
func TestResolveServiceNameKeepsServiceName(t *testing.T) {
	got, err := resolveServiceName("Wi-Fi")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "Wi-Fi" {
		t.Errorf("got %q, want Wi-Fi", got)
	}
}

// An empty value is what Setting.HijackDns.NetworkService holds unless DNS
// hijacking was configured, and it made networksetup exit 4.
func TestResolveServiceNameFillsInEmpty(t *testing.T) {
	got, err := resolveServiceName("")
	if err != nil {
		t.Skipf("no active network service on this host: %v", err)
	}
	if got == "" {
		t.Error("resolved to an empty service name")
	}
	if looksLikeDeviceName(got) {
		t.Errorf("resolved to a device name %q; networksetup needs a service name", got)
	}
	t.Logf("resolved to %q", got)
}

// A device name must be translated rather than passed through.
func TestResolveServiceNameTranslatesDeviceName(t *testing.T) {
	got, err := resolveServiceName("en0")
	if err != nil {
		t.Skipf("no active network service on this host: %v", err)
	}
	if got == "en0" {
		t.Error("en0 was passed through; networksetup rejects device names with exit 4")
	}
	t.Logf("en0 resolved to %q", got)
}

func TestParseDarwinTrustSettingsXML(t *testing.T) {
	plistXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>trustList</key>
	<dict>
		<key>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</key>
		<dict>
			<key>modDate</key>
			<date>2026-01-01T00:00:00Z</date>
		</dict>
		<key>BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB</key>
		<dict>
			<key>trustSettings</key>
			<array/>
		</dict>
		<key>CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC</key>
		<dict>
			<key>trustSettings</key>
			<array>
				<dict>
					<key>kSecTrustSettingsPolicyName</key>
					<string>sslServer</string>
				</dict>
			</array>
		</dict>
		<key>DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD</key>
		<dict>
			<key>trustSettings</key>
			<array>
				<dict>
					<key>kSecTrustSettingsPolicyName</key>
					<string>sslServer</string>
					<key>kSecTrustSettingsResult</key>
					<integer>2</integer>
				</dict>
			</array>
		</dict>
		<key>EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE</key>
		<dict>
			<key>trustSettings</key>
			<array>
				<dict>
					<key>kSecTrustSettingsPolicyName</key>
					<string>sslServer</string>
					<key>kSecTrustSettingsPolicyString</key>
					<string>mail.example.com</string>
					<key>kSecTrustSettingsResult</key>
					<integer>2</integer>
				</dict>
			</array>
		</dict>
		<key>FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF</key>
		<dict>
			<key>trustSettings</key>
			<array>
				<dict>
					<key>kSecTrustSettingsPolicyName</key>
					<string>CodeSigning</string>
					<key>kSecTrustSettingsResult</key>
					<integer>1</integer>
				</dict>
			</array>
		</dict>
		<key>1111111111111111111111111111111111111111</key>
		<dict>
			<key>trustSettings</key>
			<array>
				<dict>
					<key>kSecTrustSettingsPolicyName</key>
					<string>sslServer</string>
					<key>kSecTrustSettingsResult</key>
					<integer>1</integer>
				</dict>
				<dict>
					<key>kSecTrustSettingsPolicyName</key>
					<string>sslServer</string>
					<key>kSecTrustSettingsResult</key>
					<integer>3</integer>
				</dict>
			</array>
		</dict>
		<key>2222222222222222222222222222222222222222</key>
		<dict>
			<key>trustSettings</key>
			<array>
				<dict>
					<key>kSecTrustSettingsPolicyName</key>
					<string>sslServer</string>
					<key>kSecTrustSettingsResult</key>
					<integer>4</integer>
				</dict>
			</array>
		</dict>
	</dict>
</dict>
</plist>`)

	trusted, denied := parseDarwinTrustSettingsXML(plistXML)

	for _, id := range []string{
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
		"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
		"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
	} {
		if !trusted[id] {
			t.Errorf("expected %s to be trusted", id)
		}
		if denied[id] {
			t.Errorf("did not expect %s to be denied", id)
		}
	}

	for _, id := range []string{
		"EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
		"2222222222222222222222222222222222222222",
	} {
		if trusted[id] {
			t.Errorf("did not expect %s to be trusted as general SSL CA", id)
		}
		if denied[id] {
			t.Errorf("did not expect %s to be denied", id)
		}
	}

	const denyID = "1111111111111111111111111111111111111111"
	if trusted[denyID] || !denied[denyID] {
		t.Errorf("expected %s to be denied (not trusted): trusted=%v denied=%v", denyID, trusted[denyID], denied[denyID])
	}
}

func makeTestCert(t *testing.T, cn string, isCA bool, notAfter time.Time, signer *x509.Certificate, signerKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen key %s: %v", cn, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	parent := tmpl
	parentKey := key
	if signer != nil && signerKey != nil {
		parent = signer
		parentKey = signerKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create cert %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert %s: %v", cn, err)
	}
	return cert, key
}

func TestFilterTrustedDarwinCerts(t *testing.T) {
	now := time.Now()
	future := now.Add(48 * time.Hour)
	past := now.Add(-time.Minute)

	appleRoot, _ := makeTestCert(t, "Apple Built-In Root", true, future, nil, nil)
	osTrustedRoot, osTrustedKey := makeTestCert(t, "OS Trusted Root", true, future, nil, nil)
	osTrustedInter, _ := makeTestCert(t, "OS Trusted Intermediate", true, future, osTrustedRoot, osTrustedKey)
	userTrustedRoot, userTrustedKey := makeTestCert(t, "User Trusted Root", true, future, nil, nil)
	userTrustedInter, _ := makeTestCert(t, "User Trusted Intermediate", true, future, userTrustedRoot, userTrustedKey)
	untrustedRoot, untrustedKey := makeTestCert(t, "Untrusted Self-Signed Root", true, future, nil, nil)
	untrustedInter, _ := makeTestCert(t, "Untrusted Intermediate", true, future, untrustedRoot, untrustedKey)
	deniedRoot, _ := makeTestCert(t, "Denied Root", true, future, nil, nil)
	expiredRoot, _ := makeTestCert(t, "Expired Trusted Root", true, past, nil, nil)
	leafCert, _ := makeTestCert(t, "leaf.example.com", false, future, osTrustedRoot, osTrustedKey)

	osTrustedFP := certSHA1Hex(osTrustedRoot)
	deniedFP := certSHA1Hex(deniedRoot)
	userTrustedFP := certSHA1Hex(userTrustedRoot)
	expiredFP := certSHA1Hex(expiredRoot)

	got := filterTrustedDarwinCerts(
		[]*x509.Certificate{appleRoot},
		[]*x509.Certificate{
			osTrustedRoot,
			osTrustedInter,
			userTrustedRoot,
			userTrustedInter,
			untrustedRoot,
			untrustedInter,
			deniedRoot,
			expiredRoot,
			leafCert,
		},
		map[string]bool{userTrustedFP: true},
		map[string]bool{deniedFP: true},
		now,
		func(c *x509.Certificate) bool {
			fp := certSHA1Hex(c)
			return fp == osTrustedFP || fp == deniedFP || fp == expiredFP
		},
	)

	kept := make(map[string]bool)
	for _, c := range got {
		kept[certSHA1Hex(c)] = true
	}

	mustKeep := []*x509.Certificate{appleRoot, osTrustedRoot, osTrustedInter, userTrustedRoot, userTrustedInter}
	for _, c := range mustKeep {
		if !kept[certSHA1Hex(c)] {
			t.Errorf("expected %q to be kept in filtered bundle", c.Subject.CommonName)
		}
	}

	mustDrop := []*x509.Certificate{untrustedRoot, untrustedInter, deniedRoot, expiredRoot, leafCert}
	for _, c := range mustDrop {
		if kept[certSHA1Hex(c)] {
			t.Errorf("expected %q to be excluded from filtered bundle", c.Subject.CommonName)
		}
	}
}

func TestCAEnvVarListsIncludeNodeAndRuntimes(t *testing.T) {
	needAll := map[string]bool{
		"NODE_EXTRA_CA_CERTS":     false,
		"SSL_CERT_FILE":           false,
		"REQUESTS_CA_BUNDLE":      false,
		"CURL_CA_BUNDLE":          false,
		"AGY_CA_CERT":             false,
		"AGY_LLM_GATEWAY_CA_CERT": false,
		"DENO_CERT":               false,
		"AWS_CA_BUNDLE":           false,
	}
	for _, k := range AllCAEnvVars {
		if _, ok := needAll[k]; ok {
			needAll[k] = true
		}
	}
	for k, seen := range needAll {
		if !seen {
			t.Errorf("AllCAEnvVars missing %s", k)
		}
	}
	needReq := map[string]bool{
		"NODE_EXTRA_CA_CERTS": false,
		"SSL_CERT_FILE":       false,
		"REQUESTS_CA_BUNDLE":  false,
		"CURL_CA_BUNDLE":      false,
		"AGY_CA_CERT":         false,
	}
	for _, k := range RequiredCAEnvVars {
		if _, ok := needReq[k]; ok {
			needReq[k] = true
		}
	}
	for k, seen := range needReq {
		if !seen {
			t.Errorf("RequiredCAEnvVars missing %s", k)
		}
	}
}

func TestFilterTrustedDarwinCerts_KeepsAdminTrustedAndExcludesDenied(t *testing.T) {
	now := time.Now()
	future := now.Add(48 * time.Hour)

	appleRoot, _ := makeTestCert(t, "Apple Built-In", true, future, nil, nil)
	adminRoot, _ := makeTestCert(t, "Admin Trusted Long Root", true, future, nil, nil)
	adminDenied, _ := makeTestCert(t, "Admin Explicitly Denied", true, future, nil, nil)

	adminRootFP := certSHA1Hex(adminRoot)
	adminDeniedFP := certSHA1Hex(adminDenied)

	// Simulate merged admin-domain + user-domain trust map where adminTrusted
	// CAs are included even when isOSTrusted callback returns false.
	got := filterTrustedDarwinCerts(
		[]*x509.Certificate{appleRoot},
		[]*x509.Certificate{adminRoot, adminDenied},
		map[string]bool{adminRootFP: true},
		map[string]bool{adminDeniedFP: true},
		now,
		func(_ *x509.Certificate) bool { return false },
	)

	kept := make(map[string]bool)
	for _, c := range got {
		kept[certSHA1Hex(c)] = true
	}
	if !kept[adminRootFP] {
		t.Errorf("expected admin-trusted root to be preserved in bundle")
	}
	if kept[adminDeniedFP] {
		t.Errorf("expected denied cert to be excluded from bundle")
	}
}
