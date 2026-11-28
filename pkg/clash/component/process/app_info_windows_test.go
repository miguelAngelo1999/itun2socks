//go:build windows

package process

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCmsgSignerInfoHeaderLayout(t *testing.T) {
	var h cmsgSignerInfoHeader
	if unsafe.Sizeof(uintptr(0)) == 8 {
		assert.Equal(t, uintptr(40), unsafe.Sizeof(h), "64-bit CMSG_SIGNER_INFO header size")
		assert.Equal(t, uintptr(8), unsafe.Offsetof(h.Issuer), "64-bit Issuer offset")
		assert.Equal(t, uintptr(24), unsafe.Offsetof(h.SerialNumber), "64-bit SerialNumber offset")
	} else {
		assert.Equal(t, uintptr(20), unsafe.Sizeof(h), "32-bit CMSG_SIGNER_INFO header size")
		assert.Equal(t, uintptr(4), unsafe.Offsetof(h.Issuer), "32-bit Issuer offset")
		assert.Equal(t, uintptr(12), unsafe.Offsetof(h.SerialNumber), "32-bit SerialNumber offset")
	}
}

func makeTestCert(t *testing.T, subject pkix.Name, isCA bool, ekus []x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		ExtKeyUsage:           ekus,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestClassifyAuthenticodeCert(t *testing.T) {
	rootCA := makeTestCert(t, pkix.Name{
		CommonName:   "DigiCert Trusted Root G4",
		Organization: []string{"DigiCert Inc"},
	}, true, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})

	tsaCert := makeTestCert(t, pkix.Name{
		CommonName:   "DigiCert Timestamp 2024",
		Organization: []string{"DigiCert, Inc."},
	}, false, []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping})

	leafCodeSign := makeTestCert(t, pkix.Name{
		CommonName:   "Google Chrome",
		Organization: []string{"Google LLC"},
	}, false, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning})

	leafNoEKU := makeTestCert(t, pkix.Name{
		CommonName: "Internal Tool",
	}, false, nil)

	assert.Equal(t, 0, classifyAuthenticodeCert(nil))
	assert.Equal(t, 0, classifyAuthenticodeCert(rootCA), "CA cert must not be selected")
	assert.Equal(t, 0, classifyAuthenticodeCert(tsaCert), "TSA timestamp cert must not be selected")
	assert.Equal(t, 2, classifyAuthenticodeCert(leafCodeSign), "leaf code-signing cert must get highest priority")
	assert.Equal(t, 1, classifyAuthenticodeCert(leafNoEKU), "generic leaf cert should be secondary fallback")

	assert.Equal(t, "Google LLC", extractX509SignerName(leafCodeSign))
	assert.Equal(t, "Internal Tool", extractX509SignerName(leafNoEKU))
}

func TestResolveAppIdentityWindows_AsyncSignerNeverStalls(t *testing.T) {
	origLookup := lookupWindowsSignerFn
	t.Cleanup(func() {
		lookupWindowsSignerFn = origLookup
	})

	const testPath = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	appIdentityCache.Delete(testPath)
	windowsSignerInflight.Delete(testPath)
	t.Cleanup(func() {
		appIdentityCache.Delete(testPath)
		windowsSignerInflight.Delete(testPath)
	})

	gate := make(chan struct{})
	lookupWindowsSignerFn = func(p string) string {
		<-gate
		if p == testPath {
			return "Google LLC"
		}
		return ""
	}

	// First call must return immediately without blocking on the gated Authenticode lookup.
	start := time.Now()
	first := ResolveAppIdentity(testPath)
	assert.Less(t, time.Since(start), 200*time.Millisecond)
	assert.Equal(t, "chrome", first.Name)
	assert.Equal(t, "chrome.exe", first.AppId)
	assert.Equal(t, "", first.Signer)

	// Release async lookup and verify cache updates with Authenticode signer.
	close(gate)
	require.Eventually(t, func() bool {
		return ResolveAppIdentity(testPath).Signer == "Google LLC"
	}, time.Second, 5*time.Millisecond)

	final := ResolveAppIdentity(testPath)
	assert.Equal(t, "chrome", final.Name)
	assert.Equal(t, "chrome.exe", final.AppId)
	assert.Equal(t, "Google LLC", final.Signer)
}

func TestLookupWindowsAuthenticodeSigner_MissingFile(t *testing.T) {
	assert.Equal(t, "", lookupWindowsAuthenticodeSigner(`C:\Definitely\Does\Not\Exist\fake.exe`))
	assert.Equal(t, "", lookupWindowsAuthenticodeSigner(""))
}
