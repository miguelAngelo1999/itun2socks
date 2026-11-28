//go:build windows

package process

import (
	"crypto/x509"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cmsgSignerInfoParam    = 6 // CMSG_SIGNER_INFO_PARAM
	maxAuthenticodeMsgSize = 1 << 20

	oidOrganizationName = "2.5.4.10" // szOID_ORGANIZATION_NAME
	oidCommonName       = "2.5.4.3"  // szOID_COMMON_NAME
)

// cmsgSignerInfoHeader matches the leading fields of Win32 CMSG_SIGNER_INFO
// (wincrypt.h) on both 32-bit and 64-bit Windows.
type cmsgSignerInfoHeader struct {
	Version      uint32
	Issuer       windows.CertNameBlob
	SerialNumber windows.CryptIntegerBlob
}

var (
	crypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procCryptMsgGetParam = crypt32.NewProc("CryptMsgGetParam")
	procCryptMsgClose    = crypt32.NewProc("CryptMsgClose")

	windowsSignerInflight sync.Map // cacheKey (string) -> struct{}
	lookupWindowsSignerFn = lookupWindowsAuthenticodeSigner
)

func resolveAppIdentityPlatform(procPath string) AppIdentity {
	base := baseExecutableName(procPath)
	clean := base
	if strings.HasSuffix(strings.ToLower(base), ".exe") && len(base) > 4 {
		clean = base[:len(base)-4]
	}
	id := AppIdentity{
		Name:  clean,
		AppId: strings.ToLower(base),
	}

	cacheKey := strings.TrimSpace(procPath)
	if cacheKey != "" {
		// Populate Windows Authenticode signer asynchronously so the first
		// TLS/CONNECT handshake never stalls on PE disk I/O or PKCS#7 parsing.
		if _, loaded := windowsSignerInflight.LoadOrStore(cacheKey, struct{}{}); !loaded {
			go func(key, target string, baseID AppIdentity) {
				defer windowsSignerInflight.Delete(key)
				signer := strings.TrimSpace(lookupWindowsSignerFn(target))
				if signer == "" {
					return
				}
				// Wait briefly for ResolveAppIdentity to commit the initial cache entry
				// so a fast async completion cannot be overwritten by the caller's Store.
				var merged AppIdentity
				found := false
				for i := 0; i < 20; i++ {
					if v, ok := appIdentityCache.Load(key); ok {
						merged = v.(AppIdentity)
						found = true
						break
					}
					if i < 5 {
						runtime.Gosched()
					} else {
						time.Sleep(time.Millisecond)
					}
				}
				if !found {
					merged = baseID
				}
				merged.Signer = signer
				appIdentityCache.Store(key, merged)
			}(cacheKey, cacheKey, id)
		}
	}

	return id
}

// lookupWindowsAuthenticodeSigner extracts the leaf Authenticode code-signing
// certificate's Organization (O) or Common Name (CN) from a signed PE binary
// using pure Go lazy crypt32.dll calls (Win7-Win11 compatible).
func lookupWindowsAuthenticodeSigner(exePath string) string {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return ""
	}
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return ""
	}

	var (
		encoding    uint32
		contentType uint32
		formatType  uint32
		hStore      windows.Handle
		hMsg        windows.Handle
	)
	err = windows.CryptQueryObject(
		windows.CERT_QUERY_OBJECT_FILE,
		unsafe.Pointer(pathPtr),
		windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
		windows.CERT_QUERY_FORMAT_FLAG_BINARY,
		0,
		&encoding,
		&contentType,
		&formatType,
		&hStore,
		&hMsg,
		nil,
	)
	runtime.KeepAlive(pathPtr)
	if err != nil || hStore == 0 {
		if hStore != 0 {
			_ = windows.CertCloseStore(hStore, 0)
		}
		if hMsg != 0 {
			cryptMsgClose(hMsg)
		}
		return ""
	}
	defer windows.CertCloseStore(hStore, 0)
	if hMsg != 0 {
		defer cryptMsgClose(hMsg)
	}

	// Primary path (KB323809): query PKCS#7 CMSG_SIGNER_INFO to locate the
	// exact leaf signer certificate by Issuer + SerialNumber.
	if hMsg != 0 {
		if signer := findSignerNameFromMsg(hStore, hMsg); signer != "" {
			return signer
		}
	}

	// Fallback path: enumerate embedded certs in the PKCS#7 store and pick
	// the leaf code-signing cert (skipping root/intermediate CAs and TSA certs).
	return findLeafSignerNameFromStore(hStore)
}

func cryptMsgGetParam(hMsg windows.Handle, paramType uint32, index uint32, data *byte, size *uint32) bool {
	r, _, _ := procCryptMsgGetParam.Call(
		uintptr(hMsg),
		uintptr(paramType),
		uintptr(index),
		uintptr(unsafe.Pointer(data)),
		uintptr(unsafe.Pointer(size)),
	)
	return r != 0
}

func cryptMsgClose(hMsg windows.Handle) {
	if hMsg != 0 {
		procCryptMsgClose.Call(uintptr(hMsg))
	}
}

func findSignerNameFromMsg(hStore, hMsg windows.Handle) string {
	var size uint32
	if !cryptMsgGetParam(hMsg, cmsgSignerInfoParam, 0, nil, &size) {
		return ""
	}
	minSize := uint32(unsafe.Sizeof(cmsgSignerInfoHeader{}))
	if size < minSize || size > maxAuthenticodeMsgSize {
		return ""
	}
	buf := make([]byte, size)
	if !cryptMsgGetParam(hMsg, cmsgSignerInfoParam, 0, &buf[0], &size) {
		return ""
	}
	header := (*cmsgSignerInfoHeader)(unsafe.Pointer(&buf[0]))
	searchInfo := windows.CertInfo{
		Issuer:       header.Issuer,
		SerialNumber: header.SerialNumber,
	}
	certCtx, err := windows.CertFindCertificateInStore(
		hStore,
		windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING,
		0,
		windows.CERT_FIND_SUBJECT_CERT,
		unsafe.Pointer(&searchInfo),
		nil,
	)
	runtime.KeepAlive(buf)
	if err != nil || certCtx == nil {
		return ""
	}
	defer windows.CertFreeCertificateContext(certCtx)
	return extractCertSignerName(certCtx)
}

func findLeafSignerNameFromStore(hStore windows.Handle) string {
	var bestPriority int
	var bestName string
	var prev *windows.CertContext
	for {
		cert, err := windows.CertEnumCertificatesInStore(hStore, prev)
		if err != nil || cert == nil {
			break
		}
		prev = cert

		if cert.EncodedCert == nil || cert.Length == 0 {
			continue
		}
		der := unsafe.Slice(cert.EncodedCert, cert.Length)
		parsed, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			continue
		}
		prio := classifyAuthenticodeCert(parsed)
		if prio <= bestPriority {
			continue
		}
		name := extractCertSignerName(cert)
		if name == "" {
			name = extractX509SignerName(parsed)
		}
		if name != "" {
			bestPriority = prio
			bestName = name
			if bestPriority >= 2 {
				_ = windows.CertFreeCertificateContext(cert)
				break
			}
		}
	}
	return bestName
}

// classifyAuthenticodeCert ranks candidate certificates from an Authenticode
// PKCS#7 bag:
//   - 0: skip (CA certificate or Timestamp Authority certificate)
//   - 1: non-CA, non-TSA leaf certificate without explicit CodeSigning EKU
//   - 2: leaf certificate with explicit ExtKeyUsageCodeSigning
func classifyAuthenticodeCert(cert *x509.Certificate) int {
	if cert == nil || cert.IsCA {
		return 0
	}
	hasCodeSigning := false
	hasTimeStamping := false
	for _, eku := range cert.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageCodeSigning:
			hasCodeSigning = true
		case x509.ExtKeyUsageTimeStamping:
			hasTimeStamping = true
		}
	}
	if hasTimeStamping && !hasCodeSigning {
		return 0
	}
	if hasCodeSigning {
		return 2
	}
	return 1
}

func extractCertSignerName(certCtx *windows.CertContext) string {
	if certCtx == nil {
		return ""
	}
	if org := certGetNameString(certCtx, windows.CERT_NAME_ATTR_TYPE, oidOrganizationName); org != "" {
		return org
	}
	if cn := certGetNameString(certCtx, windows.CERT_NAME_ATTR_TYPE, oidCommonName); cn != "" {
		return cn
	}
	return certGetNameString(certCtx, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, "")
}

func certGetNameString(certCtx *windows.CertContext, nameType uint32, attrOID string) string {
	var typePara unsafe.Pointer
	var oidBytes []byte
	if attrOID != "" {
		oidBytes = append([]byte(attrOID), 0)
		typePara = unsafe.Pointer(&oidBytes[0])
	}
	n := windows.CertGetNameString(certCtx, nameType, 0, typePara, nil, 0)
	runtime.KeepAlive(oidBytes)
	if n <= 1 {
		return ""
	}
	buf := make([]uint16, n)
	n2 := windows.CertGetNameString(certCtx, nameType, 0, typePara, &buf[0], n)
	runtime.KeepAlive(oidBytes)
	if n2 <= 1 {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(buf[:n2]))
}

func extractX509SignerName(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, org := range cert.Subject.Organization {
		if s := strings.TrimSpace(org); s != "" {
			return s
		}
	}
	if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
		return cn
	}
	for _, ou := range cert.Subject.OrganizationalUnit {
		if s := strings.TrimSpace(ou); s != "" {
			return s
		}
	}
	return ""
}
