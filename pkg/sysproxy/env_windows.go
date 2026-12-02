//go:build windows

package sysproxy

import (
	"bytes"
	"crypto/sha1"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/pkg/log"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Windows broadcasts environment changes to running processes via a
// WM_SETTINGCHANGE message to all top-level windows. New processes (a freshly
// launched cmd, PowerShell, node, pip, git, curl…) inherit the updated
// HKCU\Environment block; already-running shells do not until relaunched.
var (
	user32              = syscall.NewLazyDLL("user32.dll")
	procSendMessageTime = user32.NewProc("SendMessageTimeoutW")

	crypt32                     = windows.NewLazySystemDLL("crypt32.dll")
	procCertOpenStore           = crypt32.NewProc("CertOpenStore")
	procCertCloseStore          = crypt32.NewProc("CertCloseStore")
	procCertEnumCertsInStore    = crypt32.NewProc("CertEnumCertificatesInStore")
)

const (
	certStoreProvSystemW        = 10
	certStoreOpenExistingFlag   = 0x00004000
	certStoreReadOnlyFlag       = 0x00008000
	certSystemStoreCurrentUser  = 1 << 16
	certSystemStoreLocalMachine = 2 << 16
	x509ASNAndPkcs7Encoding     = 0x00010001
)

type winCertContext struct {
	CertEncodingType uint32
	EncodedCert      *byte
	Length           uint32
	CertInfo         uintptr
	Store            uintptr
}

const (
	hwndBroadcast   = 0xffff
	wmSettingChange = 0x001A
	smtoAbortIfHung = 0x0002
)

// broadcastEnvChange notifies the shell that HKCU\Environment changed so new
// processes pick up the new proxy variables without a logoff.
func broadcastEnvChange() {
	envPtr, _ := syscall.UTF16PtrFromString("Environment")
	_, _, _ = procSendMessageTime.Call(
		uintptr(hwndBroadcast),
		uintptr(wmSettingChange),
		0,
		uintptr(unsafe.Pointer(envPtr)),
		uintptr(smtoAbortIfHung),
		uintptr(5000),
		0,
	)
}

// exportProxyCACerts dumps the Windows trusted CA stores to a PEM bundle so
// Node.js (which ships its own CA list and ignores the Windows store) can trust
// a corporate proxy's MITM CA via NODE_EXTRA_CA_CERTS. Returns "" on failure.
//
// It enumerates, in BOTH the CurrentUser and LocalMachine locations:
//   - Root     : trusted root CAs (where most installers, incl. lux, place a CA)
//   - CA       : intermediate CAs — some proxy MITM setups install their CA here
//   - AuthRoot : the auto-updated third-party root store
// Scanning all three (not just Root) is what guarantees the proxy's CA is
// captured regardless of which store it landed in. Certs are de-duplicated by
// thumbprint so a cert present in several stores is emitted once.
func exportProxyCACertsNative(bundlePath string) int {
	if procCertOpenStore.Find() != nil || procCertEnumCertsInStore.Find() != nil || procCertCloseStore.Find() != nil {
		return 0
	}
	seen := make(map[[20]byte]struct{})
	var buf bytes.Buffer
	locations := []uint32{certSystemStoreCurrentUser, certSystemStoreLocalMachine}
	stores := []string{"Root", "CA", "AuthRoot"}
	count := 0

	for _, loc := range locations {
		for _, storeName := range stores {
			namePtr, err := windows.UTF16PtrFromString(storeName)
			if err != nil {
				continue
			}
			flags := loc | certStoreOpenExistingFlag | certStoreReadOnlyFlag
			hStore, _, _ := procCertOpenStore.Call(
				uintptr(certStoreProvSystemW),
				uintptr(x509ASNAndPkcs7Encoding),
				0,
				uintptr(flags),
				uintptr(unsafe.Pointer(namePtr)),
			)
			if hStore == 0 {
				continue
			}
			var prev uintptr
			for {
				ctxPtr, _, _ := procCertEnumCertsInStore.Call(hStore, prev)
				if ctxPtr == 0 {
					break
				}
				prev = ctxPtr
				ctx := (*winCertContext)(unsafe.Pointer(ctxPtr))
				if ctx.EncodedCert == nil || ctx.Length == 0 || ctx.Length > 1<<20 {
					continue
				}
				raw := unsafe.Slice(ctx.EncodedCert, ctx.Length)
				sum := sha1.Sum(raw)
				if _, dup := seen[sum]; dup {
					continue
				}
				seen[sum] = struct{}{}
				_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: raw})
				count++
			}
			_, _, _ = procCertCloseStore.Call(hStore, 0)
		}
	}

	if count == 0 || buf.Len() == 0 {
		return 0
	}
	if err := os.WriteFile(bundlePath, buf.Bytes(), 0644); err != nil {
		log.Warnln("[sysproxy] exportProxyCACerts native write failed: %v", err)
		return 0
	}
	return count
}

func exportProxyCACerts() string {
	bundlePath := filepath.Join(constants.Path.HomeDir(), "proxy_ca_bundle.pem")
	if err := os.MkdirAll(filepath.Dir(bundlePath), 0755); err != nil {
		log.Warnln("[sysproxy] exportProxyCACerts: mkdir failed: %v", err)
		return ""
	}

	// Fast native Win32 crypt32.dll enumeration — works on Windows 7 through
	// Windows 11 with zero PowerShell spawn (even when PowerShell is restricted
	// or still on PowerShell 2.0).
	if count := exportProxyCACertsNative(bundlePath); count > 0 {
		log.Infoln("[sysproxy] exported %d trusted CAs (Root+CA+AuthRoot) via crypt32 to %s", count, bundlePath)
		return bundlePath
	}

	// Fallback: PowerShell Cert:\ provider.
	ps := `$ErrorActionPreference='SilentlyContinue';` +
		`$seen=@{};$out=@();` +
		`foreach($loc in 'CurrentUser','LocalMachine'){` +
		`  foreach($store in 'Root','CA','AuthRoot'){` +
		`    foreach($c in Get-ChildItem "Cert:\$loc\$store"){` +
		`      if($seen.ContainsKey($c.Thumbprint)){continue};` +
		`      $seen[$c.Thumbprint]=$true;` +
		`      $b=[Convert]::ToBase64String($c.RawData,'InsertLineBreaks');` +
		`      $out += "-----BEGIN CERTIFICATE-----`+"`n"+`$b`+"`n"+`-----END CERTIFICATE-----"` +
		`    }` +
		`  }` +
		`};` +
		`Set-Content -Path '` + bundlePath + `' -Value ($out -join "` + "`n" + `") -Encoding ascii`

	cmd := exec.Command("powershell", "-NonInteractive", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		log.Warnln("[sysproxy] exportProxyCACerts: powershell export failed: %v", err)
		return ""
	}
	if fi, err := os.Stat(bundlePath); err != nil || fi.Size() == 0 {
		log.Warnln("[sysproxy] exportProxyCACerts: empty/missing bundle")
		return ""
	}
	log.Infoln("[sysproxy] exported trusted CAs (Root+CA+AuthRoot) to %s", bundlePath)
	return bundlePath
}

// caBundleEnvVars lists the CA bundle environment variables set to
// proxy_ca_bundle.pem so Node/Electron, OpenSSL/Go, Python requests, and curl
// all trust the OS root store (including corporate proxy CAs and Lux MITM CA).
var caBundleEnvVars = []string{
	"NODE_EXTRA_CA_CERTS",
	"SSL_CERT_FILE",
	"REQUESTS_CA_BUNDLE",
	"CURL_CA_BUNDLE",
}

// setEnvProxyPlatform writes the proxy env vars (and CA bundle env vars) into
// the persistent per-user environment (HKCU\Environment) and broadcasts the
// change so CLI tools launched afterwards route through lux.
func setEnvProxyPlatform(addr string) {
	url := "http://" + addr
	k, err := openUserKey(`Environment`, registry.SET_VALUE)
	if err != nil {
		log.Warnln("[sysproxy] open user Environment key: %v", err)
		return
	}
	defer k.Close()

	for _, key := range envProxyVars {
		if err := k.SetStringValue(key, url); err != nil {
			log.Debugln("[sysproxy] set %s: %v", key, err)
		}
	}
	// Never proxy loopback/link-local so lux's own health checks and local
	// services keep working.
	_ = k.SetStringValue("NO_PROXY", "localhost,127.0.0.1,::1")
	_ = k.SetStringValue("no_proxy", "localhost,127.0.0.1,::1")

	if bundlePath := exportProxyCACerts(); bundlePath != "" {
		for _, key := range caBundleEnvVars {
			if err := k.SetStringValue(key, bundlePath); err != nil {
				log.Debugln("[sysproxy] set %s: %v", key, err)
			}
		}
		log.Infoln("[sysproxy] CA bundle env vars (%s) → %s", strings.Join(caBundleEnvVars, ", "), bundlePath)
	}

	go broadcastEnvChange()
	log.Infoln("[sysproxy] set env proxy to %s", url)
}

// setNodeExtraCAPlatform exports all system-trusted CAs into the PEM bundle and
// points CA bundle env vars (Node/Python/OpenSSL/curl) at it (persistent
// per-user env). Called on every mode's connect so non-WinINET tools trust
// everything the OS trusts.
func setNodeExtraCAPlatform() {
	bundlePath := exportProxyCACerts()
	if bundlePath == "" {
		return
	}
	k, err := openUserKey(`Environment`, registry.SET_VALUE)
	if err != nil {
		log.Warnln("[sysproxy] open user Environment key: %v", err)
		return
	}
	defer k.Close()
	for _, key := range caBundleEnvVars {
		if err := k.SetStringValue(key, bundlePath); err != nil {
			log.Debugln("[sysproxy] set %s: %v", key, err)
		}
	}
	go broadcastEnvChange()
	log.Infoln("[sysproxy] CA bundle env vars (%s) → %s", strings.Join(caBundleEnvVars, ", "), bundlePath)
}

// clearNodeExtraCAPlatform removes all CA bundle env vars from the per-user env.
func clearNodeExtraCAPlatform() {
	k, err := openUserKey(`Environment`, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	for _, key := range caBundleEnvVars {
		if err := k.DeleteValue(key); err != nil && err != registry.ErrNotExist {
			log.Debugln("[sysproxy] delete %s: %v", key, err)
		}
	}
	go broadcastEnvChange()
}

// clearEnvProxyPlatform deletes the env vars set by setEnvProxyPlatform and
// broadcasts the change.
func clearEnvProxyPlatform() {
	k, err := openUserKey(`Environment`, registry.SET_VALUE)
	if err != nil {
		log.Warnln("[sysproxy] open user Environment key: %v", err)
		return
	}
	defer k.Close()

	keys := append([]string{}, envProxyVars...)
	keys = append(keys, "NO_PROXY", "no_proxy")
	keys = append(keys, caBundleEnvVars...)
	keys = append(keys, "NODE_TLS_REJECT_UNAUTHORIZED", "NODE_OPTIONS")
	for _, key := range keys {
		if err := k.DeleteValue(key); err != nil && err != registry.ErrNotExist {
			log.Debugln("[sysproxy] delete %s: %v", key, err)
		}
	}

	go broadcastEnvChange()
	log.Infoln("[sysproxy] cleared env proxy and CA trust vars")
}
