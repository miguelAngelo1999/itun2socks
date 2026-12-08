//go:build windows

package sysproxy

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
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
func exportProxyCACertsNativeWithExtra(bundlePath string, extraCerts []*x509.Certificate) int {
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
	if len(extraCerts) == 0 {
		if err := writeFileAtomic(bundlePath, buf.Bytes(), 0644); err != nil {
			log.Warnln("[sysproxy] exportProxyCACerts native write failed: %v", err)
			return 0
		}
		return count
	}
	for _, c := range extraCerts {
		if c == nil || len(c.Raw) == 0 {
			continue
		}
		sum := sha1.Sum(c.Raw)
		if _, dup := seen[sum]; dup {
			continue
		}
		seen[sum] = struct{}{}
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		count++
	}
	if err := writeFileAtomic(bundlePath, buf.Bytes(), 0644); err != nil {
		log.Warnln("[sysproxy] exportProxyCACerts native write failed: %v", err)
		return 0
	}
	return count
}

func appendExtraCertsToBundle(bundlePath string, extraCerts []*x509.Certificate) {
	if len(extraCerts) == 0 {
		return
	}
	existing, err := os.ReadFile(bundlePath)
	if err != nil {
		return
	}
	seen := make(map[[20]byte]bool)
	rest := existing
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			seen[sha1.Sum(blk.Bytes)] = true
		}
	}
	var buf bytes.Buffer
	buf.Write(existing)
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		buf.WriteByte('\n')
	}
	added := false
	for _, c := range extraCerts {
		if c == nil || len(c.Raw) == 0 {
			continue
		}
		sum := sha1.Sum(c.Raw)
		if seen[sum] {
			continue
		}
		seen[sum] = true
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		added = true
	}
	if added {
		_ = writeFileAtomic(bundlePath, buf.Bytes(), 0644)
	}
}

func exportProxyCACertsWithExtra(extraCerts []*x509.Certificate) string {
	bundlePath := CABundlePath()
	if bundlePath == "" {
		return ""
	}
	if err := os.MkdirAll(filepath.Dir(bundlePath), 0755); err != nil {
		log.Warnln("[sysproxy] exportProxyCACerts: mkdir failed: %v", err)
		return ""
	}

	// Fast native Win32 crypt32.dll enumeration — works on Windows 7 through
	// Windows 11 with zero PowerShell spawn (even when PowerShell is restricted
	// or still on PowerShell 2.0).
	if count := exportProxyCACertsNativeWithExtra(bundlePath, extraCerts); count > 0 {
		log.Infoln("[sysproxy] exported %d trusted CAs (Root+CA+AuthRoot) via crypt32 to %s", count, bundlePath)
		return bundlePath
	}

	// Fallback: PowerShell Cert:\ provider.
	tmpPsPath := bundlePath + ".tmp"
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
		`Set-Content -Path '` + tmpPsPath + `' -Value ($out -join "` + "`n" + `") -Encoding ascii`

	cmd := exec.Command("powershell", "-NonInteractive", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		_ = os.Remove(tmpPsPath)
		log.Warnln("[sysproxy] exportProxyCACerts: powershell export failed: %v", err)
		return ""
	}
	if fi, err := os.Stat(tmpPsPath); err != nil || fi.Size() == 0 {
		_ = os.Remove(tmpPsPath)
		log.Warnln("[sysproxy] exportProxyCACerts: empty/missing bundle")
		return ""
	}
	if err := os.Rename(tmpPsPath, bundlePath); err != nil {
		_ = os.Remove(tmpPsPath)
		log.Warnln("[sysproxy] exportProxyCACerts: rename failed: %v", err)
		return ""
	}
	appendExtraCertsToBundle(bundlePath, extraCerts)
	log.Infoln("[sysproxy] exported trusted CAs (Root+CA+AuthRoot) to %s", bundlePath)
	return bundlePath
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
	_ = k.SetStringValue("NO_PROXY", "localhost,127.0.0.1,::1,10.255.0.1")
	_ = k.SetStringValue("no_proxy", "localhost,127.0.0.1,::1,10.255.0.1")

	existingBundle := CABundlePath()
	if exists, count := countPEMCertsInFile(existingBundle); exists && count > 0 {
		for _, key := range AllCAEnvVars {
			if err := k.SetStringValue(key, existingBundle); err != nil {
				log.Debugln("[sysproxy] set %s: %v", key, err)
			}
		}
		log.Infoln("[sysproxy] CA bundle env vars (%s) → %s", strings.Join(AllCAEnvVars, ", "), existingBundle)
		go ExportCACertsAndSetEnv()
	} else if bundlePath := exportProxyCACertsWithExtra(nil); bundlePath != "" {
		for _, key := range AllCAEnvVars {
			if err := k.SetStringValue(key, bundlePath); err != nil {
				log.Debugln("[sysproxy] set %s: %v", key, err)
			}
		}
		log.Infoln("[sysproxy] CA bundle env vars (%s) → %s", strings.Join(AllCAEnvVars, ", "), bundlePath)
	}

	go broadcastEnvChange()
	log.Infoln("[sysproxy] set env proxy to %s", url)
}

func setNodeExtraCAWithExtraPlatform(extraCerts []*x509.Certificate) string {
	bundlePath := exportProxyCACertsWithExtra(extraCerts)
	if bundlePath == "" {
		return ""
	}
	k, err := openUserKey(`Environment`, registry.SET_VALUE)
	if err != nil {
		log.Warnln("[sysproxy] open user Environment key: %v", err)
		return bundlePath
	}
	defer k.Close()
	for _, key := range AllCAEnvVars {
		if err := k.SetStringValue(key, bundlePath); err != nil {
			log.Debugln("[sysproxy] set %s: %v", key, err)
		}
	}
	go broadcastEnvChange()
	log.Infoln("[sysproxy] CA bundle env vars (%s) → %s", strings.Join(AllCAEnvVars, ", "), bundlePath)
	return bundlePath
}

func ensureCAEnvVarsPlatform() bool {
	bundlePath := CABundlePath()
	exists, count := countPEMCertsInFile(bundlePath)
	if !exists || count == 0 {
		return false
	}
	k, err := openUserKey(`Environment`, registry.SET_VALUE)
	if err != nil {
		log.Warnln("[sysproxy] open user Environment key: %v", err)
		return false
	}
	defer k.Close()
	for _, key := range AllCAEnvVars {
		if err := k.SetStringValue(key, bundlePath); err != nil {
			log.Debugln("[sysproxy] set %s: %v", key, err)
		}
	}
	go broadcastEnvChange()
	return true
}

func checkCAEnvStatusPlatform() CAEnvStatus {
	bundlePath := CABundlePath()
	exists, count := countPEMCertsInFile(bundlePath)
	st := CAEnvStatus{
		BundlePath:      bundlePath,
		BundleExists:    exists,
		BundleCertCount: count,
	}
	if !exists || count == 0 {
		st.MissingEnvVars = append([]string(nil), RequiredCAEnvVars...)
		return st
	}
	userKey, uErr := openUserKey(`Environment`, registry.QUERY_VALUE)
	if uErr == nil {
		defer userKey.Close()
	}
	machineKey, mErr := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, registry.QUERY_VALUE)
	if mErr == nil {
		defer machineKey.Close()
	}
	cleanBundle := filepath.Clean(bundlePath)
	for _, key := range RequiredCAEnvVars {
		var val string
		var gErr error
		if uErr == nil {
			val, _, gErr = userKey.GetStringValue(key)
		}
		if (uErr != nil || gErr != nil || strings.TrimSpace(val) == "") && mErr == nil {
			val, _, gErr = machineKey.GetStringValue(key)
		}
		trimmed := strings.TrimSpace(val)
		if trimmed == "" || gErr != nil {
			st.MissingEnvVars = append(st.MissingEnvVars, key)
			continue
		}
		if !strings.EqualFold(filepath.Clean(trimmed), cleanBundle) {
			st.MismatchedVars = append(st.MismatchedVars, key)
		}
	}
	st.EnvConfigured = len(st.MissingEnvVars) == 0 && len(st.MismatchedVars) == 0
	return st
}

// clearNodeExtraCAPlatform removes all CA bundle env vars from the per-user env.
func clearNodeExtraCAPlatform() {
	k, err := openUserKey(`Environment`, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	for _, key := range AllCAEnvVars {
		if err := k.DeleteValue(key); err != nil && err != registry.ErrNotExist {
			log.Debugln("[sysproxy] delete %s: %v", key, err)
		}
	}
	go broadcastEnvChange()
}

// clearEnvProxyPlatform deletes proxy routing env vars and broadcasts the change.
// Valid CA bundle env vars are preserved when proxy_ca_bundle.pem exists so
// already-trusted certs stay active across off/on cycles.
func clearEnvProxyPlatform() {
	k, err := openUserKey(`Environment`, registry.SET_VALUE)
	if err != nil {
		log.Warnln("[sysproxy] open user Environment key: %v", err)
		return
	}
	defer k.Close()

	keys := append([]string{}, envProxyVars...)
	keys = append(keys, "NO_PROXY", "no_proxy")
	if exists, count := countPEMCertsInFile(CABundlePath()); !exists || count == 0 {
		keys = append(keys, AllCAEnvVars...)
	}
	keys = append(keys, "NODE_TLS_REJECT_UNAUTHORIZED", "NODE_OPTIONS")
	for _, key := range keys {
		if err := k.DeleteValue(key); err != nil && err != registry.ErrNotExist {
			log.Debugln("[sysproxy] delete %s: %v", key, err)
		}
	}

	go broadcastEnvChange()
	log.Infoln("[sysproxy] cleared env proxy vars")
}
