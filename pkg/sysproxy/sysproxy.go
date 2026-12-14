package sysproxy

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/igoogolx/itun2socks/internal/constants"
)

// extraBypass holds OS-proxy exception entries derived from the user's DIRECT
// rules. Set() stores them here and the per-OS SetWebProxy reads them when
// building the exception list, so a DIRECT rule for a LAN device also makes the
// browser bypass the proxy for it (not just lux_core's internal routing).
var (
	extraBypassMux sync.RWMutex
	extraBypass    []string
)

// SetExtraBypass records the bypass entries to merge into the OS exception list
// on the next Set(). Call before Set().
func SetExtraBypass(entries []string) {
	extraBypassMux.Lock()
	extraBypass = append([]string(nil), entries...)
	extraBypassMux.Unlock()
}

func getExtraBypass() []string {
	extraBypassMux.RLock()
	defer extraBypassMux.RUnlock()
	return append([]string(nil), extraBypass...)
}

func Set(addr string, activeInterface string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	// Set the proxy on ALL active network services (Wi-Fi, USB Ethernet, etc.),
	// not just the one behind the default route. Otherwise plugging in a USB
	// ethernet adapter — or any service that isn't the current default — never
	// gets the proxy. getAllNetworkServices() returns nil on non-macOS (and if
	// networksetup fails), so those platforms fall back to the single-interface
	// call, which is correct: on Windows SetWebProxy ignores the interface and
	// sets the system-wide WinINET proxy anyway.
	services := getAllNetworkServices()
	if len(services) == 0 {
		if err := SetWebProxy(host, port, activeInterface); err != nil {
			return err
		}
	} else {
		for _, svc := range services {
			// Ignore per-service errors — some services don't support a proxy.
			_ = SetWebProxy(host, port, svc)
		}
	}
	setEnvProxy(addr)
	// Exempt all UWP apps from network isolation so they can reach the local proxy.
	go applyUWPLoopbackExemptions()
	return nil
}

func Clear(activeInterface string) error {
	clearEnvProxy()
	// Intentionally preserve UWP loopback exemptions on normal disconnect/reconnect
	// so other apps aren't broken and reconnects never race with `-c`.
	clearUWPLoopbackExemptions()
	// Clear the proxy on ALL active network services (mirror of Set).
	services := getAllNetworkServices()
	if len(services) == 0 {
		return DisableWebProxy(activeInterface)
	}
	for _, svc := range services {
		_ = DisableWebProxy(svc)
	}
	return nil
}

// envProxyVars is the canonical list of proxy env vars lux sets so that CLI
// tools (curl, git, pip, npm/node, wget, etc.) route through the local proxy.
// Both upper- and lower-case forms are set because different tools read
// different cases (curl reads lower, many others read upper).
var envProxyVars = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
	"http_proxy", "https_proxy", "all_proxy",
}

// setEnvProxy injects HTTP(S)_PROXY/ALL_PROXY and Node.js CA vars into the
// session environment. The mechanism is OS-specific (launchctl on macOS,
// HKCU\Environment + WM_SETTINGCHANGE on Windows) and lives in the per-OS
// files; this just delegates.
func setEnvProxy(addr string) {
	setEnvProxyPlatform(addr)
}

// clearEnvProxy removes the env vars set by setEnvProxy.
func clearEnvProxy() {
	clearEnvProxyPlatform()
}

// RequiredCAEnvVars lists the core environment variables that Node.js,
// Electron, OpenSSL, Go, Python requests, curl, and Antigravity read to trust custom CAs.
var RequiredCAEnvVars = []string{
	"NODE_EXTRA_CA_CERTS",
	"SSL_CERT_FILE",
	"REQUESTS_CA_BUNDLE",
	"CURL_CA_BUNDLE",
	"AGY_CA_CERT",
}

// AllCAEnvVars lists all CA bundle environment variables Lux populates so
// Node/Electron, OpenSSL/Go, Python, curl, Antigravity, Deno, and AWS CLI trust OS roots.
var AllCAEnvVars = []string{
	"NODE_EXTRA_CA_CERTS",
	"SSL_CERT_FILE",
	"REQUESTS_CA_BUNDLE",
	"CURL_CA_BUNDLE",
	"AGY_CA_CERT",
	"AGY_LLM_GATEWAY_CA_CERT",
	"DENO_CERT",
	"AWS_CA_BUNDLE",
}

// CAEnvStatus summarizes the state of proxy_ca_bundle.pem and the OS session
// environment variables consumed by Node.js/Electron/Python/curl runtimes.
type CAEnvStatus struct {
	BundlePath      string   `json:"bundlePath"`
	BundleExists    bool     `json:"bundleExists"`
	BundleCertCount int      `json:"bundleCertCount"`
	EnvConfigured   bool     `json:"envConfigured"`
	MissingEnvVars  []string `json:"missingEnvVars,omitempty"`
	MismatchedVars  []string `json:"mismatchedVars,omitempty"`
}

// CABundlePath returns the canonical path to Lux's combined proxy CA bundle.
func CABundlePath() string {
	home := constants.Path.HomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, "proxy_ca_bundle.pem")
}

func countPEMCertsInFile(path string) (bool, int) {
	if path == "" {
		return false, 0
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return false, 0
	}
	count := 0
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			count++
		}
	}
	return true, count
}

// ExportCACertsAndSetEnv exports OS-trusted CAs into proxy_ca_bundle.pem and
// points AllCAEnvVars at it on EVERY proxy mode (System/Mixed/TUN).
func ExportCACertsAndSetEnv() {
	_ = setNodeExtraCAWithExtraPlatform(nil)
}

// EnsureCAEnvVars quickly ensures AllCAEnvVars point to proxy_ca_bundle.pem
// when the bundle already exists and is non-empty, without re-exporting all
// OS certificates. Returns true if the bundle exists and env vars were set.
func EnsureCAEnvVars() bool {
	return ensureCAEnvVarsPlatform()
}

// ExportCACertsAndSetEnvWithExtra exports OS-trusted CAs plus any recently
// installed extraCerts (preventing trustd/registry propagation races) into
// proxy_ca_bundle.pem, configures AllCAEnvVars, and returns the bundle path.
func ExportCACertsAndSetEnvWithExtra(extraCerts []*x509.Certificate) string {
	return setNodeExtraCAWithExtraPlatform(extraCerts)
}

// CheckCAEnvStatus inspects proxy_ca_bundle.pem and RequiredCAEnvVars in the
// interactive desktop session environment.
func CheckCAEnvStatus() CAEnvStatus {
	return checkCAEnvStatusPlatform()
}

// ClearCAEnv removes CA bundle env vars from the interactive session.
func ClearCAEnv() {
	clearNodeExtraCAPlatform()
}
