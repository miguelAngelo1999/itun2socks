// Copyright 2024 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build darwin && !ios

package sysproxy

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/igoogolx/itun2socks/pkg/log"
)

type ProxyType string

const (
	proxyTypeHTTP  ProxyType = "web"
	proxyTypeHTTPS ProxyType = "secureweb"
	proxyTypeSOCKS ProxyType = "socks"
)

// SavedPACURL returns any PAC URL saved prior to Lux overriding system proxy
// (macOS does not clear AutoConfigURL on SetWebProxy, so scutil reads it live).
func SavedPACURL() string { return "" }

type proxySettings struct {
	host    string
	port    string
	enabled bool
}

// resolveServiceName returns the network service name to hand to networksetup.
//
// networksetup addresses a *service* ("Wi-Fi"), not a device ("en0"), and
// rejects anything else:
//
//	networksetup -setwebproxy en0   -> "** Error: The parameters were not valid." exit 4
//	networksetup -setwebproxy Wi-Fi -> exit 0
//
// Callers pass Setting.HijackDns.NetworkService, which is empty unless the user
// configured DNS hijacking, and may hold a device name. Either way networksetup
// exits 4, which surfaced as the opaque "fail to start the client: exit status 4"
// with no indication of the cause. Resolving it here fixes every caller.
func resolveServiceName(activeInterface string) (string, error) {
	candidate := strings.TrimSpace(activeInterface)

	// A device name is not usable, and neither is an empty string. In both cases
	// derive the service from the current default route.
	if candidate == "" || looksLikeDeviceName(candidate) {
		resolved, err := getActiveNetworkInterface()
		if err != nil {
			return "", fmt.Errorf("cannot determine the active network service: %w", err)
		}
		return resolved, nil
	}
	return candidate, nil
}

// looksLikeDeviceName reports whether s is a BSD interface name such as en0 or
// utun3, rather than a service name such as "Wi-Fi".
func looksLikeDeviceName(s string) bool {
	return regexp.MustCompile(`^(en|utun|bridge|awdl|llw|ap|gif|stf|anpi)\d+$`).MatchString(s)
}

func SetWebProxy(host string, port string, activeInterface string) error {
	service, err := resolveServiceName(activeInterface)
	if err != nil {
		return err
	}

	// Set the web proxy and secure web proxy
	if err := setProxySettings(proxyTypeHTTP, service, host, port); err != nil {
		return fmt.Errorf("set http proxy on %q: %w", service, err)
	}
	if err := setProxySettings(proxyTypeHTTPS, service, host, port); err != nil {
		// revert previous changes
		return fmt.Errorf("set https proxy on %q: %w", service, err)
	}

	// Merge DIRECT-rule bypass entries into this service's exception list so the
	// browser bypasses the proxy for them (e.g. a LAN DVR/camera). Preserves the
	// user's existing bypass entries.
	mergeBypassDomains(service, getExtraBypass())

	return nil
}

// mergeBypassDomains adds entries to a service's proxy bypass list without
// dropping what is already there. networksetup -setproxybypassdomains replaces
// the whole list, so we read the current one first and set the union.
func mergeBypassDomains(service string, extra []string) {
	if len(extra) == 0 {
		return
	}
	out, err := exec.Command("networksetup", "-getproxybypassdomains", service).Output()
	seen := map[string]bool{}
	var merged []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			return
		}
		seen[strings.ToLower(s)] = true
		merged = append(merged, s)
	}
	if err == nil {
		text := string(out)
		if !strings.Contains(strings.ToLower(text), "there aren't any") {
			for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
				add(line)
			}
		}
	}
	for _, e := range extra {
		add(e)
	}
	if len(merged) == 0 {
		return
	}
	args := append([]string{"-setproxybypassdomains", service}, merged...)
	_ = exec.Command("networksetup", args...).Run()
}

func DisableWebProxy(activeInterface string) error {
	service, err := resolveServiceName(activeInterface)
	if err != nil {
		return err
	}

	// disable the web proxy and secure web proxy
	errHTTP := disableProxy(proxyTypeHTTP, service)
	errHTTPs := disableProxy(proxyTypeHTTPS, service)

	return errors.Join(errHTTP, errHTTPs)
}

func SetSOCKSProxy(host string, port string) error {
	// Get the active network interface
	activeInterface, err := getActiveNetworkInterface()
	if err != nil {
		return err
	}

	// Set the SOCKS proxy
	if err := setProxySettings(proxyTypeSOCKS, activeInterface, host, port); err != nil {
		return err
	}

	return nil
}

func DisableSOCKSProxy() error {
	// Get the active network interface
	activeInterface, err := getActiveNetworkInterface()
	if err != nil {
		return err
	}

	// disable the SOCKS proxy
	if err := disableProxy(proxyTypeSOCKS, activeInterface); err != nil {
		return err
	}

	return nil
}

// getActiveNetworkInterface finds the active network interface using shell commands.
// https://keith.github.io/xcode-man-pages/networksetup.8.html#listnetworkserviceorder
func getActiveNetworkInterface() (string, error) {
	//cmd := "networksetup -listnetworkserviceorder | grep `route -n get 0.0.0.0 | grep 'interface' | cut -d ':' -f2` -B 1 | head -n 1 | cut -d ' ' -f2"
	out, err := exec.Command("networksetup", "-listnetworkserviceorder").Output()
	if err != nil {
		return "", err
	}
	inet, err := getDefaultRouteInterface()
	if err != nil {
		return "", err
	}
	return getNetworkServiceName(string(out), inet)
}

// getDefaultRouteInterface gets the default route interface using os command.
// Example output of `route get default` on macOS:
//
//	route to: default
//	destination: default
//	mask: default
//	gateway: 192.168.1.1
//	interface: en0
//	flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
//	recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
//	0         0         0         0         0         0      1500         0
func getDefaultRouteInterface() (string, error) {
	// Execute a command to get the default route
	out, err := exec.Command("route", "get", "default").Output()
	if err != nil {
		return "", err
	}

	// Extract the interface name from the command output
	output := string(out)
	lines := strings.Split(output, "\n")
	var defaultIface string
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "interface:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				defaultIface = fields[1]
				return defaultIface, nil
			}
		}
	}
	return "", fmt.Errorf("failed to get default route interface")
}

// getNetworkServiceName parses the output of networksetup -listnetworkserviceorder to find
// the network service name for a given hardware port (e.g. Wi-Fi for en0)
func getNetworkServiceName(output, hardwarePort string) (string, error) {
	const pattern = `Hardware Port: ([^,]+),`
	// example line: (Hardware Port: Wi-Fi, Device: en0)
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, hardwarePort) {
			re := regexp.MustCompile(pattern)
			matches := re.FindStringSubmatch(line)
			if len(matches) >= 2 {
				return matches[1], nil
			}
		}
	}
	return "", fmt.Errorf("failed to find network service name for hardware port %s", hardwarePort)
}

// setProxySettings sets the specified type of proxy on the given network interface.
// https://keith.github.io/xcode-man-pages/networksetup.8.html#getsecurewebproxy
func setProxySettings(p ProxyType, interfaceName string, host string, port string) error {
	switch p {
	case proxyTypeHTTP:
		return exec.Command("networksetup", "-setwebproxy", interfaceName, host, port).Run()
	case proxyTypeHTTPS:
		return exec.Command("networksetup", "-setsecurewebproxy", interfaceName, host, port).Run()
	case proxyTypeSOCKS:
		return exec.Command("networksetup", "-setsocksfirewallproxy", interfaceName, host, port).Run()
	default:
		return fmt.Errorf("unsupported proxy type: %s", p)
	}
}

// disableProxy turns off the specified type of proxy on the given network interface.
// https://keith.github.io/xcode-man-pages/networksetup.8.html#setwebproxystate
func disableProxy(p ProxyType, interfaceName string) error {
	switch p {
	case proxyTypeHTTP:
		return exec.Command("networksetup", "-setwebproxystate", interfaceName, "off").Run()
	case proxyTypeHTTPS:
		return exec.Command("networksetup", "-setsecurewebproxystate", interfaceName, "off").Run()
	case proxyTypeSOCKS:
		return exec.Command("networksetup", "-setsocksfirewallproxystate", interfaceName, "off").Run()
	default:
		return fmt.Errorf("unsupported proxy type: %s", p)
	}
}

func getProxySettings(p ProxyType, interfaceName string) (*proxySettings, error) {
	var output []byte
	var err error
	switch p {
	case proxyTypeHTTP:
		output, err = exec.Command("networksetup", "-getwebproxy", interfaceName).Output()
	case proxyTypeHTTPS:
		output, err = exec.Command("networksetup", "-getsecurewebproxy", interfaceName).Output()
	case proxyTypeSOCKS:
		output, err = exec.Command("networksetup", "-getsocksfirewallproxy", interfaceName).Output()
	default:
		err = fmt.Errorf("unsupported proxy type: %s", p)
	}
	if err != nil {
		return nil, err
	}
	return parseProxySettings(string(output))
}

func parseProxySettings(commandOutput string) (*proxySettings, error) {
	var host, port string
	var enabled bool
	lines := strings.Split(commandOutput, "\n")
	for _, line := range lines {
		trimmedLine := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmedLine, "Server:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				host = fields[1]
			}
		case strings.HasPrefix(trimmedLine, "Port:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				port = fields[1]
			}
		case strings.HasPrefix(trimmedLine, "Enabled:"):
			switch {
			case strings.Contains(trimmedLine, "Yes"):
				enabled = true
			case strings.Contains(trimmedLine, "No"):
				enabled = false
			default:
				return nil, fmt.Errorf("failed to parse proxy status from output")
			}
		}
	}
	if host == "" || port == "" {
		return nil, fmt.Errorf("failed to parse host and port from output")
	}
	return &proxySettings{host: host, port: port, enabled: enabled}, nil
}

func getWebProxy() (host string, port string, enabled bool, err error) {
	activeInterface, err := getActiveNetworkInterface()
	if err != nil {
		return "", "", false, err
	}

	httpSettings, err := getProxySettings(proxyTypeHTTP, activeInterface)
	if err != nil {
		return "", "", false, err
	}

	httpsSettings, err := getProxySettings(proxyTypeHTTPS, activeInterface)
	if err != nil {
		return "", "", false, err
	}

	if httpSettings.host != httpsSettings.host || httpSettings.port != httpsSettings.port {
		return "", "", false, fmt.Errorf("HTTP and HTTPS proxy settings do not match")
	}

	return httpSettings.host, httpSettings.port, httpSettings.enabled, nil
}

func getSOCKSProxy() (host string, port string, enabled bool, err error) {
	activeInterface, err := getActiveNetworkInterface()
	if err != nil {
		return "", "", false, err
	}

	socksSettings, err := getProxySettings(proxyTypeSOCKS, activeInterface)
	if err != nil {
		return "", "", false, err
	}

	return socksSettings.host, socksSettings.port, socksSettings.enabled, nil
}

// ── env-var proxy (macOS) ────────────────────────────────────────────────────

func consoleUserName() string {
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" {
		out, err := exec.Command("stat", "-f", "%Su", "/dev/console").Output()
		if err != nil {
			return ""
		}
		name = strings.TrimSpace(string(out))
	}
	if name == "" || name == "root" {
		return ""
	}
	return name
}

func consoleUserUID() (string, error) {
	name := consoleUserName()
	if name == "" {
		return "", fmt.Errorf("no console user")
	}
	u, err := user.Lookup(name)
	if err != nil || strings.TrimSpace(u.Uid) == "" {
		return "", fmt.Errorf("lookup console user %s: %v", name, err)
	}
	return strings.TrimSpace(u.Uid), nil
}

// runLaunchctlForConsoleUser targets the active GUI user's launchd domain even
// when lux_core runs as root via PrivilegedHelperTools/LaunchDaemon.
func runLaunchctlForConsoleUser(args ...string) ([]byte, error) {
	if os.Geteuid() == 0 {
		if uid, err := consoleUserUID(); err == nil && uid != "" {
			fullArgs := append([]string{"asuser", uid, "/bin/launchctl"}, args...)
			return exec.Command("/bin/launchctl", fullArgs...).Output()
		}
	}
	return exec.Command("/bin/launchctl", args...).Output()
}

// runLaunchctlSetEnvBatch sets multiple key/value pairs in a single launchctl
// invocation (resolving consoleUserUID once instead of per variable).
func runLaunchctlSetEnvBatch(kvPairs ...string) error {
	if len(kvPairs) == 0 {
		return nil
	}
	args := append([]string{"setenv"}, kvPairs...)
	_, err := runLaunchctlForConsoleUser(args...)
	return err
}

// runLaunchctlUnsetEnvBatch unsets multiple env vars in a single launchctl
// invocation (resolving consoleUserUID once instead of per variable).
func runLaunchctlUnsetEnvBatch(keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	args := append([]string{"unsetenv"}, keys...)
	_, err := runLaunchctlForConsoleUser(args...)
	return err
}

// consoleUserLoginKeychains returns the login keychain files of the logged-in
// GUI user (not root). Uses SUDO_USER when lux_core was started through sudo,
// otherwise the owner of /dev/console. Missing files are skipped.
func consoleUserLoginKeychains() []string {
	name := consoleUserName()
	if name == "" {
		return nil
	}
	u, err := user.Lookup(name)
	if err != nil || u.HomeDir == "" {
		return nil
	}
	var found []string
	for _, f := range []string{"login.keychain-db", "login.keychain"} {
		p := filepath.Join(u.HomeDir, "Library", "Keychains", f)
		if _, err := os.Stat(p); err == nil {
			found = append(found, p)
		}
	}
	return found
}

// decodePlistValue recursively decodes an Apple XML plist element into Go
// maps, slices, strings, ints, and bools.
func decodePlistValue(dec *xml.Decoder, start xml.StartElement) (any, error) {
	switch start.Name.Local {
	case "dict":
		m := make(map[string]any)
		var curKey string
		hasKey := false
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if t.Name.Local == "key" {
					var k string
					if err := dec.DecodeElement(&k, &t); err != nil {
						return nil, err
					}
					curKey = k
					hasKey = true
				} else {
					v, err := decodePlistValue(dec, t)
					if err != nil {
						return nil, err
					}
					if hasKey {
						m[curKey] = v
						hasKey = false
					}
				}
			case xml.EndElement:
				return m, nil
			}
		}
	case "array":
		var arr []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				v, err := decodePlistValue(dec, t)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			case xml.EndElement:
				return arr, nil
			}
		}
	case "string", "date", "data":
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			return nil, err
		}
		return strings.TrimSpace(s), nil
	case "integer":
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			return nil, err
		}
		n, _ := strconv.Atoi(strings.TrimSpace(s))
		return n, nil
	case "true":
		_ = dec.Skip()
		return true, nil
	case "false":
		_ = dec.Skip()
		return false, nil
	default:
		_ = dec.Skip()
		return nil, nil
	}
}

// parseDarwinTrustSettingsXML parses the XML plist produced by
// `security trust-settings-export` and returns uppercase SHA-1 sets for
// general SSL-trusted CAs and explicitly denied certificates.
func parseDarwinTrustSettingsXML(data []byte) (trustedSHA1 map[string]bool, deniedSHA1 map[string]bool) {
	trustedSHA1 = make(map[string]bool)
	deniedSHA1 = make(map[string]bool)
	if len(bytes.TrimSpace(data)) == 0 {
		return trustedSHA1, deniedSHA1
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	var rootDict map[string]any
	for {
		tok, err := dec.Token()
		if err == io.EOF || err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "dict" {
			v, err := decodePlistValue(dec, se)
			if err == nil {
				rootDict, _ = v.(map[string]any)
			}
			break
		}
	}
	if rootDict == nil {
		return trustedSHA1, deniedSHA1
	}
	trustList, _ := rootDict["trustList"].(map[string]any)
	for rawKey, rawEntry := range trustList {
		sha1Hex := strings.ToUpper(strings.TrimSpace(rawKey))
		if sha1Hex == "" {
			continue
		}
		entry, ok := rawEntry.(map[string]any)
		if !ok {
			continue
		}
		rawTS, hasTS := entry["trustSettings"]
		if !hasTS {
			// Absent trustSettings means "Always Trust" for all policies.
			trustedSHA1[sha1Hex] = true
			continue
		}
		rules, _ := rawTS.([]any)
		if len(rules) == 0 {
			trustedSHA1[sha1Hex] = true
			continue
		}

		trusted := false
		denied := false
		for _, r := range rules {
			rule, ok := r.(map[string]any)
			if !ok {
				continue
			}
			policyName, _ := rule["kSecTrustSettingsPolicyName"].(string)
			policyString, _ := rule["kSecTrustSettingsPolicyString"].(string)
			if policyString != "" {
				continue
			}
			if policyName != "" && policyName != "sslServer" {
				continue
			}
			result := 1 // Apple defaults omitted kSecTrustSettingsResult to TrustRoot (1)
			if resVal, exists := rule["kSecTrustSettingsResult"]; exists {
				if n, ok := resVal.(int); ok {
					result = n
				}
			}
			switch result {
			case 3: // kSecTrustSettingsResultDeny
				denied = true
			case 1, 2: // kSecTrustSettingsResultTrustRoot, kSecTrustSettingsResultTrustAsRoot
				trusted = true
			}
		}
		if denied {
			deniedSHA1[sha1Hex] = true
		} else if trusted {
			trustedSHA1[sha1Hex] = true
		}
	}
	return trustedSHA1, deniedSHA1
}

// loadDarwinUserTrustSettings exports the console user's Trust Settings (plus
// admin-domain denials) so exportProxyCACerts honors per-user trusted roots and
// excludes explicitly denied certificates even when lux_core runs as root.
func loadDarwinUserTrustSettings() (trustedSHA1 map[string]bool, deniedSHA1 map[string]bool) {
	trustedSHA1 = make(map[string]bool)
	deniedSHA1 = make(map[string]bool)

	exportFile := func(runExport func(plistPath string) error) []byte {
		dir, err := os.MkdirTemp("", "lux-trust-*")
		if err != nil {
			return nil
		}
		defer os.RemoveAll(dir)
		plistPath := filepath.Join(dir, "trust.plist")
		if err := runExport(plistPath); err != nil {
			return nil
		}
		data, err := os.ReadFile(plistPath)
		if err != nil {
			return nil
		}
		return data
	}

	// Admin domain (-d): collect explicit Deny overrides AND admin-trusted CAs
	// (corporate roots / trustAsRoot intermediates).
	if adminData := exportFile(func(p string) error {
		return exec.Command("/usr/bin/security", "trust-settings-export", "-d", p).Run()
	}); len(adminData) > 0 {
		adminTrusted, adminDenied := parseDarwinTrustSettingsXML(adminData)
		for k := range adminDenied {
			deniedSHA1[k] = true
		}
		for k := range adminTrusted {
			if !deniedSHA1[k] {
				trustedSHA1[k] = true
			}
		}
	}

	// Console user's domain: collect both per-user trusted CAs and Deny overrides.
	userData := exportFile(func(p string) error {
		if os.Geteuid() == 0 {
			name := consoleUserName()
			if name == "" {
				return fmt.Errorf("no console user")
			}
			u, err := user.Lookup(name)
			if err != nil {
				return err
			}
			uid, err1 := strconv.Atoi(u.Uid)
			gid, err2 := strconv.Atoi(u.Gid)
			if err1 != nil || err2 != nil {
				return fmt.Errorf("invalid uid/gid for %s", name)
			}
			dir := filepath.Dir(p)
			_ = os.Chown(dir, uid, gid)
			_ = os.Chmod(dir, 0700)
			return exec.Command("sudo", "-u", name, "/usr/bin/security", "trust-settings-export", p).Run()
		}
		return exec.Command("/usr/bin/security", "trust-settings-export", p).Run()
	})
	if len(userData) > 0 {
		uTrusted, uDenied := parseDarwinTrustSettingsXML(userData)
		for k := range uDenied {
			deniedSHA1[k] = true
		}
		for k := range uTrusted {
			if !deniedSHA1[k] {
				trustedSHA1[k] = true
			}
		}
	}

	return trustedSHA1, deniedSHA1
}

func certSHA1Hex(c *x509.Certificate) string {
	sum := sha1.Sum(c.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func parsePEMCerts(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			certs = append(certs, c)
		}
	}
	return certs
}

// filterTrustedDarwinCerts filters built-in public roots and user/system-keychain
// candidate certificates down to only currently-valid, genuinely SSL-trusted CAs
// (plus valid intermediates chaining to those trusted roots).
func filterTrustedDarwinCerts(
	appleRoots []*x509.Certificate,
	candidates []*x509.Certificate,
	userTrustedSHA1 map[string]bool,
	deniedSHA1 map[string]bool,
	now time.Time,
	isOSTrusted func(*x509.Certificate) bool,
) []*x509.Certificate {
	var result []*x509.Certificate
	seen := make(map[string]bool)
	emitted := make(map[string]bool)
	trustedRootsPool := x509.NewCertPool()

	isValidTime := func(c *x509.Certificate) bool {
		return !now.Before(c.NotBefore) && !now.After(c.NotAfter)
	}

	for _, c := range appleRoots {
		if c == nil || !isValidTime(c) {
			continue
		}
		fp := certSHA1Hex(c)
		if deniedSHA1[fp] || seen[fp] {
			continue
		}
		seen[fp] = true
		emitted[fp] = true
		trustedRootsPool.AddCert(c)
		result = append(result, c)
	}

	var filteredCandidates []*x509.Certificate
	candidateInterPool := x509.NewCertPool()
	for _, c := range candidates {
		if c == nil || !isValidTime(c) {
			continue
		}
		fp := certSHA1Hex(c)
		if deniedSHA1[fp] || seen[fp] {
			continue
		}
		// Exclude non-CA leaf certificates (e.g., pinned server certs without IsCA).
		if !c.IsCA && c.CheckSignatureFrom(c) != nil {
			continue
		}
		seen[fp] = true
		filteredCandidates = append(filteredCandidates, c)
		if c.IsCA && c.CheckSignatureFrom(c) != nil {
			candidateInterPool.AddCert(c)
		}
	}

	// Pass 1: roots/CAs trusted directly by macOS SecTrust or user Trust Settings.
	for _, c := range filteredCandidates {
		fp := certSHA1Hex(c)
		if userTrustedSHA1[fp] || (isOSTrusted != nil && isOSTrusted(c)) {
			emitted[fp] = true
			trustedRootsPool.AddCert(c)
			result = append(result, c)
		}
	}

	// Pass 2: non-self-signed intermediate CAs whose chain anchors in trustedRootsPool
	// (avoids Apple's 825-day leaf cap under SecTrust on multi-year intermediate CAs).
	for _, c := range filteredCandidates {
		fp := certSHA1Hex(c)
		if emitted[fp] || !c.IsCA || c.CheckSignatureFrom(c) == nil {
			continue
		}
		if _, err := c.Verify(x509.VerifyOptions{
			Roots:         trustedRootsPool,
			Intermediates: candidateInterPool,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err == nil {
			emitted[fp] = true
			result = append(result, c)
		}
	}

	return result
}

// exportProxyCACerts exports genuinely SSL-trusted CA certificates (plus valid
// intermediates anchored to them) from the macOS keychains into a PEM bundle
// that Node.js / Python / OpenSSL can read via NODE_EXTRA_CA_CERTS / SSL_CERT_FILE.
//
// Untrusted, expired, denied, and non-CA leaf certificates are filtered out so
// stale keychain entries never mask untrusted MITM interception.
//
// Returns the path to the written bundle, or "" on failure.
func exportProxyCACertsWithExtra(extraCerts []*x509.Certificate) string {
	bundlePath := CABundlePath()
	if bundlePath == "" {
		return ""
	}

	appleOut, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-p", "/System/Library/Keychains/SystemRootCertificates.keychain").Output()
	var appleRoots []*x509.Certificate
	if err == nil {
		appleRoots = parsePEMCerts(appleOut)
	} else {
		log.Debugln("[sysproxy] find-certificate SystemRootCertificates: %v", err)
	}

	candidateKeychains := []string{"/Library/Keychains/System.keychain"}
	// lux_core runs as root, so the user's own login keychain (where a CA the
	// user trusted by hand lives) is not on the default search list.
	candidateKeychains = append(candidateKeychains, consoleUserLoginKeychains()...)

	var candidates []*x509.Certificate
	for _, keychain := range candidateKeychains {
		out, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-p", keychain).Output()
		if err != nil {
			log.Debugln("[sysproxy] find-certificate %s: %v", keychain, err)
			continue
		}
		candidates = append(candidates, parsePEMCerts(out)...)
	}

	userTrustedSHA1, deniedSHA1 := loadDarwinUserTrustSettings()
	trustedCerts := filterTrustedDarwinCerts(
		appleRoots,
		candidates,
		userTrustedSHA1,
		deniedSHA1,
		time.Now(),
		func(c *x509.Certificate) bool {
			_, err := c.Verify(x509.VerifyOptions{})
			return err == nil
		},
	)

	seenFP := make(map[string]bool, len(trustedCerts))
	for _, c := range trustedCerts {
		if c != nil {
			seenFP[certSHA1Hex(c)] = true
		}
	}
	for _, c := range extraCerts {
		if c == nil || len(c.Raw) == 0 {
			continue
		}
		fp := certSHA1Hex(c)
		if !seenFP[fp] {
			seenFP[fp] = true
			trustedCerts = append(trustedCerts, c)
		}
	}

	var buf bytes.Buffer
	for _, c := range trustedCerts {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	if buf.Len() == 0 {
		log.Warnln("[sysproxy] exportProxyCACerts: no trusted certs found, skipping bundle")
		return ""
	}
	if err := writeFileAtomic(bundlePath, buf.Bytes(), 0644); err != nil {
		log.Warnln("[sysproxy] exportProxyCACerts: atomic write failed: %v", err)
		return ""
	}
	log.Infoln("[sysproxy] exported %d trusted certs to %s", len(trustedCerts), bundlePath)
	return bundlePath
}

// setEnvProxyPlatform sets HTTP(S)_PROXY/ALL_PROXY, NO_PROXY, and CA bundle env
// vars in the console user's GUI launchd session in a single batched launchctl call.
func setEnvProxyPlatform(addr string) {
	url := "http://" + addr
	const noProxy = "localhost,127.0.0.1,::1,10.255.0.1,*.local"
	kv := make([]string, 0, (len(envProxyVars)+2+len(AllCAEnvVars))*2)
	for _, key := range envProxyVars {
		kv = append(kv, key, url)
	}
	kv = append(kv, "NO_PROXY", noProxy, "no_proxy", noProxy)

	bundlePath := CABundlePath()
	bundleReady, count := countPEMCertsInFile(bundlePath)
	if bundleReady && count > 0 {
		for _, key := range AllCAEnvVars {
			kv = append(kv, key, bundlePath)
		}
	}

	if err := runLaunchctlSetEnvBatch(kv...); err != nil {
		log.Debugln("[sysproxy] launchctl setenv batch: %v", err)
	}

	if bundleReady && count > 0 {
		// Refresh Keychain CAs asynchronously off the /manager/start hot path so
		// SecTrust / trustd contention never stalls startup.
		go ExportCACertsAndSetEnv()
	} else {
		_ = setNodeExtraCAWithExtraPlatform(nil)
	}
	log.Infoln("[sysproxy] set env proxy to %s", url)
}

func setNodeExtraCAWithExtraPlatform(extraCerts []*x509.Certificate) string {
	bundlePath := exportProxyCACertsWithExtra(extraCerts)
	if bundlePath == "" {
		return ""
	}
	kv := make([]string, 0, len(AllCAEnvVars)*2)
	for _, key := range AllCAEnvVars {
		kv = append(kv, key, bundlePath)
	}
	if err := runLaunchctlSetEnvBatch(kv...); err != nil {
		log.Debugln("[sysproxy] launchctl setenv CA batch: %v", err)
	}
	log.Infoln("[sysproxy] CA bundle env vars (%s) → %s", strings.Join(AllCAEnvVars, ", "), bundlePath)
	return bundlePath
}

func ensureCAEnvVarsPlatform() bool {
	bundlePath := CABundlePath()
	exists, count := countPEMCertsInFile(bundlePath)
	if !exists || count == 0 {
		return false
	}
	kv := make([]string, 0, len(AllCAEnvVars)*2)
	for _, key := range AllCAEnvVars {
		kv = append(kv, key, bundlePath)
	}
	if err := runLaunchctlSetEnvBatch(kv...); err != nil {
		log.Debugln("[sysproxy] launchctl setenv CA batch: %v", err)
	}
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
	cleanBundle := filepath.Clean(bundlePath)
	for _, key := range RequiredCAEnvVars {
		out, err := runLaunchctlForConsoleUser("getenv", key)
		val := strings.TrimSpace(string(out))
		if err != nil || val == "" {
			st.MissingEnvVars = append(st.MissingEnvVars, key)
			continue
		}
		if filepath.Clean(val) != cleanBundle {
			st.MismatchedVars = append(st.MismatchedVars, key)
		}
	}
	st.EnvConfigured = len(st.MissingEnvVars) == 0 && len(st.MismatchedVars) == 0
	return st
}

// clearNodeExtraCAPlatform removes all CA bundle env vars from the GUI session.
func clearNodeExtraCAPlatform() {
	_ = runLaunchctlUnsetEnvBatch(AllCAEnvVars...)
}

// clearEnvProxyPlatform removes proxy routing env vars from the GUI session.
// Valid CA bundle env vars are preserved when proxy_ca_bundle.pem exists so
// already-trusted certs stay active across off/on cycles.
func clearEnvProxyPlatform() {
	keys := append([]string{}, envProxyVars...)
	keys = append(keys,
		"NO_PROXY", "no_proxy",
		"NODE_TLS_REJECT_UNAUTHORIZED", "NODE_OPTIONS",
	)
	if exists, count := countPEMCertsInFile(CABundlePath()); !exists || count == 0 {
		keys = append(keys, AllCAEnvVars...)
	}
	_ = runLaunchctlUnsetEnvBatch(keys...)
	log.Infoln("[sysproxy] cleared env proxy vars")
}

// getAllNetworkServices returns all ENABLED network services reported by
// `networksetup -listallnetworkservices` (Wi-Fi, USB Ethernet, Thunderbolt
// Bridge, etc.). Setting the proxy on every service — rather than only the one
// behind the default route — is what makes a USB ethernet adapter (or any
// non-default service) get the proxy too.
//
// The first output line is a header; services prefixed with `*` are disabled
// and skipped. Returns nil on failure so callers fall back to the single-
// interface path.
func getAllNetworkServices() []string {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var services []string
	for i, line := range lines {
		if i == 0 {
			continue // header: "An asterisk (*) denotes that a network service is disabled."
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*") {
			continue // blank, or a disabled service
		}
		services = append(services, line)
	}
	return services
}
