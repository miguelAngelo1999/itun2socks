package sysproxy

import "strings"

// RecoveryStep describes the outcome of one idempotent network-recovery step.
type RecoveryStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// ForceReset performs crash-safe proxy and DNS recovery: it clears OS proxy
// settings and proxy routing env vars (while preserving valid CA bundles) and
// removes stuck loopback proxy or hijacked-DNS entries left behind by an
// unexpected termination.
func ForceReset() []RecoveryStep {
	return forceResetPlatform()
}

// isLoopbackProxyValue reports whether a ProxyServer or WinHTTP output string
// points to localhost/127.0.0.1 so crash recovery only deletes Lux-like entries
// and preserves external/corporate proxy configuration.
func isLoopbackProxyValue(val string) bool {
	s := strings.ToLower(strings.TrimSpace(val))
	if s == "" {
		return false
	}
	return strings.Contains(s, "127.0.0.1") || strings.Contains(s, "localhost")
}

// containsHijackedDNS reports whether any line of DNS server output equals
// hijackedIP (e.g. Lux's 10.255.0.2).
func containsHijackedDNS(output string, hijackedIP string) bool {
	target := strings.TrimSpace(hijackedIP)
	if target == "" {
		return false
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == target {
			return true
		}
	}
	return false
}
