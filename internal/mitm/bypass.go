package mitm

import (
	"net"
	"sort"
	"strings"
	"sync"
)

// BuiltinBypassDomains lists domains that should NEVER be TLS-bumped in Broad
// mode (banking, OCSP/CRL revocation, captive portal detection, OS updates,
// WhatsApp/auth infrastructure). In Targeted mode only hosts referenced by
// active URL rules are bumped anyway, unless explicitly bypassed by the user.
var BuiltinBypassDomains = []string{
	// Captive portal & OS connectivity
	"captive.apple.com",
	"connectivitycheck.gstatic.com",
	"www.msftconnecttest.com",
	"swcdn.apple.com",
	// OCSP / CRL / PKI
	"ocsp.digicert.com",
	"crl.verisign.com",
	"pki.goog",
	// Banking & payments
	"chase.com",
	"bankofamerica.com",
	"wellsfargo.com",
	"citibank.com",
	"hsbc.com",
	"santander.com",
	"itau.com.br",
	"bradesco.com.br",
	"bb.com.br",
	"nubank.com.br",
	"paypal.com",
	"stripe.com",
	// Communication & identity pinning
	"whatsapp.com",
	"whatsapp.net",
	"whatsapp.org",
	"wa.me",
	"login.microsoftonline.com",
	"msauth.net",
	"msftauth.net",
	"apple.com",
	"icloud.com",
	"windowsupdate.com",
	"challenges.cloudflare.com",
	"hcaptcha.com",
}

// IsNonHTTPPort reports whether port carries a non-HTTP protocol (SSH, mail,
// XMPP, STUN, etc.) that must always be spliced raw without TLS bumping.
func IsNonHTTPPort(port string) bool {
	switch strings.TrimSpace(port) {
	case "22", "25", "110", "143", "465", "587", "993", "995", "3478", "4244", "5222", "5223", "5228":
		return true
	default:
		return false
	}
}

// BypassList manages static built-in bypasses, user-configured bypass domains
// and IPs/CIDRs, and auto-detected mTLS hosts.
type BypassList struct {
	mu           sync.RWMutex
	userDomains  map[string]struct{}
	userIPs      map[string]struct{}
	userIPNets   []*net.IPNet
	mtlsDomains  map[string]struct{}
	mtlsProbed   map[string]bool // host -> wantsClientCert
}

func NewBypassList(userEntries []string) *BypassList {
	b := &BypassList{
		userDomains: make(map[string]struct{}),
		userIPs:     make(map[string]struct{}),
		mtlsDomains: make(map[string]struct{}),
		mtlsProbed:  make(map[string]bool),
	}
	b.SetUserEntries(userEntries)
	return b
}

// SetUserEntries replaces user-configured bypass domains/IPs/CIDRs.
func (b *BypassList) SetUserEntries(entries []string) {
	domains := make(map[string]struct{})
	ips := make(map[string]struct{})
	var nets []*net.IPNet

	for _, raw := range entries {
		e := strings.TrimSpace(raw)
		if e == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(e); err == nil {
			nets = append(nets, ipnet)
			continue
		}
		if ip := net.ParseIP(e); ip != nil {
			ips[ip.String()] = struct{}{}
			continue
		}
		if norm := normalizeDomainRule(e); norm != "" {
			domains[norm] = struct{}{}
		}
	}

	b.mu.Lock()
	b.userDomains = domains
	b.userIPs = ips
	b.userIPNets = nets
	b.mu.Unlock()
}

// AddUserEntry appends a single domain/IP/CIDR to the user bypass set.
func (b *BypassList) AddUserEntry(raw string) {
	e := strings.TrimSpace(raw)
	if e == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ipnet, err := net.ParseCIDR(e); err == nil {
		b.userIPNets = append(b.userIPNets, ipnet)
		return
	}
	if ip := net.ParseIP(e); ip != nil {
		b.userIPs[ip.String()] = struct{}{}
		return
	}
	if norm := normalizeDomainRule(e); norm != "" {
		b.userDomains[norm] = struct{}{}
	}
}

// UserEntries returns sorted user bypass entries.
func (b *BypassList) UserEntries() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []string
	for d := range b.userDomains {
		out = append(out, d)
	}
	for ip := range b.userIPs {
		out = append(out, ip)
	}
	for _, n := range b.userIPNets {
		out = append(out, n.String())
	}
	sort.Strings(out)
	return out
}

// IsUserBypassed checks user-configured domain, IP, CIDR, and detected mTLS bypasses.
func (b *BypassList) IsUserBypassed(host string) bool {
	h := normalizeHostToken(host)
	if h == "" {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	if ip := net.ParseIP(h); ip != nil {
		if _, ok := b.userIPs[ip.String()]; ok {
			return true
		}
		for _, n := range b.userIPNets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}

	if matchDomainSet(h, b.userDomains) || matchDomainSet(h, b.mtlsDomains) {
		return true
	}
	return false
}

// IsBuiltinBypassed checks the static built-in safety bypass list.
func IsBuiltinBypassed(host string) bool {
	h := normalizeHostToken(host)
	if h == "" {
		return false
	}
	for _, d := range BuiltinBypassDomains {
		if domainMatchesRule(h, d) {
			return true
		}
	}
	return false
}

// LookupMTLS returns (wantsClientCert, cached).
func (b *BypassList) LookupMTLS(host string) (bool, bool) {
	h := normalizeHostToken(host)
	if h == "" {
		return false, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	v, ok := b.mtlsProbed[h]
	return v, ok
}

// RecordMTLS caches the mTLS probe result and adds host to mtlsDomains when true.
func (b *BypassList) RecordMTLS(host string, wantsClientCert bool) {
	h := normalizeHostToken(host)
	if h == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mtlsProbed[h] = wantsClientCert
	if wantsClientCert {
		b.mtlsDomains[h] = struct{}{}
	}
}

func matchDomainSet(h string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	if _, ok := set[h]; ok {
		return true
	}
	cur := h
	for idx := strings.IndexByte(cur, '.'); idx != -1; idx = strings.IndexByte(cur, '.') {
		cur = cur[idx+1:]
		if _, ok := set[cur]; ok {
			return true
		}
	}
	return false
}
