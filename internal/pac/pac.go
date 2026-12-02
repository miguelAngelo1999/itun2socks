// Package pac parses PAC (Proxy Auto-Config) files and extracts routing rules
// that can be injected into Lux's rule engine as temporary DIRECT rules.
//
// Handles common PAC functions without a full JS engine:
//   - dnsDomainIs(host, ".example.com") → DOMAIN-SUFFIX
//   - shExpMatch(host, "*.example.com") → DOMAIN-SUFFIX
//   - isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0") → IP-CIDR
//   - isPlainHostName(host) → skipped (OS handles)
//   - isInNet(myIpAddress(), ...) → skipped (subnet detection)
//
// The parser is intentionally simple — it uses regex to extract patterns from
// the JavaScript source without evaluating it. This covers ~95% of real-world
// corporate PAC files which use straightforward if/return structures.
package pac

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"regexp"
	"strings"
	"time"

	"github.com/igoogolx/itun2socks/pkg/clash/component/dialer"
	"github.com/igoogolx/itun2socks/pkg/log"
)

// Rule represents a single extracted routing rule from a PAC file.
type Rule struct {
	Type     string // "DOMAIN-SUFFIX", "DOMAIN", "IP-CIDR"
	Payload  string // e.g. "example.com", "10.0.0.0/8"
	Policy   string // "DIRECT" or "PROXY"
	Function string // "dnsDomainIs", "shExpMatch", "isInNet"
}

// String formats the rule in Lux rule syntax.
func (r Rule) String() string {
	return fmt.Sprintf("%s,%s,%s", r.Type, r.Payload, r.Policy)
}

// FetchAndParse downloads a PAC file from the given URL and parses it into rules.
func FetchAndParse(pacURL string) ([]Rule, error) {
	body, err := Fetch(pacURL)
	if err != nil {
		return nil, fmt.Errorf("fetch PAC: %w", err)
	}
	return Parse(body)
}

// Parse extracts routing rules from PAC JavaScript source code.
func Parse(js string) ([]Rule, error) {
	var rules []Rule
	seen := make(map[string]bool) // deduplicate

	// Extract dnsDomainIs patterns: dnsDomainIs(host, "example.com")
	dnsDomainRe := regexp.MustCompile(`dnsDomainIs\s*\(\s*host\s*,\s*"([^"]+)"\s*\)`)
	// Extract shExpMatch patterns: shExpMatch(host, "*.example.com") or shExpMatch(host, "(*.inet)")
	shExpRe := regexp.MustCompile(`shExpMatch\s*\(\s*host\s*,\s*"([^"]+)"\s*\)`)
	// Extract isInNet with dnsResolve: isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0")
	isInNetHostRe := regexp.MustCompile(`isInNet\s*\(\s*dnsResolve\s*\(\s*host\s*\)\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)`)

	// Split into blocks: each "return" statement belongs to the preceding conditions
	// We look for patterns in if-blocks that precede "return DIRECT" or "return PROXY"
	lines := strings.Split(js, "\n")

	// Track which return statement follows each condition block
	type condBlock struct {
		conditions []string
		returnStmt string
	}

	var blocks []condBlock
	var currentConds []string

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		// Collect condition lines
		if strings.Contains(trimmed, "dnsDomainIs") ||
			strings.Contains(trimmed, "shExpMatch") ||
			strings.Contains(trimmed, "isInNet") ||
			strings.Contains(trimmed, "isPlainHostName") {
			currentConds = append(currentConds, trimmed)
		}

		// When we hit a return, associate accumulated conditions with the policy
		if strings.Contains(trimmed, "return") && (strings.Contains(trimmed, "DIRECT") || strings.Contains(trimmed, "PROXY")) {
			policy := "PROXY"
			if strings.Contains(trimmed, "DIRECT") {
				policy = "DIRECT"
			}
			if len(currentConds) > 0 {
				blocks = append(blocks, condBlock{
					conditions: append([]string{}, currentConds...),
					returnStmt: policy,
				})
			}
			currentConds = nil
		}
	}

	// Process each block
	for _, block := range blocks {
		for _, cond := range block.conditions {
			// Skip myIpAddress() checks — they're subnet detection, not routing
			if strings.Contains(cond, "myIpAddress()") {
				continue
			}

			// dnsDomainIs
			for _, match := range dnsDomainRe.FindAllStringSubmatch(cond, -1) {
				domain := strings.TrimPrefix(match[1], ".")
				domain = strings.TrimPrefix(domain, "*.")
				key := fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", domain, block.returnStmt)
				if !seen[key] {
					seen[key] = true
					rules = append(rules, Rule{
						Type:     "DOMAIN-SUFFIX",
						Payload:  domain,
						Policy:   block.returnStmt,
						Function: "dnsDomainIs",
					})
				}
			}

			// shExpMatch
			for _, match := range shExpRe.FindAllStringSubmatch(cond, -1) {
				pattern := match[1]
				// Remove wrapping parens: "(*.inet)" → "*.inet"
				pattern = strings.Trim(pattern, "()")
				// Convert shell pattern to domain suffix
				if strings.HasPrefix(pattern, "*.") {
					suffix := strings.TrimPrefix(pattern, "*.")
					key := fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", suffix, block.returnStmt)
					if !seen[key] {
						seen[key] = true
						rules = append(rules, Rule{
							Type:     "DOMAIN-SUFFIX",
							Payload:  suffix,
							Policy:   block.returnStmt,
							Function: "shExpMatch",
						})
					}
				} else if strings.HasPrefix(pattern, "*") {
					suffix := strings.TrimPrefix(pattern, "*")
					key := fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", suffix, block.returnStmt)
					if !seen[key] {
						seen[key] = true
						rules = append(rules, Rule{
							Type:     "DOMAIN-SUFFIX",
							Payload:  suffix,
							Policy:   block.returnStmt,
							Function: "shExpMatch",
						})
					}
				}
			}

			// isInNet(dnsResolve(host), ...)
			for _, match := range isInNetHostRe.FindAllStringSubmatch(cond, -1) {
				network := match[1]
				mask := match[2]
				cidr := maskToCIDR(network, mask)
				if cidr != "" {
					key := fmt.Sprintf("IP-CIDR,%s,%s", cidr, block.returnStmt)
					if !seen[key] {
						seen[key] = true
						rules = append(rules, Rule{
							Type:     "IP-CIDR",
							Payload:  cidr,
							Policy:   block.returnStmt,
							Function: "isInNet",
						})
					}
				}
			}

			// Plain IP in dnsDomainIs (e.g. dnsDomainIs(host, "191.241.241.251"))
			for _, match := range dnsDomainRe.FindAllStringSubmatch(cond, -1) {
				val := match[1]
				if ip := net.ParseIP(val); ip != nil {
					cidr := val + "/32"
					key := fmt.Sprintf("IP-CIDR,%s,%s", cidr, block.returnStmt)
					if !seen[key] {
						seen[key] = true
						rules = append(rules, Rule{
							Type:     "IP-CIDR",
							Payload:  cidr,
							Policy:   block.returnStmt,
							Function: "dnsDomainIs",
						})
					}
				}
			}
		}
	}

	log.Infoln("[pac] parsed %d rules from PAC file", len(rules))
	return rules, nil
}

// maskToCIDR converts "10.0.0.0" + "255.0.0.0" → "10.0.0.0/8"
func maskToCIDR(network, mask string) string {
	ip := net.ParseIP(network)
	if ip == nil {
		return ""
	}
	m := net.ParseIP(mask)
	if m == nil {
		return ""
	}
	m4 := m.To4()
	if m4 == nil {
		return ""
	}
	ones, _ := net.IPMask(m4).Size()
	if ones == 0 {
		return ""
	}
	return fmt.Sprintf("%s/%d", network, ones)
}

// Fetch downloads a PAC script from url and returns its JS content.
//
// CRITICAL: the fetch must bypass BOTH the system proxy and lux's own TUN
// interface. In TUN mode lux_core's own outbound connections are captured by
// the tun device and routed through the tunnel; for a PAC-ONLY proxy whose PAC
// is not yet compiled, that connection has no upstream and times out.
// Hostnames are resolved using goLookup (avoiding Fake-IP 198.18.x.x) and
// dialed via dialer.DialContext with bypass awareness.
func Fetch(pacURL string) (string, error) {
	return FetchWithTimeout(pacURL, 15*time.Second)
}

// FetchWithTimeout downloads a PAC script with an explicit upper-bound timeout.
func FetchWithTimeout(pacURL string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	pacURL = NormalizePACURL(pacURL)
	u, err := neturl.Parse(pacURL)
	if err != nil {
		return "", fmt.Errorf("parse %s: %w", pacURL, err)
	}

	dialTimeout := timeout
	if dialTimeout > 5*time.Second {
		dialTimeout = 5 * time.Second
	}

	dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
			port = u.Port()
			if port == "" {
				if u.Scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}
		}

		targetHost := host
		ipStr := goLookup(host)
		if ipStr != "" {
			targetHost = ipStr
		}

		var targetIP net.IP
		if ip := net.ParseIP(targetHost); ip != nil {
			targetIP = ip
		}

		if targetIP == nil {
			// Avoid falling back to dialer.DialContext with an unresolved hostname,
			// which would route DNS through cResolver.DefaultResolver (e.g. 114.114.114.114).
			return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, network, net.JoinHostPort(host, port))
		}

		defIface := dialer.DefaultInterface.Load()
		targetAddr := net.JoinHostPort(targetHost, port)

		// If TUN is active (defIface != "") and target IP is NOT in the active
		// TUN bypass table:
		//  - Public IPs MUST bind defIface to avoid looping back into TUN.
		//  - Private/LAN IPs (e.g. a newly-configured http://10.60.0.1/wpad.dat
		//    not yet in collectBypassCidrs) try defIface first with a short
		//    bounded timeout so Windows Wintun / macOS utun AutoRoute cannot
		//    capture lux_core's own PAC fetch, then fall back to unbound +
		//    multi-interface (for VPN-only PAC servers on utun/secondary NICs).
		if !IsBypassed(targetIP) && defIface != "" {
			if !targetIP.IsPrivate() {
				return dialer.DialContext(ctx, network, targetAddr, dialer.WithInterface(defIface))
			}
			ifaceTimeout := 2500 * time.Millisecond
			if timeout < ifaceTimeout {
				ifaceTimeout = timeout
			}
			ifaceCtx, ifaceCancel := context.WithTimeout(ctx, ifaceTimeout)
			c, err := dialer.DialContext(ifaceCtx, network, targetAddr, dialer.WithInterface(defIface))
			ifaceCancel()
			if err == nil {
				return c, nil
			}
		}

		return dialer.DialContext(ctx, network, targetAddr, dialer.WithInterface(""), dialer.WithMultiIfaceFallback(true))
	}

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:           nil, // bypass system proxy
			DialContext:     dialContext,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get(pacURL)
	if err != nil {
		return "", fmt.Errorf("fetch %s: %w", pacURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch %s: HTTP %d", pacURL, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", pacURL, err)
	}
	return string(body), nil
}

// IsDirectResult reports whether a FindProxyForURL result means "do not proxy".
// Only a result that leads with DIRECT counts. See the doc comment on the
// registry's ShouldDirect for why.
func IsDirectResult(result string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(result)), "DIRECT")
}

// Directive is a single parsed upstream from a PAC FindProxyForURL result.
type Directive struct {
	Scheme string // "direct", "http", or "socks5"
	Host   string // empty for direct
	Port   string // empty for direct
}

// IsDirect reports whether this directive means "connect directly".
func (d Directive) IsDirect() bool { return d.Scheme == "direct" }

// ParseDirectives splits a PAC FindProxyForURL result into its ordered list of
// upstream directives. A PAC may return several alternatives separated by
// semicolons for failover, e.g.:
//
//	"PROXY 10.0.0.1:8080; SOCKS5 10.0.0.2:1080; DIRECT"
//
// Each token is normalised to a Directive. Tokens that cannot be parsed are
// skipped. If nothing parses, a single DIRECT directive is returned so callers
// always have a usable result.
//
// Supported leading keywords (case-insensitive):
//   - DIRECT                → {Scheme:"direct"}
//   - PROXY host:port       → {Scheme:"http"}   (HTTP CONNECT upstream)
//   - HTTP  host:port       → {Scheme:"http"}
//   - HTTPS host:port       → {Scheme:"http"}   (upstream reached over TLS not modelled; treated as http)
//   - SOCKS host:port       → {Scheme:"socks5"}
//   - SOCKS5 host:port      → {Scheme:"socks5"}
func ParseDirectives(result string) []Directive {
	var out []Directive
	for _, tok := range strings.Split(result, ";") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		fields := strings.Fields(tok)
		kw := strings.ToUpper(fields[0])

		if kw == "DIRECT" {
			out = append(out, Directive{Scheme: "direct"})
			continue
		}
		if len(fields) < 2 {
			// Malformed (e.g. "PROXY" with no address) — skip.
			continue
		}

		var scheme string
		switch kw {
		case "PROXY", "HTTP", "HTTPS":
			scheme = "http"
		case "SOCKS", "SOCKS5":
			scheme = "socks5"
		default:
			// Unknown keyword — skip.
			continue
		}

		host, port, err := net.SplitHostPort(fields[1])
		if err != nil || host == "" || port == "" {
			continue
		}
		out = append(out, Directive{Scheme: scheme, Host: host, Port: port})
	}

	if len(out) == 0 {
		out = append(out, Directive{Scheme: "direct"})
	}
	return out
}
