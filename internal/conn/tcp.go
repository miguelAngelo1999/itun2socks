package conn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/igoogolx/itun2socks/internal/blackbox"
	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/pac"
	"github.com/igoogolx/itun2socks/pkg/clash/component/dialer"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/igoogolx/itun2socks/pkg/log"
)

// errAuthLatched is returned for a proxy dial while the selected proxy's
// credentials are known-rejected (upstream 407). Failing fast here stops the
// core from re-attempting a known-bad password on every request.
var errAuthLatched = errors.New("proxy auth rejected — awaiting new credentials")

// isUpstreamAuthError reports whether a dial error came from the upstream proxy
// rejecting our credentials (e.g. HTTP 407).
func isUpstreamAuthError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "HTTP need auth") ||
		strings.Contains(s, "upstream proxy authentication required") ||
		strings.Contains(s, "HTTP 407")
}

type TcpConnContext struct {
	ctx      context.Context
	metadata *C.Metadata
	conn     net.Conn
	rule     rule_engine.Rule
	wg       *sync.WaitGroup
}

func (t *TcpConnContext) Wg() *sync.WaitGroup {
	return t.wg
}

func (t *TcpConnContext) Ctx() context.Context {
	return t.ctx
}

func (t *TcpConnContext) Rule() rule_engine.Rule {
	return t.rule
}

func (t *TcpConnContext) Metadata() *C.Metadata {
	return t.metadata
}

func (t *TcpConnContext) Conn() net.Conn {
	return t.conn
}

func NewTcpConnContext(ctx context.Context, conn net.Conn, metadata *C.Metadata, wg *sync.WaitGroup) (*TcpConnContext, error) {

	rule := handleMetadata(metadata)

	var connContext = &TcpConnContext{
		ctx,
		metadata,
		conn,
		rule,
		wg,
	}
	return connContext, nil

}

var (
	_, tunInternalNet, _ = net.ParseCIDR("10.255.0.0/16")
	_, fakeIPPoolNet, _  = net.ParseCIDR("198.18.0.0/15")
)

func isPrivateNonTunIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if tunInternalNet.Contains(ip) || fakeIPPoolNet.Contains(ip) {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func NewTcpConn(ctx context.Context, metadata *C.Metadata, rule rule_engine.Rule, defaultInterface string) (net.Conn, error) {
	policy := rule.GetPolicy()

	// Routing precedence (see "PAC preference" design):
	//   1. An explicit user rule from the Rules page ALWAYS wins. PAC must not
	//      override it: a user DOMAIN,foo.com,PROXY still proxies even if the
	//      proxy's PAC returns DIRECT, and a user DOMAIN,bar.com,DIRECT still
	//      goes direct even if PAC returns PROXY. (DIRECT/REJECT user rules are
	//      honored by their own dialers below; the PAC override we guard here is
	//      the one that would otherwise divert a user PROXY/named-proxy rule.)
	//   2. Otherwise, when a proxy has a PAC, the PAC decides DIRECT vs PROXY and
	//      takes precedence over the built-in ruleset catch-all/defaults.
	//   3. The built-in ruleset is the fallback when neither decides.
	isUserRule := rule != nil && rule.IsUserRule()

	// Per-proxy PAC: if the rule chose a named proxy (or selected PolicyProxy),
	// consult that proxy's PAC before dialing — for BOTH hostnames (DNS/FakeIP/
	// SNI) AND bare destination IPs (raw TCP in TUN mode). If the PAC says
	// DIRECT, dial directly bound to defaultInterface (IP_UNICAST_IF on Windows /
	// IP_BOUND_IF on macOS for public IPs; kernel routing for private/LAN IPs)
	// so traffic never loops back into utun0 and never hits Squid.
	proxyId := proxyIdForPolicy(policy)
	if proxyId == "" && policy == constants.PolicyProxy {
		proxyId = GetSelectedProxyId()
	}
	evalHost := strings.TrimSpace(metadata.Host)
	if evalHost == "" && metadata.DstIP != nil {
		evalHost = metadata.DstIP.String()
	}
	pacExplicitlyProxied := false
	// The PAC override is skipped entirely for explicit user rules so rule 1
	// holds for BOTH manual-proxy-with-PAC (here) and PAC-only proxies (handled
	// in the PacDynamic outbound, which is only reached when the policy itself is
	// the proxy — never for a user DIRECT/REJECT rule).
	if !isUserRule && proxyId != "" && evalHost != "" && !pac.DefaultRegistry.IsPacOnly(proxyId) {
		port := fmt.Sprintf("%d", metadata.DstPort)
		isTLS := metadata.DstPort == 443
		if pac.DefaultRegistry.ShouldDirect(proxyId, evalHost, port, isTLS) {
			log.Debugln("[pac-proxy] %s:%s → DIRECT (proxy %s PAC override)", evalHost, port, proxyId)
			directDialer, err := GetProxy(constants.PolicyDirect)
			if err != nil {
				return nil, err
			}
			return directDialer.DialContext(ctx, metadata, dialer.WithInterface(defaultInterface), dialer.WithBypassIfaceForPrivate(true))
		}
		if res, hasPAC := pac.DefaultRegistry.Eval(proxyId, pac.FormatEvalURL(evalHost, port, isTLS), evalHost); hasPAC && res != "DIRECT" {
			pacExplicitlyProxied = true
		}
	}

	// Defense-in-depth for private/LAN raw TCP destinations that somehow enter
	// TUN under the fallback built-in policy (not an explicit user PROXY rule
	// and not explicitly marked PROXY by PAC): never blindly wrap private-LAN
	// raw TCP (e.g. RDP 3389, SMB 445, SSH 22) into HTTP CONNECT to Squid.
	if policy != constants.PolicyDirect &&
		policy != constants.PolicyReject &&
		rule.Type() == constants.RuleBuiltIn &&
		!pacExplicitlyProxied &&
		isPrivateNonTunIP(metadata.DstIP) {
		log.Debugln("[lan-direct] %s:%d → DIRECT (private IP fallback safety)", metadata.DstIP.String(), metadata.DstPort)
		directDialer, err := GetProxy(constants.PolicyDirect)
		if err != nil {
			return nil, err
		}
		return directDialer.DialContext(ctx, metadata, dialer.WithInterface(defaultInterface), dialer.WithBypassIfaceForPrivate(true))
	}

	connDialer, err := GetProxy(policy)
	if err != nil {
		return nil, err
	}
	// For an explicit user PROXY/named-proxy rule, tell a PAC-only outbound
	// (PacDynamic) that the user intends this to be proxied: it must route via a
	// PAC-selected upstream and must not silently fall back to DIRECT just
	// because the PAC returned DIRECT. This mirrors the manual-proxy-with-PAC
	// override skip above, so BOTH proxy kinds obey the same precedence.
	if isUserRule && policy != constants.PolicyDirect && policy != constants.PolicyReject {
		ctx = pac.WithExplicitUserProxy(ctx)
	}
	// Proxy connections must NOT be bound to a specific interface.
	// DefaultInterface is set globally (to en0), but proxy servers may be
	// reachable only through a different interface (VPN, utun7, etc).
	// Passing WithInterface("") overrides the default and lets the kernel
	// route through whatever interface the proxy server's subnet requires.
	if policy == constants.PolicyDirect {
		return connDialer.DialContext(ctx, metadata, dialer.WithInterface(defaultInterface), dialer.WithBypassIfaceForPrivate(true))
	}

	// This is a proxy dial. If the upstream has already rejected our
	// credentials (407), fail fast instead of re-attempting the known-bad
	// password on every request — the UI has been prompted to fix it and the
	// latch clears when the manager restarts with new creds.
	// Only apply the global auth-failure latch & UI reauth prompt to the active
	// selected proxy (PolicyProxy). A secondary named proxy failing auth on a
	// custom rule must not poison or blame the selected proxy.
	if policy == constants.PolicyProxy && blackbox.IsAuthLatched() {
		return nil, errAuthLatched
	}

	c, err := connDialer.DialContext(ctx, metadata, dialer.WithInterface(""), dialer.WithMultiIfaceFallback(true))
	if policy == constants.PolicyProxy {
		if err == nil {
			blackbox.ReportAuthSuccess()
		} else if isUpstreamAuthError(err) {
			blackbox.ReportAuthFailed(connDialer.Addr())
		}
	}
	return c, err
}

// proxyIdForPolicy returns the proxy id if the policy targets a named proxy,
// or "" for built-in policies (DIRECT, PROXY, REJECT).
func proxyIdForPolicy(p constants.Policy) string {
	if constants.IsBuiltInPolicy(p) {
		return ""
	}
	// A non-builtin policy is a proxy id.
	return string(p)
}
