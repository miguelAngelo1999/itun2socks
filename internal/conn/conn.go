package conn

import (
	"fmt"
	"strings"
	"sync"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/dns"
	"github.com/igoogolx/itun2socks/internal/mitm"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter/outbound"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/igoogolx/itun2socks/pkg/log"
)

var defaultIsFakeIpEnabled bool

func UpdateIsFakeIpEnabled(value bool) {
	mux.Lock()
	defer mux.Unlock()
	defaultIsFakeIpEnabled = value
}

var (
	proxies map[constants.Policy]C.Proxy
	mux     sync.RWMutex
)

type Matcher func(metadata *C.Metadata, rule rule_engine.Rule) (rule_engine.Rule, error)

func RejectQuicMather(metadata *C.Metadata, prevRule rule_engine.Rule) (rule_engine.Rule, error) {
	if prevRule.GetPolicy() == constants.PolicyProxy && strings.Contains(metadata.NetWork.String(), "udp") && metadata.DstPort.String() == "443" {
		log.Debugln("reject quic conn:%v", metadata.RemoteAddress())
		return rule_engine.BuiltInRejectRule, nil
	}
	return nil, fmt.Errorf("not quic")
}

// RejectMitmQuicMatcher automatically rejects UDP/443 (QUIC/HTTP3) ONLY for
// hosts covered by active MITM inspection so browsers seamlessly fall back to
// TCP/443 HTTP/2 where URL rules can be evaluated.
func RejectMitmQuicMatcher(metadata *C.Metadata, prevRule rule_engine.Rule) (rule_engine.Rule, error) {
	if metadata == nil || metadata.NetWork != C.UDP || metadata.DstPort != 443 {
		return nil, fmt.Errorf("not quic")
	}
	host := metadata.Host
	if host == "" && metadata.DstIP != nil {
		if cached, ok := dns.GetCachedDnsItem(metadata.DstIP.String()); ok {
			host = cached
		}
	}
	if host != "" && mitm.DefaultEngine.ShouldBlockQuicForHost(host) {
		log.Debugln("[MITM] rejecting QUIC UDP/443 for %s so browser falls back to HTTP/2", host)
		return rule_engine.BuiltInRejectRule, nil
	}
	return nil, fmt.Errorf("not mitm quic")
}

func setProxyLocked(remoteProxy C.Proxy) {
	named := make(map[constants.Policy]C.Proxy, len(namedProxies))
	for k, v := range namedProxies {
		named[k] = v
	}
	proxies = named
	proxies[constants.PolicyProxy] = remoteProxy
	proxies[constants.PolicyDirect] = adapter.NewProxy(outbound.NewDirect())
	proxies[constants.PolicyReject] = adapter.NewProxy(outbound.NewReject())
}

func UpdateProxy(remoteProxy C.Proxy) {
	mux.Lock()
	defer mux.Unlock()
	setProxyLocked(remoteProxy)
}

// UpdateProxyWithId atomically updates both the active remote proxy dialer and
// selectedProxyId under a single lock so NewTcpConn cannot observe a new dialer
// paired with a stale proxy ID (or vice versa).
func UpdateProxyWithId(remoteProxy C.Proxy, id string) {
	mux.Lock()
	defer mux.Unlock()
	setProxyLocked(remoteProxy)
	selectedProxyId = id
}

// selectedProxyId is the id of the currently selected proxy, so per-proxy PAC
// can be applied even when the rule matched PolicyProxy rather than a specific id.
var selectedProxyId string

// UpdateSelectedProxyId stores the id of the current selected proxy.
// Called by the executor alongside UpdateProxy.
func UpdateSelectedProxyId(id string) {
	mux.Lock()
	defer mux.Unlock()
	selectedProxyId = id
}

// GetSelectedProxyId returns the current selected proxy's id.
func GetSelectedProxyId() string {
	mux.RLock()
	defer mux.RUnlock()
	return selectedProxyId
}

// namedProxies holds dialers for proxies addressable by id, so a rule can route
// to one specific proxy rather than whichever is currently selected.
//
// Kept separate from proxies because UpdateProxy rebuilds that map whenever the
// selected proxy changes, and the named set must survive that.
var namedProxies = map[constants.Policy]C.Proxy{}

// UpdateNamedProxies replaces the set of individually addressable proxies.
// Keys are proxy ids; a rule whose policy is that id dials through it.
//
// Safe to call before UpdateProxy. The live map is only touched when it already
// exists; otherwise the named set is recorded and UpdateProxy folds it in. This
// ordering matters because the executor registers named proxies while building
// the tunnel, which happens before the selected proxy is installed.
func UpdateNamedProxies(byId map[string]C.Proxy) {
	mux.Lock()
	defer mux.Unlock()
	namedProxies = make(map[constants.Policy]C.Proxy, len(byId))
	for id, p := range byId {
		if constants.IsBuiltInPolicy(constants.Policy(id)) {
			// A proxy id colliding with a built-in policy name would shadow it.
			log.Warnln(log.FormatLog(log.ConfigurationPrefix,
				"ignoring proxy id %q: it collides with a built-in policy"), id)
			continue
		}
		namedProxies[constants.Policy(id)] = p
		if proxies != nil {
			proxies[constants.Policy(id)] = p
		}
	}
}

// NamedProxyIds lists the ids currently dialable, for validating rules.
func NamedProxyIds() []string {
	mux.RLock()
	defer mux.RUnlock()
	ids := make([]string, 0, len(namedProxies))
	for k := range namedProxies {
		ids = append(ids, string(k))
	}
	return ids
}

func GetProxy(rule constants.Policy) (C.Proxy, error) {
	mux.RLock()
	defer mux.RUnlock()
	connDialer := proxies[rule]
	if connDialer == nil {
		return nil, fmt.Errorf("empty dialer")
	}
	return connDialer, nil
}

// RematchMetadata re-evaluates rules after additional host information (such
// as DNS cache lookup or TLS SNI sniffing in TUN mode) becomes available.
func RematchMetadata(metadata *C.Metadata) rule_engine.Rule {
	return handleMetadata(metadata)
}

func handleMetadata(metadata *C.Metadata) rule_engine.Rule {

	rule := resolveMetadata(metadata)

	if rule.Type() == constants.RuleDnsMap {
		dnsMapRule, ok := rule.(*rule_engine.DnsMap)
		if ok {
			ip, err := dnsMapRule.GetIp()
			if err == nil {
				log.Infoln(log.FormatLog(log.DnsPrefix, "query dns from DNS-MAP rule, question: %v, result: %v"), metadata.Host, ip.String())
				metadata.DstIP = ip
				metadata.Host = ""
			}
		}
	}

	if rule.GetPolicy() == constants.PolicyProxy && defaultIsFakeIpEnabled {
		hostByFakeIp, ok := dns.FakeIpPool.LookBack(metadata.DstIP)
		if ok {
			metadata.Host = hostByFakeIp
		}
	}
	return rule
}
