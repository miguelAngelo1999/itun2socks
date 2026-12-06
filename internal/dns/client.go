package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/matcher"
	cResolver "github.com/igoogolx/itun2socks/pkg/clash/component/resolver"
	"github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/igoogolx/itun2socks/pkg/log"
	D "github.com/miekg/dns"
)

var dnsMap = map[constants.Policy]cResolver.Resolver{}
var mux sync.RWMutex

func UpdateDnsMap(local, remote cResolver.Resolver) {
	mux.Lock()
	defer mux.Unlock()
	dnsMap[constants.PolicyDirect] = local
	dnsMap[constants.PolicyProxy] = remote
}

// FlushCaches purges Lux's internal domain map cache and any underlying resolver
// caches. FakeIpPool is intentionally preserved so in-flight Fake-IP sockets are
// not broken.
func FlushCaches() {
	ResetCache()
	mux.RLock()
	resolvers := []cResolver.Resolver{
		dnsMap[constants.PolicyDirect],
		dnsMap[constants.PolicyProxy],
		cResolver.DefaultResolver,
	}
	mux.RUnlock()
	for _, r := range resolvers {
		if r == nil {
			continue
		}
		if clearable, ok := r.(interface{ ClearCache() }); ok {
			clearable.ClearCache()
		}
	}
}

// LookupLocalIPv4 resolves host via Lux's configured non-Fake-IP local DNS
// client (bound to the physical NIC). Direct UDP relays call this so Fake-IP
// resolution never loops through OS/Wintun Fake-IP DNS when hijackDns is on
// and cResolver.DefaultResolver is nil.
func LookupLocalIPv4(ctx context.Context, host string) ([]net.IP, error) {
	mux.RLock()
	local := dnsMap[constants.PolicyDirect]
	mux.RUnlock()
	if local != nil {
		return local.LookupIPv4(ctx, host)
	}
	return cResolver.LookupIPv4(ctx, host)
}

type Conn interface {
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
}

const dohCanaryDomain = "use-application-dns.net"

func isDohCanaryDomain(domain string) bool {
	return strings.EqualFold(strings.TrimRight(strings.TrimSpace(domain), "."), dohCanaryDomain)
}

func handleMsgWithEmptyAnswer(r *D.Msg) *D.Msg {
	msg := &D.Msg{}
	msg.Answer = []D.RR{}

	msg.SetRcode(r, D.RcodeSuccess)
	msg.Authoritative = true
	msg.RecursionAvailable = true

	return msg
}

func handleMsgWithNXDomain(r *D.Msg) *D.Msg {
	msg := &D.Msg{}
	msg.SetRcode(r, D.RcodeNameError)
	msg.Authoritative = true
	msg.RecursionAvailable = true
	return msg
}

func getDnsQuestion(msg *D.Msg) (string, uint16, error) {
	if len(msg.Question) == 0 {
		return "", D.TypeNone, fmt.Errorf("no dns question")
	}
	name := msg.Question[0].Name
	if strings.HasSuffix(name, ".") {
		name = name[:len(name)-1]
	}
	qType := msg.Question[0].Qtype
	return name, qType, nil
}

func getResponseIp(msg *D.Msg) []net.IP {
	var ips []net.IP
	for _, a := range msg.Answer {
		if a.Header().Rrtype == D.TypeA {
			ip := net.ParseIP(a.(*D.A).A.String())
			ips = append(ips, ip)
		} else if a.Header().Rrtype == D.TypeAAAA {
			ip := net.ParseIP(a.(*D.AAAA).AAAA.String())
			ips = append(ips, ip)
		} else {
			continue
		}
	}
	return ips
}

func convertRulePolicyToResolver(rule rule_engine.Rule) (rule_engine.Rule, error) {
	if rule.GetPolicy() == constants.PolicyReject {
		return nil, fmt.Errorf("reject dns")
	}
	return rule, nil
}

func getDnsResolver(domain string, metadata *constant.Metadata, curRuleEngine *rule_engine.Engine) (rule_engine.Rule, error) {
	// Single-label plain hostnames (e.g. "wpad", "localhost") or ".local" must route
	// to local DHCP DNS (BuiltInDirectRule) so TUN Fake-IP/remote DNS doesn't hijack them.
	if !strings.Contains(domain, ".") || strings.HasSuffix(strings.ToLower(domain), ".local") {
		return rule_engine.BuiltInDirectRule, nil
	}

	processPath := metadata.ProcessPath
	var rule rule_engine.Rule
	var err error
	if len(processPath) != 0 {
		rule, err = curRuleEngine.Match(processPath, constants.ProcessRuleTypes)
		if err == nil {
			return convertRulePolicyToResolver(rule)
		}
	}

	rule, err = curRuleEngine.Match(domain, constants.DomainRuleTypes)
	if err == nil {
		return convertRulePolicyToResolver(rule)
	}

	return rule_engine.BuiltInProxyRule, nil
}

func Handle(dnsMessage *D.Msg, metadata *constant.Metadata) (*D.Msg, error) {
	mux.RLock()
	defer mux.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	start := time.Now()
	question, qType, err := getDnsQuestion(dnsMessage)

	if err != nil {
		return nil, fmt.Errorf("invalid dns question, err: %v", err)
	}

	// Mozilla Firefox DoH canary domain: returning NXDOMAIN signals Firefox
	// to disable bypass-DoH and keep DNS routed through Lux.
	if isDohCanaryDomain(question) {
		log.Debugln(log.FormatLog(log.DnsPrefix, "DoH canary domain %v (%v) -> NXDOMAIN"), question, D.TypeToString[qType])
		return handleMsgWithNXDomain(dnsMessage), nil
	}

	switch qType {
	case D.TypeAAAA, D.TypeSVCB, D.TypeHTTPS:
		return handleMsgWithEmptyAnswer(dnsMessage), nil
	}

	var curRuleEngine = matcher.GetRuleEngine()
	dnsRule, err := getDnsResolver(question, metadata, curRuleEngine)
	if err != nil {
		return nil, fmt.Errorf("fail to get dns resolver, err: %v, question: %v", err, question)
	}

	defer func() {
		if err != nil {
			countFailQuery(dnsRule.GetPolicy())
		} else {
			countSuccessQuery(dnsRule.GetPolicy())
		}
	}()

	var res *D.Msg

	if dnsRule.Type() == constants.RuleDnsMap {
		dnsMapClient, ok := dnsRule.(*rule_engine.DnsMap)
		if ok {
			log.Infoln(log.FormatLog(log.DnsPrefix, "query dns from DNS-MAP rule, question: %v, result: %v"), question, dnsMapClient.Value())
			res, err = dnsMapClient.ExchangeContext(ctx, dnsMessage)
		} else {
			err = fmt.Errorf("invalid dns rule: %v", dnsRule.Value())
		}
	} else {
		res, err = dnsMap[dnsRule.GetPolicy()].ExchangeContext(ctx, dnsMessage)
	}

	if err != nil {
		return nil, fmt.Errorf("fail to exchange dns message, err: %v, question: %v", err, question)
	}

	if res == nil {
		return nil, fmt.Errorf("empty dns msg: %v", question)
	}

	resIps := getResponseIp(res)
	for _, resIp := range resIps {
		if resIp != nil {
			log.Debugln(log.FormatLog(log.DnsPrefix, "add cache, resIp:%v, question: %v, rule: %v"), resIp, question, dnsRule.GetPolicy())
			addCachedDnsItem(resIp.String(), question)
			curRuleEngine.AddCache(resIp.String(), dnsRule)
		}
	}
	elapsed := time.Since(start).Milliseconds()
	log.Infoln(log.FormatLog(log.DnsPrefix, "target: %v, type: %v, time: %v ms, result: %v"), question, D.TypeToString[qType], elapsed, resIps)
	return res, err
}
