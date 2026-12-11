package executor

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/internal/cfg"
	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/cfg/local_server"
	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/conn"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/dns"
	localserver "github.com/igoogolx/itun2socks/internal/local_server"
	"github.com/igoogolx/itun2socks/internal/matcher"
	"github.com/igoogolx/itun2socks/internal/mitm"
	"github.com/igoogolx/itun2socks/internal/oscompat"
	"github.com/igoogolx/itun2socks/internal/pac"
	"github.com/igoogolx/itun2socks/internal/proxy_handler"
	"github.com/igoogolx/itun2socks/internal/tunnel"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter/outbound"
	P "github.com/igoogolx/itun2socks/pkg/clash/component/process"
	cResolver "github.com/igoogolx/itun2socks/pkg/clash/component/resolver"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	httpListener "github.com/igoogolx/itun2socks/pkg/clash/listener/http"
	"github.com/igoogolx/itun2socks/pkg/log"
	"github.com/igoogolx/itun2socks/pkg/network_iface"
	sTun "github.com/sagernet/sing-tun"
	"github.com/sirupsen/logrus"
)

type Client interface {
	Start() error
	Close() error
	RuntimeDetail(hubAddress string) (any, error)
}

// UpdateRule rebuilds the rule engine from the store.
//
// Rules come from configuration.EffectiveRules, which flattens groups in order
// and omits rules that are disabled, in a disabled group, or broken. Reading
// Config.Rules here instead would reintroduce the flat representation whose
// "#" prefixes and string identity this rewrite removed.
func UpdateRule() (string, error) {
	selectedRule, err := configuration.GetSelectedRule()
	if err != nil {
		return "", err
	}

	effective, err := configuration.EffectiveRules()
	if err != nil {
		return "", err
	}

	// Named proxies must be declared to the parser, or a rule targeting one is
	// discarded as having an unknown policy.
	knownProxyIds, err := configuration.KnownProxyIds()
	if err != nil {
		return "", err
	}

	raw := make([]string, 0, len(effective))
	for _, r := range effective {
		if v := r.RawValue(); v != "" {
			raw = append(raw, v)
		}
	}

	rEngine, err := rule_engine.NewWithPolicies(selectedRule, raw, knownProxyIds)
	if err != nil {
		return "", err
	}
	matcher.UpdateRuleEngine(rEngine)
	initMitmCallbacks()
	targeted, protected, hasUnanchored := rEngine.ExtractMITMTargets()
	mitm.DefaultEngine.SetTargets(targeted, protected, hasUnanchored)
	log.Infoln(log.FormatLog(log.ExecutorPrefix, "update rule: %v (%d active rules, %d MITM targets)"), selectedRule, len(raw), len(targeted))
	dns.ResetCache()
	return selectedRule, nil
}

// updateNamedProxies registers every configured proxy as individually dialable,
// so a rule whose policy is a proxy id can route through it.
func updateNamedProxies() {
	rawConfig, err := configuration.Read()
	if err != nil {
		log.Warnln(log.FormatLog(log.ExecutorPrefix, "cannot read config to register named proxies: %v"), err)
		return
	}
	byId := make(map[string]C.Proxy, len(rawConfig.Proxy))
	for _, rawProxy := range rawConfig.Proxy {
		id := fmt.Sprint(rawProxy["id"])
		if id == "" || id == "<nil>" {
			continue
		}
		p, err := adapter.ParseProxy(rawProxy)
		if err != nil {
			log.Warnln(log.FormatLog(log.ExecutorPrefix, "cannot dial proxy %v: %v"), id, err)
			continue
		}
		byId[id] = p
	}
	conn.UpdateNamedProxies(byId)
	log.Infoln(log.FormatLog(log.ExecutorPrefix, "registered %d named proxies"), len(byId))

	// Store the selected proxy id so the PAC hook in NewTcpConn can look up its
	// PAC even when the policy is the generic PolicyProxy constant.
	conn.UpdateSelectedProxyId(rawConfig.Selected.Proxy)
}

const (
	defaultInterfaceWaitAttempts = 8
	defaultInterfaceWaitInterval = 1 * time.Second
)

func waitForDefaultInterface(getName func() string, maxAttempts int, interval time.Duration) (string, error) {
	for i := 0; i < maxAttempts; i++ {
		if name := getName(); len(name) != 0 {
			return name, nil
		}
		if i+1 < maxAttempts {
			log.Infoln("%s", log.FormatLog(log.InitPrefix, "waiting for default interface name"))
			time.Sleep(interval)
		}
	}
	return "", fmt.Errorf("no active default network interface")
}

func newTun(isLocalServerEnabled bool) (*TunClient, error) {
	err := network_iface.StartMonitor()
	if err != nil {
		return nil, err
	}

	defaultInterface, err := waitForDefaultInterface(
		network_iface.GetDefaultInterfaceName,
		defaultInterfaceWaitAttempts,
		defaultInterfaceWaitInterval,
	)
	if err != nil {
		_ = network_iface.StopMonitor()
		return nil, err
	}

	config, err := cfg.NewTun(defaultInterface)
	if err != nil {
		return nil, err
	}

	rawConfig, err := configuration.Read()
	if err != nil {
		return nil, err
	}

	pac.SetExcludedTunIface(config.Device.Name)
	if config.Rule.Dns.Local.Client != nil {
		pac.SetLocalLookup(func(ctx context.Context, host string) ([]string, error) {
			ips, err := config.Rule.Dns.Local.Client.LookupIPv4(ctx, host)
			if err != nil {
				return nil, err
			}
			var res []string
			for _, ip := range ips {
				res = append(res, ip.String())
			}
			return res, nil
		})
	}
	// Register DIRECT/PROXY dialers before PAC registry update so Local.Client
	// can dial immediately if it needs to resolve PAC URL hosts (e.g. wpad).
	conn.UpdateProxy(config.Proxy)
	pac.SetIsBypassed(IsBypassedFromTun)
	pac.DefaultRegistry.UpdateWithPriority(rawConfig.Proxy, rawConfig.Selected.Proxy, "")

	bypassExcludes := collectBypassCidrsForTun(config.Device.Name)
	tunOptions := sTun.Options{
		Name:                     config.Device.Name,
		MTU:                      uint32(config.Device.Mtu),
		Inet4Address:             []netip.Prefix{config.Device.Gateway},
		AutoRoute:                true,
		StrictRoute:              false,
		Inet4RouteExcludeAddress: bypassExcludes,
		Logger:                   logrus.StandardLogger(),
		InterfaceMonitor:         network_iface.GetDefaultInterfaceMonitor(),
	}
	tun, err := sTun.New(tunOptions)
	if err != nil {
		return nil, err
	}
	err = tun.Start()
	if err != nil {
		return nil, err
	}
	stackOpts := sTun.StackOptions{
		Context:    context.Background(),
		Handler:    proxy_handler.New(tunnel.TcpQueue(), tunnel.UdpQueue()),
		TunOptions: tunOptions,
		Tun:        tun,
		UDPTimeout: 5 * time.Minute,
		Logger:     logrus.StandardLogger(),
	}
	stack, err := sTun.NewStack("mixed", stackOpts)
	if err != nil && strings.Contains(err.Error(), "gVisor") {
		log.Warnln("[INIT] gVisor not compiled in, falling back to system TUN stack: %v", err)
		stack, err = sTun.NewStack("system", stackOpts)
	}
	if err != nil {
		return nil, err
	}

	newLocalServer := localserver.NewListener(config.LocalServer.Addr, config.LocalServer.Port)
	var matchers = []conn.Matcher{
		config.Rule.ConnMatcher,
		conn.DirectLoopbackMatcher,
		conn.RejectMitmQuicMatcher,
		conn.RejectUnsupportedUdpQuicMatcher,
	}
	if config.BlockQuic {
		matchers = append(matchers, conn.RejectQuicMather)
	}

	tunnel.UpdateShouldFindProcess(config.ShouldFindProcess)
	conn.UpdateConnMatcher(matchers)
	conn.UpdateIsFakeIpEnabled(config.FakeIp)
	updateNamedProxies()
	conn.UpdateProxyWithId(config.Proxy, rawConfig.Selected.Proxy)

	log.Infoln(log.FormatLog(log.ExecutorPrefix, "set proxy: %v"), config.Proxy.Name())
	dns.UpdateDnsMap(config.Rule.Dns.Local.Client, config.Rule.Dns.Remote.Client)
	log.Infoln(log.FormatLog(log.ExecutorPrefix, "set dns, local: %v, remote: %v"), config.Rule.Dns.Local.Addresses, config.Rule.Dns.Remote.Addresses)
	_, err = UpdateRule()
	if err != nil {
		return nil, err
	}

	return &TunClient{
		stack:                stack,
		tun:                  tun,
		tunOptions:           tunOptions,
		lastBypassKey:        formatPrefixSetKey(bypassExcludes),
		localserver:          newLocalServer,
		config:               config,
		isLocalServerEnabled: isLocalServerEnabled,
	}, nil
}

func newSysProxy() (*SystemProxyClient, error) {
	config, err := cfg.NewSystemProxy()
	if err != nil {
		return nil, err
	}

	rawConfig, err := configuration.Read()
	if err == nil {
		pac.DefaultRegistry.UpdateWithPriority(rawConfig.Proxy, rawConfig.Selected.Proxy, "")
	}

	tunnel.UpdateShouldFindProcess(false)
	conn.UpdateConnMatcher([]conn.Matcher{
		config.Rule.ConnMatcher,
		conn.DirectLoopbackMatcher,
		conn.RejectMitmQuicMatcher,
	})
	updateNamedProxies()
	conn.UpdateProxyWithId(config.Proxy, rawConfig.Selected.Proxy)
	log.Infoln(log.FormatLog(log.ExecutorPrefix, "set proxy: %v"), config.Proxy.Name())
	_, err = UpdateRule()
	if err != nil {
		return nil, err
	}

	newLocalServer := localserver.NewListener(config.LocalServer.Addr, config.LocalServer.Port)
	return &SystemProxyClient{
		localserver:     newLocalServer,
		activeInterface: config.ActiveInterface,
	}, nil
}

func newMixed() (Client, error) {
	rawConfig, err := configuration.Read()
	if err != nil {
		return nil, err
	}
	localServerConfig := local_server.New(rawConfig.Setting.LocalServer)
	newLocalServer := localserver.NewListener(localServerConfig.Addr, localServerConfig.Port)
	sysClient := &SystemProxyClient{
		localserver:     newLocalServer,
		activeInterface: rawConfig.Setting.HijackDns.NetworkService,
	}

	tunClient, err := newTun(false)
	if err != nil {
		return nil, err
	}
	return &MixedProxyClient{
		sysClient: sysClient,
		tunClient: tunClient,
	}, nil
}

var mitmInitOnce sync.Once

type staticPolicyRule struct {
	policy   constants.Policy
	userRule bool
}

func (s staticPolicyRule) Match(string) bool           { return true }
func (s staticPolicyRule) Value() string               { return "" }
func (s staticPolicyRule) GetPolicy() constants.Policy { return s.policy }
func (s staticPolicyRule) Type() constants.RuleType    { return constants.RuleBuiltIn }
func (s staticPolicyRule) Valid() bool                 { return true }
func (s staticPolicyRule) IsUserRule() bool            { return s.userRule }

func initMitmCallbacks() {
	mitmInitOnce.Do(func() {
		mitm.DefaultEngine.SetCallbacks(
			func(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error) {
				return conn.NewTcpConn(ctx, meta, staticPolicyRule{policy: policy, userRule: userRule}, network_iface.GetDefaultInterfaceName())
			},
			func(fullURL string) (rule_engine.Rule, error) {
				eng := matcher.GetRuleEngine()
				if eng == nil {
					return nil, rule_engine.ErrNotFound
				}
				return eng.MatchURL(fullURL)
			},
			conn.ResolvePolicyLabel,
		)
		httpListener.PlainHTTPURLHandler = func(req *http.Request, remoteAddr, localAddr net.Addr) (*http.Response, bool) {
			procPath := ""
			if tunnel.ShouldFindTcpProcess() && remoteAddr != nil && localAddr != nil {
				if from, err := netip.ParseAddrPort(remoteAddr.String()); err == nil && from.Addr().Unmap().IsLoopback() {
					if to, err := netip.ParseAddrPort(localAddr.String()); err == nil {
						if p, err := P.FindProcessPath(C.TCP.String(), netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), to); err == nil {
							procPath = p
						}
					}
				}
			}
			return mitm.DefaultEngine.HandlePlainHTTPProxyRequest(req, procPath)
		}
	})
}

// ApplyRuntimeSettings synchronizes runtime globals (app identity headers,
// TCP process lookup, and MITM config) from the persisted SettingCfg.
func ApplyRuntimeSettings(s configuration.SettingCfg) {
	initMitmCallbacks()
	sendAppID := s.EffectiveSendAppIdentity()
	outbound.SetAppIdentityConfig(sendAppID, s.AppIdentitySecret)
	outbound.SetDeviceIdentityFile(s.DeviceIdentityFile)
	tunnel.UpdateShouldFindTcpProcess(s.ShouldFindProcess || sendAppID || s.Mitm.Enabled)
	mitm.DefaultEngine.UpdateConfig(mitm.Config{
		Enabled:            s.Mitm.Enabled,
		Scope:              s.Mitm.EffectiveScope(),
		AutoSplice:         s.Mitm.EffectiveAutoSplice(),
		ProtectRejectRules: s.Mitm.EffectiveProtectRejectRules(),
		RedactUrlQuery:     s.Mitm.EffectiveRedactUrlQuery(),
		BypassDomains:      s.Mitm.BypassDomains,
	})
}

func New() (Client, error) {
	cResolver.DefaultResolver = nil
	oscompat.ClearModeAdaptation()
	if repairedID, err := configuration.EnsureValidSelectedProxy(); err != nil {
		log.Warnln(log.FormatLog(log.ExecutorPrefix, "cannot verify selected proxy: %v"), err)
	} else if repairedID != "" {
		log.Debugln(log.FormatLog(log.ExecutorPrefix, "selected proxy verified: %s"), repairedID)
	}
	rawConfig, err := configuration.Read()
	if err != nil {
		return nil, err
	}
	ApplyRuntimeSettings(rawConfig.Setting)
	compat := oscompat.Current()
	mode := rawConfig.Setting.Mode
	if mode == "" {
		mode = compat.RecommendedMode
		if mode == "" {
			mode = "mixed"
		}
	}
	if mode == "tun" {
		client, err := newTun(true)
		if err != nil && compat.IsLegacy && compat.GOOS == "windows" {
			reason := fmt.Sprintf("TUN/Wintun unavailable on %s (%v) — automatically switched to System Proxy mode", compat.OSName, err)
			log.Warnln(log.FormatLog(log.ExecutorPrefix, "%s"), reason)
			oscompat.RecordModeAdaptation("system", reason)
			return newSysProxy()
		}
		return client, err
	}
	if mode == "system" {
		return newSysProxy()
	}
	if mode == "mixed" {
		client, err := newMixed()
		if err != nil && compat.IsLegacy && compat.GOOS == "windows" {
			reason := fmt.Sprintf("Mixed/Wintun unavailable on %s (%v) — automatically switched to System Proxy mode", compat.OSName, err)
			log.Warnln(log.FormatLog(log.ExecutorPrefix, "%s"), reason)
			oscompat.RecordModeAdaptation("system", reason)
			return newSysProxy()
		}
		return client, err
	}
	return nil, fmt.Errorf("invalid proxy mode: %v", mode)
}
