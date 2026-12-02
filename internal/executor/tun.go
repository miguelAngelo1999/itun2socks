package executor

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/internal/cfg"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/dns"
	localserver "github.com/igoogolx/itun2socks/internal/local_server"
	"github.com/igoogolx/itun2socks/internal/pac"
	"github.com/igoogolx/itun2socks/internal/tunnel/statistic"
	"github.com/igoogolx/itun2socks/pkg/clash/component/iface"
	"github.com/igoogolx/itun2socks/pkg/log"
	"github.com/igoogolx/itun2socks/pkg/network_iface"
	sTun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/x/list"
)

type routeUpdatableTun interface {
	UpdateRouteOptions(sTun.Options) error
}

type DnsDetail struct {
	Addresses []string `json:"addresses"`
	Servers   []string `json:"servers"`
}

type Detail struct {
	DirectedInterfaceName   string    `json:"directedInterfaceName"`
	DirectedInterfaceV4Addr string    `json:"directedInterfaceV4Addr"`
	TunInterfaceName        string    `json:"tunInterfaceName"`
	LocalDns                DnsDetail `json:"localDns"`
	RemoteDns               DnsDetail `json:"remoteDns"`
	BoostDns                DnsDetail `json:"boostDns"`
	HubAddress              string    `json:"hubAddress"`
}

type TunClient struct {
	sync.RWMutex
	tun                  sTun.Tun
	tunOptions           sTun.Options
	lastBypassKey        string
	routeCallback        *list.Element[sTun.DefaultInterfaceUpdateCallback]
	closed               bool
	stack                sTun.Stack
	localserver          localserver.Listener
	config               *cfg.Config
	isLocalServerEnabled bool
	probeCancel          context.CancelFunc
}

func (c *TunClient) RuntimeDetail(hubAddress string) (any, error) {
	networkInterface, err := iface.ResolveInterface(network_iface.GetDefaultInterfaceName())
	if err != nil {
		return nil, err
	}
	addr, err := networkInterface.PickIPv4Addr(nil)
	if err != nil {
		return nil, err
	}
	localDns := DnsDetail{Addresses: c.config.Rule.Dns.Local.Addresses, Servers: c.config.Rule.Dns.Local.GetServers()}
	remoteDns := DnsDetail{Addresses: c.config.Rule.Dns.Remote.Addresses, Servers: c.config.Rule.Dns.Remote.GetServers()}
	boostDns := DnsDetail{Addresses: c.config.Rule.Dns.Boost.Addresses, Servers: c.config.Rule.Dns.Boost.GetServers()}
	return &Detail{
		DirectedInterfaceV4Addr: addr.IP.String(),
		DirectedInterfaceName:   networkInterface.Name,
		TunInterfaceName:        c.config.Device.Name,
		LocalDns:                localDns,
		RemoteDns:               remoteDns,
		BoostDns:                boostDns,
		HubAddress:              hubAddress,
	}, nil
}

func (c *TunClient) Start() error {
	var err error
	if err = c.stack.Start(); err != nil {
		return fmt.Errorf("fail to start stack: %v", err)
	}

	// Apply WFP per-process bypasses (Windows only — no-op on macOS).
	ApplyProcessBypasses()

	// If upstream proxy lacks UDP support (e.g. HTTP Squid), probe whether
	// direct outbound UDP works on the physical NIC. If firewalled, activate
	// WFP fast-fail UDP block on Windows so VoIP falls back to TURN-over-TCP.
	hasUdpSupport := c.config != nil && c.config.Proxy != nil && c.config.Proxy.SupportUDP()
	if !hasUdpSupport {
		probeCtx, cancel := context.WithCancel(context.Background())
		c.probeCancel = cancel
		go probeAndConfigureUdpBlock(probeCtx, network_iface.GetDefaultInterfaceName())
	}

	if c.config.HijackDns.Enabled {

		_, err := dns.Hijack(c.config.HijackDns.NetworkService, constants.HijackedDns, c.config.HijackDns.AlwaysReset)
		if err != nil {
			return err
		}
	}
	if c.isLocalServerEnabled && c.config.LocalServer.AllowLan {
		err = c.localserver.Start()
		if err != nil {
			return err
		}
	}

	// Start the PAC refresh loop so per-proxy PAC scripts stay current.
	pac.DefaultRegistry.StartRefreshLoop(30*time.Minute, "")

	// Re-apply TUN LAN/gateway bypass routes whenever the active network
	// interface changes (e.g. Ethernet <-> Wi-Fi, DHCP subnet change, sleep/wake).
	if mon := network_iface.GetDefaultInterfaceMonitor(); mon != nil {
		c.Lock()
		if !c.closed {
			c.routeCallback = mon.RegisterCallback(func(_ *control.Interface, _ int) {
				go c.refreshTunRoutes()
			})
		}
		c.Unlock()
	}

	return nil
}

// refreshTunRoutes recomputes active LAN/gateway/RFC1918 bypass excludes and
// updates TUN routes if the excluded prefix set changed.
func (c *TunClient) refreshTunRoutes() {
	c.Lock()
	defer c.Unlock()
	if c.closed || c.tun == nil || c.config == nil {
		return
	}
	updatable, ok := c.tun.(routeUpdatableTun)
	if !ok {
		return
	}
	excludes := collectBypassCidrsForTun(c.config.Device.Name)
	nextKey := formatPrefixSetKey(excludes)
	if nextKey == c.lastBypassKey {
		return
	}
	nextOpts := c.tunOptions
	nextOpts.Inet4RouteExcludeAddress = excludes
	if err := updatable.UpdateRouteOptions(nextOpts); err != nil {
		log.Warnln(log.FormatLog(log.ExecutorPrefix, "bypass: failed to refresh TUN routes after network change: %v"), err)
		return
	}
	c.tunOptions = nextOpts
	c.lastBypassKey = nextKey
	log.Infoln(log.FormatLog(log.ExecutorPrefix, "bypass: refreshed TUN routes after network change (%d excluded prefixes)"), len(excludes))
}

func (c *TunClient) Close() error {
	var err error

	c.Lock()
	c.closed = true
	cb := c.routeCallback
	c.routeCallback = nil
	c.Unlock()
	if cb != nil {
		if mon := network_iface.GetDefaultInterfaceMonitor(); mon != nil {
			mon.UnregisterCallback(cb)
		}
	}

	// Cancel any in-flight UDP probe and clean up WFP filters (Windows only — no-op on macOS).
	if c.probeCancel != nil {
		c.probeCancel()
		c.probeCancel = nil
	}
	CloseUdpBlock()
	CloseWfpBypass()

	// Stop PAC background refresh on disconnect, but keep compiled PAC entries
	// in memory so in-flight shutdown traffic and disconnected proxy delay tests
	// don't falsely fail with "no compiled PAC". Registry.Update synchronizes
	// additions/removals on next start or proxy edit.
	pac.DefaultRegistry.StopRefreshLoop()
	pac.SetExcludedTunIface("")
	pac.SetLocalLookup(nil)
	pac.SetIsBypassed(nil)
	updateActiveBypassPrefixes(nil)

	if c.config.HijackDns.Enabled {
		err := dns.Resume(c.config.HijackDns.NetworkService, c.config.HijackDns.AlwaysReset)
		if err != nil {
			return err
		}
	}
	statistic.DefaultManager.CloseAllConnections()
	if err = c.tun.Close(); err != nil {
		return err
	}
	err = network_iface.StopMonitor()
	if err != nil {
		return err
	}

	if c.isLocalServerEnabled && c.config.LocalServer.AllowLan {
		if err = c.localserver.Close(); err != nil {
			return err
		}
	}

	return nil
}
