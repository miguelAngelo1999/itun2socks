//go:build windows

package network_iface

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type windowsDefaultInterfaceMonitor struct {
	interfaceFinder       control.InterfaceFinder
	overrideAndroidVPN    bool
	underNetworkExtension bool
	pinnedInterface       string
	defaultInterface      atomic.Pointer[control.Interface]
	myInterface           atomic.Value // string
	noRoute               bool
	networkMonitor        tun.NetworkUpdateMonitor
	logger                logger.Logger
	checkUpdateTimer      *time.Timer
	element               *list.Element[tun.NetworkUpdateCallback]
	access                sync.Mutex
	callbacks             list.List[tun.DefaultInterfaceUpdateCallback]
}

func newPlatformDefaultInterfaceMonitor(
	networkMonitor tun.NetworkUpdateMonitor,
	log logger.Logger,
	pinnedInterface string,
) (tun.DefaultInterfaceMonitor, error) {
	m := &windowsDefaultInterfaceMonitor{
		interfaceFinder:    control.NewDefaultInterfaceFinder(),
		overrideAndroidVPN: true,
		pinnedInterface:    pinnedInterface,
		networkMonitor:     networkMonitor,
		logger:             log,
	}
	m.myInterface.Store("")
	return m, nil
}

func (m *windowsDefaultInterfaceMonitor) Start() error {
	m.postCheckUpdate()
	m.access.Lock()
	m.element = m.networkMonitor.RegisterCallback(m.delayCheckUpdate)
	m.access.Unlock()
	return nil
}

func (m *windowsDefaultInterfaceMonitor) Close() error {
	m.access.Lock()
	if m.checkUpdateTimer != nil {
		m.checkUpdateTimer.Stop()
		m.checkUpdateTimer = nil
	}
	el := m.element
	m.element = nil
	m.access.Unlock()
	if el != nil {
		m.networkMonitor.UnregisterCallback(el)
	}
	return nil
}

func (m *windowsDefaultInterfaceMonitor) delayCheckUpdate() {
	m.access.Lock()
	defer m.access.Unlock()
	if m.checkUpdateTimer == nil {
		m.checkUpdateTimer = time.AfterFunc(time.Second, m.postCheckUpdate)
	} else {
		m.checkUpdateTimer.Reset(time.Second)
	}
}

func (m *windowsDefaultInterfaceMonitor) postCheckUpdate() {
	if err := m.interfaceFinder.Update(); err != nil {
		m.logger.Error("update interface: ", err)
		return
	}
	err := m.checkUpdate()
	if errors.Is(err, tun.ErrNoRoute) {
		m.access.Lock()
		wasNoRoute := m.noRoute
		m.noRoute = true
		m.access.Unlock()
		if !wasNoRoute {
			m.defaultInterface.Store(nil)
			m.emit(nil, 0)
		}
	} else if err != nil {
		m.logger.Error("check interface: ", err)
	} else {
		m.access.Lock()
		m.noRoute = false
		m.access.Unlock()
	}
}

func (m *windowsDefaultInterfaceMonitor) checkUpdate() error {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return err
	}

	validV4ByLUID := collectValidIPv4ByLUID()
	candidates := make([]RouteCandidate, 0, len(rows))

	for _, row := range rows {
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		ifrow, err := row.InterfaceLUID.Interface()
		if err != nil || ifrow == nil {
			continue
		}
		ipIf, err := row.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil || ipIf == nil {
			continue
		}
		candidates = append(candidates, RouteCandidate{
			Alias:              ifrow.Alias(),
			Description:        ifrow.Description(),
			Index:              int(ifrow.InterfaceIndex),
			OperUp:             ifrow.OperStatus == winipcfg.IfOperStatusUp,
			Connected:          ipIf.Connected,
			IsSoftwareLoopback: ifrow.Type == winipcfg.IfTypeSoftwareLoopback,
			IsPropVirtual:      ifrow.Type == winipcfg.IfTypePropVirtual,
			NextHop:            row.NextHop.Addr(),
			HasValidIPv4:       validV4ByLUID[row.InterfaceLUID],
			Metric:             row.Metric + ipIf.Metric,
		})
	}

	best, ok := SelectBestDefaultRoute(candidates, m.pinnedInterface, m.MyInterface())
	if !ok {
		return tun.ErrNoRoute
	}

	newInterface, err := m.interfaceFinder.ByIndex(best.Index)
	if err != nil {
		return err
	}
	oldInterface := m.defaultInterface.Swap(newInterface)
	if oldInterface != nil && oldInterface.Equals(*newInterface) {
		return nil
	}
	m.emit(newInterface, 0)
	return nil
}

// collectValidIPv4ByLUID returns the set of active Windows adapter LUIDs that
// hold at least one usable unicast IPv4 address (non-loopback, non-unspecified,
// non-APIPA 169.254.0.0/16, with a valid prefix length 1..32).
func collectValidIPv4ByLUID() map[winipcfg.LUID]bool {
	out := make(map[winipcfg.LUID]bool)
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagDefault)
	if err != nil {
		return out
	}
	for _, a := range adapters {
		if a == nil || a.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		for ua := a.FirstUnicastAddress; ua != nil; ua = ua.Next {
			ip := ua.Address.IP()
			if ip == nil {
				continue
			}
			ip4 := ip.To4()
			if ip4 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip4)
			if !ok {
				continue
			}
			if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
				continue
			}
			if ua.OnLinkPrefixLength == 0 || ua.OnLinkPrefixLength > 32 {
				continue
			}
			out[a.LUID] = true
			break
		}
	}
	return out
}

func (m *windowsDefaultInterfaceMonitor) DefaultInterface() *control.Interface {
	return m.defaultInterface.Load()
}

func (m *windowsDefaultInterfaceMonitor) OverrideAndroidVPN() bool {
	return m.overrideAndroidVPN
}

func (m *windowsDefaultInterfaceMonitor) AndroidVPNEnabled() bool {
	return false
}

func (m *windowsDefaultInterfaceMonitor) RegisterCallback(callback tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.access.Lock()
	defer m.access.Unlock()
	return m.callbacks.PushBack(callback)
}

func (m *windowsDefaultInterfaceMonitor) UnregisterCallback(element *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.access.Lock()
	defer m.access.Unlock()
	m.callbacks.Remove(element)
}

func (m *windowsDefaultInterfaceMonitor) RegisterMyInterface(interfaceName string) {
	m.myInterface.Store(interfaceName)
}

func (m *windowsDefaultInterfaceMonitor) MyInterface() string {
	v, _ := m.myInterface.Load().(string)
	return v
}

func (m *windowsDefaultInterfaceMonitor) emit(defaultInterface *control.Interface, flags int) {
	m.access.Lock()
	callbacks := m.callbacks.Array()
	m.access.Unlock()
	for _, cb := range callbacks {
		cb(defaultInterface, flags)
	}
}
