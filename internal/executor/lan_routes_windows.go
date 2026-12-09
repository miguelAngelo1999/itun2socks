//go:build windows

package executor

import (
	"net/netip"
	"strings"

	"github.com/igoogolx/itun2socks/pkg/network_iface"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func isLuxTunWindowsAdapter(friendly, desc, tunName string) bool {
	f := strings.ToLower(strings.TrimSpace(friendly))
	d := strings.ToLower(strings.TrimSpace(desc))
	t := strings.ToLower(strings.TrimSpace(tunName))
	return (t != "" && f == t) ||
		network_iface.IsExcludedVirtualAdapter(friendly, desc) ||
		strings.HasPrefix(f, "utun") ||
		strings.Contains(d, "itun2socks") ||
		strings.Contains(d, "wintun")
}

// discoverLocalLanPrefixes returns the IPv4 local subnet prefixes and default
// gateway /32 addresses of all active non-TUN, non-loopback Windows adapters.
// Excluding these from utun0 ensures local LAN traffic (e.g. 10.60.0.0/23 and
// gateway 10.60.0.1/32) always exits via the physical NIC instead of being
// hijacked into Wintun by longer-prefix split routes.
func discoverLocalLanPrefixes(tunName string) []netip.Prefix {
	var out []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	add := func(pfx netip.Prefix) {
		if !pfx.IsValid() || !pfx.Addr().Is4() || pfx.Bits() == 0 {
			return
		}
		pfx = pfx.Masked()
		if isUnsafeTunBypassPrefix(pfx) || seen[pfx] {
			return
		}
		seen[pfx] = true
		out = append(out, pfx)
	}

	if adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagIncludeGateways); err == nil {
		for _, a := range adapters {
			if a == nil || a.OperStatus != winipcfg.IfOperStatusUp {
				continue
			}
			if a.IfType == winipcfg.IfTypeSoftwareLoopback {
				continue
			}
			if isLuxTunWindowsAdapter(a.FriendlyName(), a.Description(), tunName) {
				continue
			}

			for ua := a.FirstUnicastAddress; ua != nil; ua = ua.Next {
				ip := ua.Address.IP()
				if ip == nil {
					continue
				}
				ip4 := ip.To4()
				if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
					continue
				}
				addr, ok := netip.AddrFromSlice(ip4)
				if !ok {
					continue
				}
				bits := int(ua.OnLinkPrefixLength)
				if bits <= 0 || bits > 32 {
					continue
				}
				add(netip.PrefixFrom(addr, bits))
			}

			for gw := a.FirstGatewayAddress; gw != nil; gw = gw.Next {
				ip := gw.Address.IP()
				if ip == nil {
					continue
				}
				ip4 := ip.To4()
				if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
					continue
				}
				addr, ok := netip.AddrFromSlice(ip4)
				if !ok {
					continue
				}
				add(netip.PrefixFrom(addr, 32))
			}
		}
	}

	// Cross-check the Windows IPv4 forwarding table for any default-route (0.0.0.0/0)
	// gateways on active physical/non-TUN interfaces in case an adapter reports
	// routes without a gateway entry in GetAdaptersAddresses.
	if rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET); err == nil {
		for _, row := range rows {
			if row.DestinationPrefix.PrefixLength != 0 {
				continue
			}
			ifrow, err := row.InterfaceLUID.Interface()
			if err != nil || ifrow == nil || ifrow.OperStatus != winipcfg.IfOperStatusUp {
				continue
			}
			if ifrow.Type == winipcfg.IfTypeSoftwareLoopback || ifrow.Type == winipcfg.IfTypePropVirtual {
				continue
			}
			if isLuxTunWindowsAdapter(ifrow.Alias(), ifrow.Description(), tunName) {
				continue
			}
			gw := row.NextHop.Addr()
			if gw.IsValid() && gw.Is4() && !gw.IsUnspecified() && !gw.IsLoopback() {
				add(netip.PrefixFrom(gw, 32))
			}
		}
	}

	return out
}
