//go:build darwin

package executor

import (
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func isLuxTunDarwinIface(name, tunName string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	t := strings.ToLower(strings.TrimSpace(tunName))
	if t != "" && n == t {
		return true
	}
	return false
}

// discoverLocalLanPrefixes returns the IPv4 local subnet prefixes and default
// gateway /32 addresses of all active non-Lux-TUN, non-loopback macOS interfaces.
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

	ifaceNamesByIndex := make(map[int]string)
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			ifaceNamesByIndex[iface.Index] = iface.Name
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			if isLuxTunDarwinIface(iface.Name, tunName) {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet == nil {
					continue
				}
				ip4 := ipNet.IP.To4()
				if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
					continue
				}
				addr, ok := netip.AddrFromSlice(ip4)
				if !ok {
					continue
				}
				ones, bits := ipNet.Mask.Size()
				if bits != 32 || ones <= 0 || ones > 32 {
					continue
				}
				// Skip point-to-point TUN addresses that belong to Lux's own 10.255.0.0/30.
				if pfx := netip.PrefixFrom(addr, ones).Masked(); !isUnsafeTunBypassPrefix(pfx) {
					add(pfx)
				}
			}
		}
	}

	// Discover IPv4 default gateway /32 addresses from the BSD routing table.
	if rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0); err == nil {
		if msgs, err := route.ParseRIB(route.RIBTypeRoute, rib); err == nil {
			for _, raw := range msgs {
				rm, ok := raw.(*route.RouteMessage)
				if !ok || rm == nil {
					continue
				}
				if rm.Flags&unix.RTF_UP == 0 || rm.Flags&unix.RTF_GATEWAY == 0 {
					continue
				}
				if len(rm.Addrs) <= unix.RTAX_NETMASK {
					continue
				}
				if name := ifaceNamesByIndex[rm.Index]; isLuxTunDarwinIface(name, tunName) {
					continue
				}
				dst, ok := rm.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
				if !ok || dst.IP != [4]byte{} {
					continue
				}
				mask, ok := rm.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
				if !ok {
					continue
				}
				ones, _ := net.IPMask(mask.IP[:]).Size()
				if ones != 0 {
					continue
				}
				gw, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr)
				if !ok {
					continue
				}
				gwAddr := netip.AddrFrom4(gw.IP)
				if !gwAddr.IsUnspecified() && !gwAddr.IsLoopback() {
					add(netip.PrefixFrom(gwAddr, 32))
				}
			}
		}
	}

	return out
}
