//go:build !windows && !darwin

package executor

import (
	"net"
	"net/netip"
	"strings"
)

// discoverLocalLanPrefixes returns the IPv4 local subnet prefixes of all active
// non-TUN, non-loopback network interfaces.
func discoverLocalLanPrefixes(tunName string) []netip.Prefix {
	var out []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	t := strings.ToLower(strings.TrimSpace(tunName))

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if t != "" && strings.ToLower(iface.Name) == t {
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
			pfx := netip.PrefixFrom(addr, ones).Masked()
			if !isUnsafeTunBypassPrefix(pfx) && !seen[pfx] {
				seen[pfx] = true
				out = append(out, pfx)
			}
		}
	}
	return out
}
