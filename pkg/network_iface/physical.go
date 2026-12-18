package network_iface

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

// PhysicalLink describes a real (non-virtual, non-VPN) network interface that
// is up, running and holds a routable address. It answers a single question
// for the UI: "is there still a Wi-Fi / Ethernet link?" — independent of
// whether any VPN or upstream proxy is reachable.
type PhysicalLink struct {
	Name  string   `json:"name"`
	Addrs []string `json:"addrs"`
}

// LinkSnapshot is the platform-independent input for IsPhysicalLinkCandidate.
type LinkSnapshot struct {
	Name  string
	Flags net.Flags
	Addrs []netip.Addr
}

// virtualNamePrefixes lists interface name prefixes (lower-case) that are VPN
// tunnels, hypervisor bridges, container networks or Apple peer-to-peer links.
// They must never be treated as "Wi-Fi or cable is connected": a VPN going down
// (utun/ipsec/ppp/wg) or a VM bridge staying up (bridge100/vmnet) says nothing
// about the physical link.
var virtualNamePrefixes = []string{
	"utun", "tun", "tap", "wg", "ipsec", "ppp", "gif", "stf",
	"awdl", "llw", "anpi", "ap1",
	"bridge", "vmnet", "vboxnet", "docker", "br-", "veth", "virbr",
	"zt", "tailscale", "feth",
	// Windows friendly names. "Local Area Connection* N" (with the asterisk)
	// are Wi-Fi Direct virtual adapters; plain "Local Area Connection" is a
	// real NIC on older Windows and must stay eligible.
	"vethernet", "virtualbox", "vmware", "local area connection*",
	"openvpn", "wireguard", "zerotier", "nordlynx", "proton",
}

// IsPhysicalLinkCandidate reports whether snapshot is a real Wi-Fi/Ethernet
// link: Up + Running, not loopback/point-to-point, not a known virtual/VPN
// adapter, and holding at least one routable address (non-loopback,
// non-link-local; APIPA 169.254/16 does not count).
func IsPhysicalLinkCandidate(s LinkSnapshot) bool {
	if s.Flags&net.FlagUp == 0 || s.Flags&net.FlagRunning == 0 {
		return false
	}
	if s.Flags&net.FlagLoopback != 0 || s.Flags&net.FlagPointToPoint != 0 {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(s.Name))
	if name == "" || IsExcludedVirtualAdapter(s.Name, "") {
		return false
	}
	for _, p := range virtualNamePrefixes {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	for _, a := range s.Addrs {
		if isRoutableLinkAddr(a) {
			return true
		}
	}
	return false
}

func isRoutableLinkAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return false
	}
	if a.IsLinkLocalUnicast() { // 169.254/16 and fe80::/10
		return false
	}
	return true
}

// PhysicalLinks returns every interface that IsPhysicalLinkCandidate accepts,
// sorted by name. It reads the live OS interface table and works whether or
// not the Lux tunnel/manager is running.
func PhysicalLinks() ([]PhysicalLink, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []PhysicalLink
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		snap := LinkSnapshot{Name: iface.Name, Flags: iface.Flags}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				snap.Addrs = append(snap.Addrs, addr.Unmap())
			}
		}
		if !IsPhysicalLinkCandidate(snap) {
			continue
		}
		link := PhysicalLink{Name: iface.Name}
		for _, a := range snap.Addrs {
			if isRoutableLinkAddr(a) {
				link.Addrs = append(link.Addrs, a.String())
			}
		}
		out = append(out, link)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
