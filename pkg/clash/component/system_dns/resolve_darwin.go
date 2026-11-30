package system_dns

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

var (
	luxTunPrefix    = netip.MustParsePrefix("10.255.0.0/16")
	luxFakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

func isExcludedDNSAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	return luxTunPrefix.Contains(addr) || luxFakeIPPrefix.Contains(addr)
}

func isPrivateDNSAddr(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

// parseScutilDNS extracts system DNS server addresses from `scutil --dns`
// output across all active resolvers (including VPN/supplemental resolvers),
// skipping mDNS and Lux's own TUN/FakeIP addresses. Private/VPN IPv4 servers
// are placed before public IPv4 servers, followed by IPv6 servers.
func parseScutilDNS(raw string) []string {
	var privV4, pubV4, otherV6 []string
	seen := make(map[string]struct{})

	addAddr := func(token string) {
		addr, err := netip.ParseAddr(strings.TrimSpace(token))
		if err != nil || isExcludedDNSAddr(addr) {
			return
		}
		key := addr.String()
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		if addr.Is4() {
			if isPrivateDNSAddr(addr) {
				privV4 = append(privV4, key)
			} else {
				pubV4 = append(pubV4, key)
			}
		} else {
			otherV6 = append(otherV6, key)
		}
	}

	blocks := strings.Split(raw, "\nresolver #")
	for i := 1; i < len(blocks); i++ {
		blk := blocks[i]
		isMDNS := false
		var candidates []string
		for _, line := range strings.Split(blk, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "options") && strings.Contains(trimmed, "mdns") {
				isMDNS = true
				break
			}
			if strings.HasPrefix(trimmed, "nameserver[") {
				if parts := strings.SplitN(trimmed, ":", 2); len(parts) == 2 {
					candidates = append(candidates, strings.TrimSpace(parts[1]))
				}
			}
		}
		if isMDNS {
			continue
		}
		for _, c := range candidates {
			addAddr(c)
		}
	}

	out := make([]string, 0, len(privV4)+len(pubV4)+len(otherV6))
	out = append(out, privV4...)
	out = append(out, pubV4...)
	out = append(out, otherV6...)
	return out
}

func ResolveServers(_ string) ([]string, error) {
	var servers []string
	seen := make(map[string]struct{})

	appendUnique := func(list []string) {
		for _, raw := range list {
			addr, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil || isExcludedDNSAddr(addr) {
				continue
			}
			key := addr.String()
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			servers = append(servers, key)
		}
	}

	if out, err := exec.Command("scutil", "--dns").Output(); err == nil {
		appendUnique(parseScutilDNS(string(out)))
	}

	service, err := getNetworkService()
	if err == nil {
		if dnsPayload, dnsErr := getDNSForPrimaryService(service); dnsErr == nil {
			appendUnique(dnsPayload.ServerAddresses)
		} else if len(servers) == 0 {
			return nil, dnsErr
		}
	} else if len(servers) == 0 {
		return nil, err
	}

	if len(servers) == 0 {
		return nil, fmt.Errorf("no system dns servers found")
	}
	return servers, nil
}

func execSCutilScript(ctx context.Context, script []string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "scutil")

	stdIn, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}

	stdOut, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		return nil, err
	}

	for _, line := range script {
		cmdLine := []byte(strings.TrimSpace(line) + "\n")
		n, err := stdIn.Write([]byte(strings.TrimSpace(line) + "\n"))
		if n != len(cmdLine) {
			return nil, fmt.Errorf("no all bytes written to scutil")
		}
		if err != nil {
			return nil, err
		}
	}

	buff := bufio.NewScanner(stdOut)
	var allText []string

	for buff.Scan() {
		allText = append(allText, buff.Text())
	}

	return allText, nil
}

func getNetworkService() (string, error) {
	script := []string{
		"open",
		"get State:/Network/Global/IPv4",
		"d.show",
		"close",
		"quit",
	}

	ipv4Settings, err := execSCutilScript(context.Background(), script)
	if err != nil {
		return "", err
	}

	for _, l := range ipv4Settings {
		parts := strings.Split(l, ":")
		if strings.TrimSpace(parts[0]) == "PrimaryService" {
			return strings.TrimSpace(parts[1]), nil
		}
	}

	return "", fmt.Errorf("didn't find primary service")
}

type DNSPayload struct {
	DomainName      string
	ServerAddresses []string
}

func getDNSForPrimaryService(service string) (*DNSPayload, error) {
	script := []string{
		"open",
		fmt.Sprintf("get State:/Network/Service/%s/DNS", service),
		"d.show",
		"close",
		"quit",
	}

	dnsSettings, err := execSCutilScript(context.Background(), script)
	if err != nil {
		return nil, err
	}

	var addresses []string
	domain := ""
	for i := 1; i < len(dnsSettings); i++ {
		parts := strings.SplitN(dnsSettings[i], ":", 2)
		if len(parts) < 2 {
			continue
		}
		if strings.TrimSpace(parts[0]) == "ServerAddresses" {
			i += 1
			for i < len(dnsSettings) && strings.TrimSpace(dnsSettings[i]) != "}" {
				dnsPart := strings.SplitN(dnsSettings[i], ":", 2)
				if len(dnsPart) == 2 {
					addresses = append(addresses, strings.TrimSpace(dnsPart[1]))
				}
				i++
			}
		}
		if strings.TrimSpace(parts[0]) == "DomainName" {
			domain = strings.TrimSpace(parts[1])
		}
	}

	return &DNSPayload{
		DomainName:      domain,
		ServerAddresses: addresses,
	}, nil
}
