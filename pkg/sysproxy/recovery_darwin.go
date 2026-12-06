//go:build darwin && !ios

package sysproxy

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/igoogolx/itun2socks/internal/constants"
)

func forceResetPlatform() []RecoveryStep {
	steps := make([]RecoveryStep, 0, 3)

	if err := Clear(""); err != nil {
		steps = append(steps, RecoveryStep{
			Name:   "System proxy & environment",
			OK:     false,
			Detail: err.Error(),
		})
	} else {
		steps = append(steps, RecoveryStep{
			Name:   "System proxy & environment",
			OK:     true,
			Detail: "Disabled web/HTTPS proxies and cleared proxy env vars",
		})
	}

	services := recoveryNetworkServices()
	steps = append(steps, disableSocksProxies(services))
	steps = append(steps, restoreHijackedDNS(services))
	return steps
}

func recoveryNetworkServices() []string {
	if services := getAllNetworkServices(); len(services) > 0 {
		return services
	}
	if active, err := getActiveNetworkInterface(); err == nil && strings.TrimSpace(active) != "" {
		return []string{active}
	}
	return nil
}

func disableSocksProxies(services []string) RecoveryStep {
	const name = "SOCKS proxy"
	if len(services) == 0 {
		return RecoveryStep{Name: name, OK: true, Detail: "No active network services found"}
	}
	disabled := 0
	for _, svc := range services {
		if err := disableProxy(proxyTypeSOCKS, svc); err == nil {
			disabled++
		}
	}
	if disabled == 0 {
		return RecoveryStep{
			Name:   name,
			OK:     false,
			Detail: "Could not turn off SOCKS proxy on active services",
		}
	}
	return RecoveryStep{
		Name:   name,
		OK:     true,
		Detail: fmt.Sprintf("Disabled SOCKS proxy on %d service(s)", disabled),
	}
}

func restoreHijackedDNS(services []string) RecoveryStep {
	const name = "Hijacked DNS"
	if len(services) == 0 {
		return RecoveryStep{Name: name, OK: true, Detail: "No active network services found"}
	}
	restored := 0
	var lastErr error
	for _, svc := range services {
		out, err := exec.Command("networksetup", "-getdnsservers", svc).Output()
		if err != nil {
			continue
		}
		if !containsHijackedDNS(string(out), constants.HijackedDns) {
			continue
		}
		if err := exec.Command("networksetup", "-setdnsservers", svc, "empty").Run(); err != nil {
			lastErr = err
		} else {
			restored++
		}
	}
	if lastErr != nil && restored == 0 {
		return RecoveryStep{Name: name, OK: false, Detail: lastErr.Error()}
	}
	if restored > 0 {
		return RecoveryStep{
			Name:   name,
			OK:     true,
			Detail: fmt.Sprintf("Restored DHCP DNS on %d service(s)", restored),
		}
	}
	return RecoveryStep{Name: name, OK: true, Detail: "No stuck Lux DNS entries found"}
}
