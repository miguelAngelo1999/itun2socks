//go:build darwin && !ios

package routes

import (
	"context"
	"os/exec"
	"strings"

	"github.com/igoogolx/itun2socks/pkg/sysproxy"
)

func flushOSDNSCachePlatform(ctx context.Context) []sysproxy.RecoveryStep {
	dcCmd := exec.CommandContext(ctx, "/usr/bin/dscacheutil", "-flushcache")
	dcOut, dcErr := dcCmd.CombinedOutput()

	mdnsCmd := exec.CommandContext(ctx, "/usr/bin/killall", "-HUP", "mDNSResponder")
	mdnsOut, mdnsErr := mdnsCmd.CombinedOutput()

	if dcErr == nil && mdnsErr == nil {
		return []sysproxy.RecoveryStep{{
			Name:   "macOS DNS cache",
			OK:     true,
			Detail: "Flushed directory cache and mDNSResponder",
		}}
	}

	if dcErr == nil && mdnsErr != nil && !IsElevated {
		return []sysproxy.RecoveryStep{{
			Name:   "macOS DNS cache",
			OK:     true,
			Detail: "dscacheutil flushed (mDNSResponder requires elevation)",
		}}
	}

	var parts []string
	if dcErr != nil {
		msg := strings.TrimSpace(string(dcOut))
		if msg == "" {
			msg = dcErr.Error()
		}
		parts = append(parts, "dscacheutil: "+msg)
	}
	if mdnsErr != nil {
		msg := strings.TrimSpace(string(mdnsOut))
		if msg == "" {
			msg = mdnsErr.Error()
		}
		parts = append(parts, "mDNSResponder: "+msg)
	}
	return []sysproxy.RecoveryStep{{
		Name:   "macOS DNS cache",
		OK:     false,
		Detail: strings.Join(parts, "; "),
	}}
}
