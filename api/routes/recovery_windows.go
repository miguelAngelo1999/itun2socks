//go:build windows

package routes

import (
	"context"
	"os/exec"
	"strings"
	"syscall"

	"github.com/igoogolx/itun2socks/pkg/sysproxy"
)

func flushOSDNSCachePlatform(ctx context.Context) []sysproxy.RecoveryStep {
	cmd := exec.CommandContext(ctx, "ipconfig", "/flushdns")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return []sysproxy.RecoveryStep{{
			Name:   "Windows DNS cache",
			OK:     false,
			Detail: msg,
		}}
	}
	return []sysproxy.RecoveryStep{{
		Name:   "Windows DNS cache",
		OK:     true,
		Detail: "Flushed Windows DNS Resolver Cache",
	}}
}
