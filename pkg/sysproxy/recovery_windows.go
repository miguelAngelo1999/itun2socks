//go:build windows

package sysproxy

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"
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
			Detail: "Disabled system proxy and cleared proxy env vars",
		})
	}

	steps = append(steps, clearStuckLoopbackProxyServer())
	steps = append(steps, resetStuckLoopbackWinHTTP())
	return steps
}

func clearStuckLoopbackProxyServer() RecoveryStep {
	const name = "Stuck loopback proxy address"
	key, err := openUserKey(
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.QUERY_VALUE|registry.SET_VALUE,
	)
	if err != nil {
		return RecoveryStep{Name: name, OK: false, Detail: err.Error()}
	}
	defer key.Close()

	val, _, err := key.GetStringValue("ProxyServer")
	if err == registry.ErrNotExist {
		return RecoveryStep{Name: name, OK: true, Detail: "No stuck loopback proxy address found"}
	}
	if err != nil {
		return RecoveryStep{Name: name, OK: false, Detail: err.Error()}
	}
	if !isLoopbackProxyValue(val) {
		return RecoveryStep{Name: name, OK: true, Detail: "Preserved non-loopback ProxyServer entry"}
	}
	if err := key.DeleteValue("ProxyServer"); err != nil && err != registry.ErrNotExist {
		return RecoveryStep{Name: name, OK: false, Detail: err.Error()}
	}
	if err := notifyWinInetProxySettingsChanged(); err != nil {
		return RecoveryStep{
			Name:   name,
			OK:     true,
			Detail: fmt.Sprintf("Removed stuck loopback ProxyServer (%v)", err),
		}
	}
	return RecoveryStep{Name: name, OK: true, Detail: "Removed stuck loopback ProxyServer"}
}

func resetStuckLoopbackWinHTTP() RecoveryStep {
	const name = "WinHTTP loopback proxy"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	showCmd := exec.CommandContext(ctx, "netsh", "winhttp", "show", "proxy")
	showCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := showCmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return RecoveryStep{Name: name, OK: false, Detail: msg}
	}

	if !isLoopbackProxyValue(string(out)) {
		return RecoveryStep{Name: name, OK: true, Detail: "No loopback WinHTTP proxy set"}
	}

	resetCmd := exec.CommandContext(ctx, "netsh", "winhttp", "reset", "proxy")
	resetCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	resetOut, resetErr := resetCmd.CombinedOutput()
	if resetErr != nil {
		msg := strings.TrimSpace(string(resetOut))
		if msg == "" {
			msg = resetErr.Error()
		}
		return RecoveryStep{Name: name, OK: false, Detail: msg}
	}
	return RecoveryStep{Name: name, OK: true, Detail: "Reset loopback WinHTTP proxy"}
}
