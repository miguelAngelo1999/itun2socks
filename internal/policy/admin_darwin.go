//go:build darwin

package policy

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	darwinAdminCacheMu sync.RWMutex
	darwinAdminCache   = map[string]bool{}
)

func desktopUsernameDarwin() string {
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" {
		return sudoUser
	}
	if uid := os.Getuid(); uid != 0 {
		if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u.Username != "" {
			return u.Username
		}
		return ""
	}
	var st syscall.Stat_t
	if err := syscall.Stat("/dev/console", &st); err == nil {
		if u, err := user.LookupId(strconv.Itoa(int(st.Uid))); err == nil && u.Username != "" {
			return u.Username
		}
	}
	return ""
}

func isDesktopUserAdmin(_ string) bool {
	username := desktopUsernameDarwin()
	if username == "" {
		return false
	}
	if username == "root" {
		return true
	}

	darwinAdminCacheMu.RLock()
	cached, ok := darwinAdminCache[username]
	darwinAdminCacheMu.RUnlock()
	if ok {
		return cached
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", username, "admin").Run()
	isAdmin := err == nil

	darwinAdminCacheMu.Lock()
	darwinAdminCache[username] = isAdmin
	darwinAdminCacheMu.Unlock()
	return isAdmin
}
