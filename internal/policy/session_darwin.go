//go:build darwin

package policy

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func currentOSSessionID(_ string) string {
	var bootSec int64
	if tv, err := unix.SysctlTimeval("kern.boottime"); err == nil && tv != nil {
		bootSec = tv.Sec
	}

	var consoleMtime int64
	var consoleUID uint32
	var hasConsole bool
	var st syscall.Stat_t
	if err := syscall.Stat("/dev/console", &st); err == nil {
		consoleMtime = st.Mtimespec.Sec
		consoleUID = st.Uid
		hasConsole = true
	}

	if bootSec == 0 && consoleMtime == 0 {
		return ""
	}

	uid := desktopUIDDarwin(consoleUID, hasConsole)
	return fmt.Sprintf("mac:%d:%d:%d", bootSec, consoleMtime, uid)
}

func desktopUIDDarwin(consoleUID uint32, hasConsole bool) int {
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" {
		if u, err := user.Lookup(sudoUser); err == nil {
			if parsed, err := strconv.Atoi(u.Uid); err == nil {
				return parsed
			}
		}
	}
	if uid := os.Getuid(); uid != 0 {
		return uid
	}
	if hasConsole {
		return int(consoleUID)
	}
	return 0
}
