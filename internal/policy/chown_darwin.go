//go:build darwin

package policy

import (
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
)

var (
	sudoOwnerMu     sync.RWMutex
	sudoOwnerUser   string
	sudoOwnerUID    int
	sudoOwnerGID    int
	sudoOwnerLoaded bool
)

func lookupSudoOwner() (int, int, bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER"))
	if sudoUser == "" || sudoUser == "root" {
		return 0, 0, false
	}

	sudoOwnerMu.RLock()
	if sudoOwnerLoaded && sudoOwnerUser == sudoUser {
		uid, gid := sudoOwnerUID, sudoOwnerGID
		sudoOwnerMu.RUnlock()
		return uid, gid, true
	}
	sudoOwnerMu.RUnlock()

	u, err := user.Lookup(sudoUser)
	if err != nil {
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}

	sudoOwnerMu.Lock()
	sudoOwnerUser = sudoUser
	sudoOwnerUID = uid
	sudoOwnerGID = gid
	sudoOwnerLoaded = true
	sudoOwnerMu.Unlock()
	return uid, gid, true
}

// ChownToSudoUser changes ownership of path to SUDO_USER when running as root
// via sudo on macOS, preventing root-owned files inside the desktop user's
// Application Support directory.
func ChownToSudoUser(path string) {
	if path == "" {
		return
	}
	uid, gid, ok := lookupSudoOwner()
	if !ok {
		return
	}
	_ = os.Lchown(path, uid, gid)
}
