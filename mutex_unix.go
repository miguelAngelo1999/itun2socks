//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/pkg/log"
)

var singleInstanceLockFile *os.File

// lockPathFor returns the single-instance lock path for the given home dir and
// effective UID. Root uses the global lock so it keeps cleaning up every
// instance. A non-root user gets a per-UID lock so it never fights over (or is
// blocked by) a root-owned /…/lux_core.lock that a prior admin run created.
func lockPathFor(homeDir string, euid int) string {
	if homeDir == "" {
		return ""
	}
	if euid == 0 {
		return filepath.Join(homeDir, "lux_core.lock")
	}
	return filepath.Join(homeDir, fmt.Sprintf("lux_core_%d.lock", euid))
}

// isPermissionErr reports whether err is a permission/ownership failure
// (EACCES/EPERM, e.g. a root-owned lock file that an unprivileged user cannot
// open for writing).
func isPermissionErr(err error) bool {
	return errors.Is(err, os.ErrPermission) ||
		errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM)
}

func ensureSingleInstance() {
	homeDir := constants.Path.HomeDir()
	if homeDir == "" {
		return
	}
	euid := os.Geteuid()
	lockPath := lockPathFor(homeDir, euid)
	err := acquireCoreLockOrKillExisting(lockPath, euid)
	// A standard user can inherit a root-owned global lock from a prior admin
	// run. If even the per-UID path is unwritable, fall back to a second
	// per-UID path under the temp dir so startup never hard-fails on EACCES.
	if err != nil && euid != 0 && isPermissionErr(err) {
		fallback := filepath.Join(os.TempDir(), fmt.Sprintf("lux_core_%d.lock", euid))
		if fallback != lockPath {
			log.Warnln(log.FormatLog(log.InitPrefix, "lock %s not writable (%v), falling back to %s"), lockPath, err, fallback)
			err = acquireCoreLockOrKillExisting(fallback, euid)
		}
	}
	if err != nil {
		log.Warnln(log.FormatLog(log.InitPrefix, "another lux_core instance still holds lock (%v), exiting"), err)
		os.Exit(1)
	}
}

func acquireCoreLockOrKillExisting(lockPath string, euid int) error {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return err
	}

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Warnln(log.FormatLog(log.InitPrefix, "another lux_core instance is detected (%s), terminating existing instances..."), lockPath)
		killOtherCoreInstances(lockPath, euid)

		var acquired bool
		for i := 0; i < 15; i++ {
			if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
				acquired = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !acquired {
			_ = f.Close()
			return fmt.Errorf("lock %s still held after terminating existing instances", lockPath)
		}
	}

	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	_ = f.Sync()
	singleInstanceLockFile = f
	return nil
}

func killOtherCoreInstances(lockPath string, euid int) {
	myPid := os.Getpid()
	parentPid := os.Getppid()

	// A non-root user must never try to signal a root-owned (or other user's)
	// process: syscall.Kill returns EPERM, which would otherwise spin the retry
	// loop. canSignal gates every kill so we only touch our own processes.
	canSignal := func(pid int) bool {
		if pid <= 1 || pid == myPid || pid == parentPid {
			return false
		}
		if euid == 0 {
			return true
		}
		return pidOwnedByUID(pid, euid)
	}

	// 1. Kill the PID recorded in the lock file first (graceful SIGTERM then SIGKILL).
	if raw, err := os.ReadFile(lockPath); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && canSignal(pid) {
			_ = syscall.Kill(pid, syscall.SIGTERM)
			for i := 0; i < 10; i++ {
				if err := syscall.Kill(pid, 0); err != nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}

	// 2. Sweep any stray lux_core / lux_core_real processes (excluding self/parent
	// and, when unprivileged, anything not owned by the current UID).
	for _, procName := range []string{"lux_core_real", "lux_core"} {
		out, err := exec.Command("pgrep", "-x", procName).Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			pid, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil || !canSignal(pid) {
				continue
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// pidOwnedByUID reports whether the process pid runs as the given UID. It uses
// `ps -o uid= -p <pid>` (portable across macOS and Linux). On any error it
// returns false so an unprivileged caller never attempts to signal a process
// it may not own.
func pidOwnedByUID(pid, uid int) bool {
	out, err := exec.Command("ps", "-o", "uid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return false
	}
	ownerUID, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return false
	}
	return ownerUID == uid
}
