//go:build !windows

package main

import (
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

func ensureSingleInstance() {
	homeDir := constants.Path.HomeDir()
	if homeDir == "" {
		return
	}
	lockPath := filepath.Join(homeDir, "lux_core.lock")
	if err := acquireCoreLockOrKillExisting(lockPath); err != nil {
		log.Warnln(log.FormatLog(log.InitPrefix, "another lux_core instance still holds lock (%v), exiting"), err)
		os.Exit(1)
	}
}

func acquireCoreLockOrKillExisting(lockPath string) error {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return err
	}

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Warnln(log.FormatLog(log.InitPrefix, "another lux_core instance is detected (%s), terminating existing instances..."), lockPath)
		killOtherCoreInstances(lockPath)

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

func killOtherCoreInstances(lockPath string) {
	myPid := os.Getpid()
	parentPid := os.Getppid()

	// 1. Kill the PID recorded in the lock file first (graceful SIGTERM then SIGKILL).
	if raw, err := os.ReadFile(lockPath); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 && pid != myPid && pid != parentPid {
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

	// 2. Sweep any stray lux_core / lux_core_real processes (excluding self/parent).
	for _, procName := range []string{"lux_core_real", "lux_core"} {
		out, err := exec.Command("pgrep", "-x", procName).Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			pid, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil || pid <= 1 || pid == myPid || pid == parentPid {
				continue
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}
