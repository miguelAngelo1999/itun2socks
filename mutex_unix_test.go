//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestAcquireCoreLockOrKillExisting(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "lux_core.lock")

	// Spawn a dummy sleep subprocess that holds an exclusive flock on lockPath.
	script := fmt.Sprintf(`python3 -c "import fcntl, os, time; f=open(%q,'w+'); fcntl.flock(f, fcntl.LOCK_EX); f.write(str(os.getpid())+'\n'); f.flush(); time.sleep(30)"`, lockPath)
	cmd := exec.Command("sh", "-c", script)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start holder: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		if singleInstanceLockFile != nil {
			_ = singleInstanceLockFile.Close()
			singleInstanceLockFile = nil
		}
	}()

	// Wait until the holder has written its PID and acquired flock.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(lockPath); err == nil && len(b) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if err := acquireCoreLockOrKillExisting(lockPath); err != nil {
		t.Fatalf("acquireCoreLockOrKillExisting failed: %v", err)
	}
	if singleInstanceLockFile == nil {
		t.Fatal("expected singleInstanceLockFile to be held open")
	}

	// Verify the previous holder was terminated.
	_ = cmd.Wait()
	if err := syscall.Kill(cmd.Process.Pid, 0); err == nil {
		t.Fatalf("expected old holder PID %d to be dead", cmd.Process.Pid)
	}
}
