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

	if err := acquireCoreLockOrKillExisting(lockPath, os.Geteuid()); err != nil {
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

func TestLockPathForRoot(t *testing.T) {
	got := lockPathFor("/home/lux", 0)
	want := filepath.Join("/home/lux", "lux_core.lock")
	if got != want {
		t.Fatalf("root lock path: got %q, want %q", got, want)
	}
}

func TestLockPathForNonRootIsPerUID(t *testing.T) {
	got := lockPathFor("/home/lux", 501)
	want := filepath.Join("/home/lux", "lux_core_501.lock")
	if got != want {
		t.Fatalf("non-root lock path: got %q, want %q", got, want)
	}

	// A different UID must map to a different path so two standard users never
	// share (and fight over) one lock file.
	other := lockPathFor("/home/lux", 502)
	if other == got {
		t.Fatalf("uid 501 and 502 produced the same lock path %q", got)
	}
}

func TestLockPathForEmptyHome(t *testing.T) {
	if got := lockPathFor("", 0); got != "" {
		t.Fatalf("empty home should yield empty path, got %q", got)
	}
	if got := lockPathFor("", 501); got != "" {
		t.Fatalf("empty home should yield empty path, got %q", got)
	}
}

func TestIsPermissionErr(t *testing.T) {
	for _, e := range []error{syscall.EACCES, syscall.EPERM} {
		if !isPermissionErr(e) {
			t.Errorf("expected %v to be classified as a permission error", e)
		}
	}
	if isPermissionErr(nil) {
		t.Error("nil must not be a permission error")
	}
	if isPermissionErr(syscall.ENOENT) {
		t.Error("ENOENT must not be classified as a permission error")
	}
}

// A non-root caller must acquire its own per-UID lock even when a root-owned
// global lock exists in the same directory (simulated here with a 0400 file it
// cannot open for writing). lockPathFor keeps the two paths distinct.
func TestNonRootLockAvoidsGlobalLock(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("must run unprivileged to exercise the per-UID lock path")
	}
	home := t.TempDir()
	global := lockPathFor(home, 0)
	if err := os.WriteFile(global, []byte("1\n"), 0o400); err != nil {
		t.Fatalf("seed global lock: %v", err)
	}

	perUID := lockPathFor(home, os.Geteuid())
	if perUID == global {
		t.Fatalf("per-UID path %q collided with global path", perUID)
	}
	if err := acquireCoreLockOrKillExisting(perUID, os.Geteuid()); err != nil {
		t.Fatalf("non-root acquire on per-UID lock failed: %v", err)
	}
	if singleInstanceLockFile != nil {
		_ = singleInstanceLockFile.Close()
		singleInstanceLockFile = nil
	}
}
