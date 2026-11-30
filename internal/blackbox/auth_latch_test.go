package blackbox

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthLatch_IgnoresTransientBlipsAndResetsOnSuccess(t *testing.T) {
	ClearAuthLatch()
	origNotify := NotifyAuthFailed
	origThresh := authFailThreshold
	origWin := authFailWindow
	origProbe := authLatchProbeInterval
	t.Cleanup(func() {
		NotifyAuthFailed = origNotify
		authFailThreshold = origThresh
		authFailWindow = origWin
		authLatchProbeInterval = origProbe
		ClearAuthLatch()
	})

	authFailThreshold = 4
	authFailWindow = 5 * time.Second
	authLatchProbeInterval = 50 * time.Millisecond

	var notified atomic.Int32
	NotifyAuthFailed = func() {
		notified.Add(1)
	}

	// 1-3 transient 407s must not latch or prompt UI.
	for i := 0; i < 3; i++ {
		ReportAuthFailed("proxy.corp:8082")
		if IsAuthLatched() {
			t.Fatalf("expected latch false after %d blips", i+1)
		}
		if notified.Load() != 0 {
			t.Fatalf("expected zero UI notifications after %d blips", i+1)
		}
	}

	// A single successful dial resets the streak completely.
	ReportAuthSuccess()
	for i := 0; i < 3; i++ {
		ReportAuthFailed("proxy.corp:8082")
		if IsAuthLatched() {
			t.Fatalf("expected streak reset after ReportAuthSuccess, latched at %d", i+1)
		}
	}

	// 4th consecutive 407 latches and fires NotifyAuthFailed once.
	ReportAuthFailed("proxy.corp:8082")
	if notified.Load() != 1 {
		t.Fatalf("expected 1 notification at threshold, got %d", notified.Load())
	}
	if !IsAuthLatched() {
		t.Fatalf("expected latch true immediately after hitting threshold")
	}

	// After probe interval elapses, IsAuthLatched allows exactly 1 self-healing probe.
	time.Sleep(60 * time.Millisecond)
	if IsAuthLatched() {
		t.Fatalf("expected IsAuthLatched to allow 1 self-healing probe after interval")
	}
	if !IsAuthLatched() {
		t.Fatalf("expected subsequent call before next interval to stay latched")
	}

	// When that probe succeeds, ReportAuthSuccess clears the latch permanently.
	ReportAuthSuccess()
	if IsAuthLatched() {
		t.Fatalf("expected ReportAuthSuccess to clear auth latch")
	}
}
