package dialer

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMultiIfaceFallback_PrimaryWinsFast(t *testing.T) {
	ClearMultiIfaceCache()
	origDial := dialSingleFn
	origList := listCandidatesFn
	t.Cleanup(func() {
		dialSingleFn = origDial
		listCandidatesFn = origList
		ClearMultiIfaceCache()
	})

	listCandidatesFn = func(network string) []string {
		return []string{"en7", "en0"}
	}

	var calls sync.Map
	dialSingleFn = func(ctx context.Context, network string, destination net.IP, port string, opt *option) (net.Conn, error) {
		v, _ := calls.LoadOrStore(opt.interfaceName, new(atomic.Int32))
		v.(*atomic.Int32).Add(1)
		if opt.interfaceName == "" {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		return nil, errors.New("should not be dialed")
	}

	opt := &option{multiIfaceFallback: true}
	conn, err := dialContextMultiIface(context.Background(), "tcp4", net.ParseIP("10.8.0.1"), "8082", opt)
	if err != nil {
		t.Fatalf("expected primary dial to succeed, got %v", err)
	}
	_ = conn.Close()

	if _, dialed := calls.Load("en0"); dialed {
		t.Fatalf("expected alternate interface en0 not to be dialed when primary succeeds fast")
	}
	if _, dialed := calls.Load("en7"); dialed {
		t.Fatalf("expected alternate interface en7 not to be dialed when primary succeeds fast")
	}
}

func TestMultiIfaceFallback_SecondaryWinsAndCaches(t *testing.T) {
	ClearMultiIfaceCache()
	origDial := dialSingleFn
	origList := listCandidatesFn
	t.Cleanup(func() {
		dialSingleFn = origDial
		listCandidatesFn = origList
		ClearMultiIfaceCache()
	})

	listCandidatesFn = func(network string) []string {
		return []string{"en7", "en0"}
	}

	var primaryCalls, en7Calls, en0Calls atomic.Int32
	dialSingleFn = func(ctx context.Context, network string, destination net.IP, port string, opt *option) (net.Conn, error) {
		switch opt.interfaceName {
		case "":
			primaryCalls.Add(1)
			return nil, errors.New("primary route unreachable")
		case "en7":
			en7Calls.Add(1)
			return nil, errors.New("en7 unreachable")
		case "en0":
			en0Calls.Add(1)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		default:
			return nil, errors.New("unknown interface")
		}
	}

	opt := &option{multiIfaceFallback: true}
	ip := net.ParseIP("10.8.0.1")

	c1, err := dialContextMultiIface(context.Background(), "tcp4", ip, "8082", opt)
	if err != nil {
		t.Fatalf("first dial failed: %v", err)
	}
	_ = c1.Close()

	if primaryCalls.Load() != 1 || en0Calls.Load() != 1 {
		t.Fatalf("unexpected call counts after first dial: primary=%d en0=%d", primaryCalls.Load(), en0Calls.Load())
	}

	// Second dial should hit cached en0 directly without retrying primary or en7.
	c2, err := dialContextMultiIface(context.Background(), "tcp4", ip, "8082", opt)
	if err != nil {
		t.Fatalf("second dial failed: %v", err)
	}
	_ = c2.Close()

	if primaryCalls.Load() != 1 {
		t.Fatalf("expected cached fast path not to hit primary, primaryCalls=%d", primaryCalls.Load())
	}
	if en7Calls.Load() != 1 {
		t.Fatalf("expected cached fast path not to hit en7, en7Calls=%d", en7Calls.Load())
	}
	if en0Calls.Load() != 2 {
		t.Fatalf("expected second dial to go directly via cached en0, en0Calls=%d", en0Calls.Load())
	}
}

func TestMultiIfaceFallback_EvictsStaleCache(t *testing.T) {
	ClearMultiIfaceCache()
	origDial := dialSingleFn
	origList := listCandidatesFn
	t.Cleanup(func() {
		dialSingleFn = origDial
		listCandidatesFn = origList
		ClearMultiIfaceCache()
	})

	listCandidatesFn = func(network string) []string {
		return []string{"en0", "en7"}
	}

	var en0Fails atomic.Bool
	dialSingleFn = func(ctx context.Context, network string, destination net.IP, port string, opt *option) (net.Conn, error) {
		switch opt.interfaceName {
		case "":
			return nil, errors.New("primary unreachable")
		case "en0":
			if en0Fails.Load() {
				return nil, errors.New("en0 disconnected")
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		case "en7":
			if !en0Fails.Load() {
				// Delay slightly on the first call so en0 wins reliably.
				select {
				case <-time.After(30 * time.Millisecond):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return nil, errors.New("en7 failed")
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		default:
			return nil, errors.New("unknown")
		}
	}

	opt := &option{multiIfaceFallback: true}
	ip := net.ParseIP("10.8.0.1")

	c1, err := dialContextMultiIface(context.Background(), "tcp4", ip, "8082", opt)
	if err != nil {
		t.Fatalf("first dial failed: %v", err)
	}
	_ = c1.Close()

	// Now en0 breaks and en7 becomes reachable: stale cache must evict and discover en7.
	en0Fails.Store(true)
	c2, err := dialContextMultiIface(context.Background(), "tcp4", ip, "8082", opt)
	if err != nil {
		t.Fatalf("expected fallback after cache eviction to succeed via en7, got %v", err)
	}
	_ = c2.Close()

	if got := getCachedMultiIface("10.8.0.1:8082"); got != "en7" {
		t.Fatalf("expected cache updated to en7, got %q", got)
	}
}

func TestMultiIfaceFallback_SingleCandidateNoRace(t *testing.T) {
	ClearMultiIfaceCache()
	origDial := dialSingleFn
	origList := listCandidatesFn
	t.Cleanup(func() {
		dialSingleFn = origDial
		listCandidatesFn = origList
		ClearMultiIfaceCache()
	})

	listCandidatesFn = func(network string) []string {
		return []string{"en0"}
	}

	var gotIfaces []string
	dialSingleFn = func(ctx context.Context, network string, destination net.IP, port string, opt *option) (net.Conn, error) {
		gotIfaces = append(gotIfaces, opt.interfaceName)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	opt := &option{multiIfaceFallback: true}
	c, err := dialContextMultiIface(context.Background(), "tcp4", net.ParseIP("10.8.0.1"), "8082", opt)
	if err != nil {
		t.Fatalf("single candidate dial failed: %v", err)
	}
	_ = c.Close()
	if len(gotIfaces) != 1 || gotIfaces[0] != "" {
		t.Fatalf("expected direct unbound dial when <=1 candidate, got %v", gotIfaces)
	}
}

func TestIsExcludedMultiIfaceIP(t *testing.T) {
	tests := []struct {
		ip       string
		wantV6   bool
		excluded bool
	}{
		{"10.255.0.1", false, true},
		{"198.18.0.1", false, true},
		{"198.19.1.5", false, true},
		{"169.254.228.180", false, true},
		{"127.0.0.1", false, true},
		{"10.60.1.13", false, false},
		{"192.168.1.11", false, false},
		{"10.10.102.105", false, false},
		{"::1", true, true},
		{"fe80::1", true, true},
		{"2001:db8::1", true, false},
	}

	for _, tc := range tests {
		ip := net.ParseIP(tc.ip)
		if got := isExcludedMultiIfaceIP(ip, tc.wantV6); got != tc.excluded {
			t.Errorf("isExcludedMultiIfaceIP(%s, wantV6=%v) = %v, want %v", tc.ip, tc.wantV6, got, tc.excluded)
		}
	}
}

func TestMultiIfaceStagger_ConstantsAndRecentPrimarySuccess(t *testing.T) {
	ClearMultiIfaceCache()
	origDial := dialSingleFn
	origList := listCandidatesFn
	origNow := nowFn
	t.Cleanup(func() {
		dialSingleFn = origDial
		listCandidatesFn = origList
		nowFn = origNow
		ClearMultiIfaceCache()
	})

	if multiIfaceStagger != 400*time.Millisecond {
		t.Fatalf("expected multiIfaceStagger to be 400ms, got %v", multiIfaceStagger)
	}

	now := time.Unix(1000, 0)
	nowFn = func() time.Time { return now }

	listCandidatesFn = func(network string) []string {
		return []string{"en7", "en0"}
	}

	var primaryDelay time.Duration
	var primaryFail atomic.Bool
	var altCalls atomic.Int32
	dialSingleFn = func(ctx context.Context, network string, destination net.IP, port string, opt *option) (net.Conn, error) {
		if opt.interfaceName == "" {
			if primaryFail.Load() {
				return nil, errors.New("primary failed immediately")
			}
			if primaryDelay > 0 {
				select {
				case <-time.After(primaryDelay):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		altCalls.Add(1)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	opt := &option{multiIfaceFallback: true}
	ip := net.ParseIP("10.8.0.1")
	key := "10.8.0.1:8082"

	// Before any primary success, stagger is base 400ms.
	if got := effectiveMultiIfaceStagger(key); got != 400*time.Millisecond {
		t.Fatalf("expected base stagger 400ms, got %v", got)
	}

	// Slow primary at 220ms (< 400ms) must NOT trigger alternate dials.
	primaryDelay = 220 * time.Millisecond
	c1, err := dialContextMultiIface(context.Background(), "tcp4", ip, "8082", opt)
	if err != nil {
		t.Fatalf("expected slow primary dial to succeed, got %v", err)
	}
	_ = c1.Close()
	if altCalls.Load() != 0 {
		t.Fatalf("expected 0 alternate dials at 220ms (<400ms stagger), got %d", altCalls.Load())
	}

	// Recent primary success must extend stagger to avoid duplicate dial bursts.
	if got := effectiveMultiIfaceStagger(key); got <= 400*time.Millisecond {
		t.Fatalf("expected extended stagger after recent primary success, got %v", got)
	}

	// At 550ms (> 400ms base, < extended stagger), alternate interfaces must still NOT be dialed.
	primaryDelay = 550 * time.Millisecond
	c2, err := dialContextMultiIface(context.Background(), "tcp4", ip, "8082", opt)
	if err != nil {
		t.Fatalf("expected slow primary dial after recent success to succeed, got %v", err)
	}
	_ = c2.Close()
	if altCalls.Load() != 0 {
		t.Fatalf("expected 0 alternate dials at 550ms after recent primary success, got %d", altCalls.Load())
	}

	// Hard primary failure must still fall back immediately without waiting for extended stagger.
	primaryFail.Store(true)
	start := time.Now()
	c3, err := dialContextMultiIface(context.Background(), "tcp4", ip, "8082", opt)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected immediate fallback on primary hard failure, got %v", err)
	}
	_ = c3.Close()
	if elapsed > 200*time.Millisecond {
		t.Fatalf("expected immediate fallback on primary failure, took %v", elapsed)
	}
	if altCalls.Load() == 0 {
		t.Fatalf("expected alternate interface to be dialed on primary failure")
	}
	if got := effectiveMultiIfaceStagger(key); got != 400*time.Millisecond {
		t.Fatalf("expected primary failure to clear recent success cache and reset stagger to 400ms, got %v", got)
	}
}
