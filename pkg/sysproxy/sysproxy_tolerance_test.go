package sysproxy

import (
	"errors"
	"testing"
)

func TestShouldTolerateProxyFailureNonRootDarwin(t *testing.T) {
	err := errors.New("exit status 14")
	tolerate, reason := shouldTolerateProxyFailure("darwin", 501, err)
	if !tolerate {
		t.Fatal("non-root darwin networksetup failure must be tolerated")
	}
	if reason == "" {
		t.Fatal("expected a non-empty reason when tolerating")
	}
}

func TestShouldTolerateProxyFailureRootDarwinIsFatal(t *testing.T) {
	err := errors.New("exit status 14")
	if tolerate, _ := shouldTolerateProxyFailure("darwin", 0, err); tolerate {
		t.Fatal("root darwin failure must stay fatal (preserve existing behavior)")
	}
}

func TestShouldTolerateProxyFailureNonDarwinIsFatal(t *testing.T) {
	err := errors.New("exit status 14")
	for _, goos := range []string{"linux", "windows"} {
		if tolerate, _ := shouldTolerateProxyFailure(goos, 501, err); tolerate {
			t.Fatalf("%s failure must stay fatal, only darwin is tolerated", goos)
		}
	}
}

func TestShouldTolerateProxyFailureNilErr(t *testing.T) {
	if tolerate, _ := shouldTolerateProxyFailure("darwin", 501, nil); tolerate {
		t.Fatal("a nil error is not a failure and must never be tolerated")
	}
}

func TestIsPermissionError(t *testing.T) {
	cases := []struct {
		msg  string
		want bool
	}{
		{"exit status 14", true},
		{"networksetup: permission denied", true},
		{"operation not permitted", true},
		{"authorization required", true},
		{"exit status 4", false},
		{"some other error", false},
	}
	for _, c := range cases {
		if got := isPermissionError(errors.New(c.msg)); got != c.want {
			t.Errorf("isPermissionError(%q) = %v, want %v", c.msg, got, c.want)
		}
	}
	if isPermissionError(nil) {
		t.Error("nil must not be a permission error")
	}
}

// Set must not fail on simulated non-root darwin. On non-darwin hosts
// getAllNetworkServices returns nil and SetWebProxy is a no-op stub returning
// nil, so Set() succeeds and records no adaptation. The test overrides the
// GOOS/EUID seams and the adaptation recorder to exercise the wiring
// deterministically without a real networksetup.
func TestSetTolerantOnSimulatedNonRootDarwin(t *testing.T) {
	if len(getAllNetworkServices()) != 0 {
		t.Skip("host reports network services; single-interface path not taken")
	}

	origGOOS, origEUID, origRecord := currentGOOS, currentEUID, recordAdaptFn
	t.Cleanup(func() {
		currentGOOS, currentEUID, recordAdaptFn = origGOOS, origEUID, origRecord
	})

	currentGOOS = func() string { return "darwin" }
	currentEUID = func() int { return 501 }
	var recordedMode, recordedReason string
	recordAdaptFn = func(mode, reason string) {
		recordedMode, recordedReason = mode, reason
	}

	if err := Set("127.0.0.1:1090", ""); err != nil {
		t.Fatalf("Set must not fail on simulated non-root darwin: %v", err)
	}
	if recordedMode != "" || recordedReason != "" {
		t.Fatalf("no adaptation should be recorded when SetWebProxy succeeds, got %q/%q", recordedMode, recordedReason)
	}
}
