package executor

import (
	"errors"
	"testing"
)

type fakeStartCloser struct {
	startErr error
	started  bool
	closed   bool
}

func (f *fakeStartCloser) Start() error {
	if f.startErr != nil {
		return f.startErr
	}
	f.started = true
	return nil
}

func (f *fakeStartCloser) Close() error {
	f.closed = true
	return nil
}

func TestStartMixedComponentsRollbackOnTunFailure(t *testing.T) {
	sys := &fakeStartCloser{}
	tunErr := errors.New("tun init failed")
	tun := &fakeStartCloser{startErr: tunErr}

	err := startMixedComponents(sys, tun)
	if !errors.Is(err, tunErr) {
		t.Fatalf("expected tunErr, got %v", err)
	}
	if !sys.started {
		t.Fatalf("expected sys to have been started")
	}
	if !sys.closed {
		t.Fatalf("expected sys.Close() rollback when tun.Start() fails")
	}
}

func TestStartMixedComponentsStopsEarlyOnSysFailure(t *testing.T) {
	sysErr := errors.New("sysproxy failed")
	sys := &fakeStartCloser{startErr: sysErr}
	tun := &fakeStartCloser{}

	err := startMixedComponents(sys, tun)
	if !errors.Is(err, sysErr) {
		t.Fatalf("expected sysErr, got %v", err)
	}
	if tun.started {
		t.Fatalf("expected tun not to start when sys.Start() fails")
	}
	if sys.closed {
		t.Fatalf("expected sys.Close() not called when sys.Start() failed")
	}
}

func TestStartMixedComponentsSuccess(t *testing.T) {
	sys := &fakeStartCloser{}
	tun := &fakeStartCloser{}

	if err := startMixedComponents(sys, tun); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !sys.started || !tun.started || sys.closed || tun.closed {
		t.Fatalf("unexpected state: sys=%+v tun=%+v", sys, tun)
	}
}

func TestStartMixedComponentsNilGuard(t *testing.T) {
	valid := &fakeStartCloser{}
	if err := startMixedComponents(nil, valid); err == nil {
		t.Fatalf("expected error when sys is nil")
	}
	if err := startMixedComponents(valid, nil); err == nil {
		t.Fatalf("expected error when tun is nil")
	}
	if err := startMixedComponents(nil, nil); err == nil {
		t.Fatalf("expected error when both sys and tun are nil")
	}
}
