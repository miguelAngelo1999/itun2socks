package local_server

import (
	"errors"
	"net"
	"strconv"
	"testing"
)

type failingCloser struct{ err error }

func (f failingCloser) RawAddress() string { return "" }
func (f failingCloser) Address() string    { return "" }
func (f failingCloser) Close() error       { return f.err }

func freeLocalAddr(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return "127.0.0.1:" + strconv.Itoa(port), port
}

// Regression (telemetry e7646b69, v1.50.169): a failing UDP close used to
// return early and leak the TCP listener, so the HTTP proxy port stayed bound
// inside lux_core and every later start failed with "Only one usage of each
// socket address" until the app was restarted.
func TestListenerClose_ReleasesTCPEvenWhenUDPCloseFails(t *testing.T) {
	addr, port := freeLocalAddr(t)
	l := NewListener(addr, port)
	if err := l.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	// Replace the UDP listener with one whose Close fails (after closing the
	// real one so the test does not leak it).
	_ = l.udpListener.Close()
	l.udpListener = failingCloser{err: errors.New("boom")}

	if err := l.Close(); err == nil {
		t.Fatal("expected the UDP close error to be reported")
	}

	// The TCP port must be free again: a restart binds immediately.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("TCP listener leaked, port %s still bound: %v", addr, err)
	}
	_ = ln.Close()
}

func TestListenerClose_IsIdempotentAndRestartable(t *testing.T) {
	addr, port := freeLocalAddr(t)
	l := NewListener(addr, port)
	for i := 0; i < 3; i++ {
		if err := l.Start(); err != nil {
			t.Fatalf("start #%d: %v", i+1, err)
		}
		if err := l.Close(); err != nil {
			t.Fatalf("close #%d: %v", i+1, err)
		}
		if err := l.Close(); err != nil {
			t.Fatalf("second close #%d must be a no-op: %v", i+1, err)
		}
	}
}
