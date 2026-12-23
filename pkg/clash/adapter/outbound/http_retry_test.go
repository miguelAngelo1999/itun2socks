package outbound

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func listenMockProxy(t *testing.T, handler func(attempt int32, conn net.Conn)) (string, int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	var attempts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := attempts.Add(1)
			go func(attempt int32, conn net.Conn) {
				defer conn.Close()
				handler(attempt, conn)
			}(n, c)
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port, &attempts
}

func TestHttpDialContext_RetriesOnceOnFirstConnectEOF(t *testing.T) {
	host, port, attempts := listenMockProxy(t, func(attempt int32, c net.Conn) {
		_, _ = http.ReadRequest(bufio.NewReader(c))
		if attempt == 1 {
			// Simulate abrupt upstream EOF before sending HTTP response.
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		// Wait for client payload first (matches TLS CONNECT) so shakeHand's
		// temporary bufio.Reader doesn't swallow server-first bytes.
		reqBuf := make([]byte, 4)
		if _, err := io.ReadFull(c, reqBuf); err == nil {
			_, _ = io.WriteString(c, "pong")
		}
	})

	h := NewHttp(HttpOption{Name: "RetryProxy", Server: host, Port: port})
	start := time.Now()
	conn, err := h.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 443})
	elapsed := time.Since(start)
	require.NoError(t, err)
	defer conn.Close()

	assert.Equal(t, int32(2), attempts.Load())
	assert.GreaterOrEqual(t, elapsed, 45*time.Millisecond, "retry should wait jittered 50-100ms backoff")

	_, err = io.WriteString(conn, "ping")
	require.NoError(t, err)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, "pong", string(buf))
}

func TestHttpDialContext_RetriesOnceOnFirstConnectRST(t *testing.T) {
	host, port, attempts := listenMockProxy(t, func(attempt int32, c net.Conn) {
		_, _ = http.ReadRequest(bufio.NewReader(c))
		if attempt == 1 {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	})

	h := NewHttp(HttpOption{Name: "RSTProxy", Server: host, Port: port})
	conn, err := h.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 443})
	require.NoError(t, err)
	defer conn.Close()

	assert.Equal(t, int32(2), attempts.Load())
}

func TestHttpDialContext_RetriesAtMostOnce(t *testing.T) {
	host, port, attempts := listenMockProxy(t, func(attempt int32, c net.Conn) {
		_, _ = http.ReadRequest(bufio.NewReader(c))
		// Always close without responding.
	})

	h := NewHttp(HttpOption{Name: "AlwaysEOF", Server: host, Port: port})
	_, err := h.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 443})
	require.Error(t, err)
	assert.Equal(t, int32(2), attempts.Load(), "must retry exactly once, not loop")
}

func TestHttpDialContext_DoesNotRetryOnNonTransientHTTPStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		resp string
	}{
		{"403 Forbidden", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"},
		{"407 Auth Required", "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, port, attempts := listenMockProxy(t, func(_ int32, c net.Conn) {
				_, _ = http.ReadRequest(bufio.NewReader(c))
				_, _ = io.WriteString(c, tc.resp)
			})
			h := NewHttp(HttpOption{Name: "DenyProxy", Server: host, Port: port})
			_, err := h.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 443})
			require.Error(t, err)
			assert.Equal(t, int32(1), attempts.Load(), "must not retry on %s", tc.name)
		})
	}
}

func TestHttpDialContext_RespectsCancelledContextDuringRetryBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	host, port, attempts := listenMockProxy(t, func(attempt int32, c net.Conn) {
		_, _ = http.ReadRequest(bufio.NewReader(c))
		if attempt == 1 {
			cancel()
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	})

	h := NewHttp(HttpOption{Name: "CancelProxy", Server: host, Port: port})
	_, err := h.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 443})
	require.Error(t, err)
	assert.Equal(t, int32(1), attempts.Load(), "must not retry after context cancellation")
}

func TestHttpDialContext_RetriesOnceOnViaConnectEOF(t *testing.T) {
	viaHost, viaPort, attempts := listenMockProxy(t, func(attempt int32, c net.Conn) {
		br := bufio.NewReader(c)
		// First request is connectVia CONNECT to second hop.
		_, _ = http.ReadRequest(br)
		if attempt == 1 {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		// Second request is shakeHand CONNECT to destination.
		_, _ = http.ReadRequest(br)
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	})

	h := NewHttp(HttpOption{
		Name:   "ChainedProxy",
		Server: "inner-proxy.example.com",
		Port:   8082,
		Via:    net.JoinHostPort(viaHost, strconv.Itoa(viaPort)),
	})
	conn, err := h.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 443})
	require.NoError(t, err)
	defer conn.Close()

	assert.Equal(t, int32(2), attempts.Load())
}
