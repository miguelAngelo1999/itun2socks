package http

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	N "github.com/igoogolx/itun2socks/pkg/clash/common/net"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
)

func TestHandleConn_ConnectFailureReturns502(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	in := make(chan C.ConnContext, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		HandleConn(server, in, nil)
	}()

	// Simulate tunnel consumer receiving the CONNECT and failing upstream dial.
	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		ctx := <-in
		defer ctx.Conn().Close()
		if err := N.RespondConnectIfPending(ctx.Conn(), errors.New("upstream dial refused")); err != nil {
			t.Errorf("RespondConnectIfPending(err) failed: %v", err)
		}
	}()

	if _, err := io.WriteString(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on failed upstream CONNECT, got %d %s", resp.StatusCode, resp.Status)
	}
	if resp.ProtoMajor != 1 || resp.ProtoMinor != 1 {
		t.Fatalf("expected HTTP/1.1 response, got %s", resp.Proto)
	}

	<-tunnelDone
	<-done
}

func TestHandleConn_ConnectSuccessReturns200AndRelays(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	in := make(chan C.ConnContext, 1)
	go HandleConn(server, in, nil)

	tunnelDone := make(chan error, 1)
	go func() {
		ctx := <-in
		defer ctx.Conn().Close()
		if err := N.RespondConnectIfPending(ctx.Conn(), nil); err != nil {
			tunnelDone <- err
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(ctx.Conn(), buf); err != nil {
			tunnelDone <- err
			return
		}
		if _, err := io.WriteString(ctx.Conn(), "echo:"+string(buf)); err != nil {
			tunnelDone <- err
			return
		}
		tunnelDone <- nil
	}()

	if _, err := io.WriteString(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(client)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 Connection established, got %d %s", resp.StatusCode, resp.Status)
	}
	if !strings.Contains(resp.Status, "Connection established") {
		t.Fatalf("unexpected status text: %q", resp.Status)
	}

	if _, err := io.WriteString(client, "ping"); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	reply := make([]byte, 9)
	if _, err := io.ReadFull(br, reply); err != nil {
		t.Fatalf("read tunnel reply: %v", err)
	}
	if string(reply) != "echo:ping" {
		t.Fatalf("unexpected tunnel reply: %q", string(reply))
	}

	if err := <-tunnelDone; err != nil {
		t.Fatalf("tunnel error: %v", err)
	}
}

func TestHandleConn_ConnectHTTP10AndIdempotentRespond(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	in := make(chan C.ConnContext, 1)
	go HandleConn(server, in, nil)

	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		ctx := <-in
		defer ctx.Conn().Close()
		// Wrap conn to ensure RespondConnectIfPending unwraps Upstream() any.
		wrapped := &upstreamWrapper{Conn: ctx.Conn()}
		if err := N.RespondConnectIfPending(wrapped, nil); err != nil {
			t.Errorf("first respond failed: %v", err)
		}
		// Second call with an error must be a no-op (already answered 200).
		if err := N.RespondConnectIfPending(wrapped, errors.New("late error")); err != nil {
			t.Errorf("second respond failed: %v", err)
		}
		_, _ = io.WriteString(ctx.Conn(), "ok")
	}()

	if _, err := io.WriteString(client, "CONNECT example.com:443 HTTP/1.0\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(client)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if line != "HTTP/1.0 200 Connection established\r\n" {
		t.Fatalf("unexpected HTTP/1.0 status line: %q", line)
	}
	empty, err := br.ReadString('\n')
	if err != nil || empty != "\r\n" {
		t.Fatalf("expected blank header terminator, got %q (err=%v)", empty, err)
	}
	body := make([]byte, 2)
	if _, err := io.ReadFull(br, body); err != nil || string(body) != "ok" {
		t.Fatalf("expected body %q, got %q (err=%v)", "ok", string(body), err)
	}
	<-tunnelDone
}

func TestHandleConn_PlainHTTPStillWorks(t *testing.T) {
	// Spin up an origin HTTP server that the tunnel connects to.
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		c, err := origin.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
	}()

	client, server := net.Pipe()
	defer client.Close()

	in := make(chan C.ConnContext, 1)
	go HandleConn(server, in, nil)

	go func() {
		ctx := <-in
		defer ctx.Conn().Close()
		d := net.Dialer{Timeout: 2 * time.Second}
		rc, err := d.DialContext(context.Background(), "tcp", origin.Addr().String())
		if err != nil {
			return
		}
		defer rc.Close()
		N.Relay(ctx.Conn(), rc)
	}()

	reqStr := "GET http://" + origin.Addr().String() + "/test HTTP/1.1\r\nHost: " + origin.Addr().String() + "\r\nProxy-Connection: close\r\n\r\n"
	if _, err := io.WriteString(client, reqStr); err != nil {
		t.Fatalf("write GET: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read plain HTTP response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "hello" {
		t.Fatalf("unexpected plain HTTP response: %d %q", resp.StatusCode, string(body))
	}
}

type upstreamWrapper struct {
	net.Conn
}

func (u *upstreamWrapper) Upstream() any {
	return u.Conn
}
