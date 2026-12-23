package mitm

import (
	"bytes"
	"crypto/tls"
	"net"
	"strings"
	"time"
)

// recordingConn tees every byte read from Conn into buf so PeekClientHello
// captures a byte-identical ClientHello without consuming it from the stream.
type recordingConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.buf.Write(p[:n])
	}
	return n, err
}

// replayConn serves the recorded ClientHello prefix first, then live Conn reads.
type replayConn struct {
	net.Conn
	prefix *bytes.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	if c.prefix != nil && c.prefix.Len() > 0 {
		return c.prefix.Read(p)
	}
	return c.Conn.Read(p)
}

// Upstream returns the underlying net.Conn for CONNECT response and half-close unwrapping.
func (c *replayConn) Upstream() any {
	return c.Conn
}

func (c *replayConn) prefixSnapshot() []byte {
	if c.prefix == nil {
		return nil
	}
	n := c.prefix.Size()
	out := make([]byte, n)
	_, _ = c.prefix.ReadAt(out, 0)
	return out
}

// PeekClientHello reads the TLS ClientHello from conn WITHOUT consuming it,
// returning the offered ALPN list, real TLS SNI, a replayConn serving the exact
// bytes from offset 0, and a snapshot of helloBytes for reactive raw tunneling.
func PeekClientHello(conn net.Conn) (alpn []string, sni string, wrapped net.Conn, helloBytes []byte) {
	return PeekClientHelloTimeout(conn, 5*time.Second)
}

// PeekClientHelloTimeout peeks a TLS ClientHello with a caller-specified read
// deadline so TUN SNI sniffing can stay fast and never stall non-TLS flows.
func PeekClientHelloTimeout(conn net.Conn, timeout time.Duration) (alpn []string, sni string, wrapped net.Conn, helloBytes []byte) {
	rc := &recordingConn{Conn: conn}
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}
	defer conn.SetReadDeadline(time.Time{})

	var capturedALPN []string
	var capturedSNI string
	ps := &peekSide{rc: rc}
	srv := tls.Server(ps, &tls.Config{
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			capturedALPN = append([]string(nil), chi.SupportedProtos...)
			capturedSNI = chi.ServerName
			return nil, errPeekAbort
		},
	})
	_ = srv.Handshake()

	data := rc.buf.Bytes()
	cp := make([]byte, len(data))
	copy(cp, data)
	return capturedALPN, capturedSNI, &replayConn{Conn: conn, prefix: bytes.NewReader(cp)}, cp
}

// CapturedBytes returns the captured ClientHello bytes if c is a replayConn.
func CapturedBytes(c net.Conn) []byte {
	if rc, ok := c.(*replayConn); ok {
		return rc.prefixSnapshot()
	}
	return nil
}

// LooksLikeTLSClientHello reports whether raw starts with a TLS Handshake
// record (0x16 0x03 ...).
func LooksLikeTLSClientHello(raw []byte) bool {
	return len(raw) >= 3 && raw[0] == 0x16 && raw[1] == 0x03
}

// LooksLikePlainHTTP reports whether raw starts with an ASCII HTTP request verb.
func LooksLikePlainHTTP(raw []byte) bool {
	for _, verb := range []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "} {
		if len(raw) >= len(verb) && string(raw[:len(verb)]) == verb {
			return true
		}
	}
	return false
}

// ALPNIsNonWeb reports whether protos contains a non-web ALPN protocol
// (e.g. "anydesk/*", DB wire protocols, XMPP, MQTT) that must be spliced raw.
func ALPNIsNonWeb(protos []string) (bool, string) {
	if len(protos) == 0 {
		return false, ""
	}
	web := map[string]bool{
		"http/1.1": true, "http/1.0": true, "h2": true, "h2c": true,
		"h3": true, "acme-tls/1": true, "": true,
	}
	for _, p := range protos {
		lp := strings.ToLower(strings.TrimSpace(p))
		if !web[lp] {
			return true, p
		}
	}
	return false, ""
}

type peekSide struct{ rc *recordingConn }

func (p *peekSide) Read(b []byte) (int, error)         { return p.rc.Read(b) }
func (p *peekSide) Write(b []byte) (int, error)        { return len(b), nil }
func (p *peekSide) Close() error                       { return nil }
func (p *peekSide) LocalAddr() net.Addr                { return peekDummyAddr{} }
func (p *peekSide) RemoteAddr() net.Addr               { return peekDummyAddr{} }
func (p *peekSide) SetDeadline(t time.Time) error      { return p.rc.Conn.SetDeadline(t) }
func (p *peekSide) SetReadDeadline(t time.Time) error  { return p.rc.Conn.SetReadDeadline(t) }
func (p *peekSide) SetWriteDeadline(t time.Time) error { return nil }

type peekDummyAddr struct{}

func (peekDummyAddr) Network() string { return "peek" }
func (peekDummyAddr) String() string  { return "peek" }

var errPeekAbort = &peekAbortErr{}

type peekAbortErr struct{}

func (*peekAbortErr) Error() string { return "alpn-peek-abort" }
