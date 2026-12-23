package mitm

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCertManager_CA_Leaf_And_CRL(t *testing.T) {
	dir := t.TempDir()
	cm := NewCertManager(dir)
	require.False(t, cm.HasCA())
	require.NoError(t, cm.EnsureCA())
	require.True(t, cm.HasCA())
	assert.NotEmpty(t, cm.FingerprintSHA256())

	cm.SetCRLBase("http://127.0.0.1:9123")

	// Leaf cert for subdomain includes exact + wildcard SAN + CRL DP.
	leaf, err := cm.GenerateCert("api.example.com:443")
	require.NoError(t, err)
	require.NotNil(t, leaf.Leaf)
	assert.Contains(t, leaf.Leaf.DNSNames, "api.example.com")
	assert.Contains(t, leaf.Leaf.DNSNames, "*.example.com")
	assert.Equal(t, []string{"http://127.0.0.1:9123/crl.der"}, leaf.Leaf.CRLDistributionPoints)

	// Cached hit returns identical pointer.
	leaf2, err := cm.GenerateCert("api.example.com")
	require.NoError(t, err)
	assert.Same(t, leaf, leaf2)

	// Leaf verifies cleanly against the per-device Root CA.
	pool := x509.NewCertPool()
	pool.AddCert(cm.CACertificate())
	_, err = leaf.Leaf.Verify(x509.VerifyOptions{
		DNSName: "api.example.com",
		Roots:   pool,
	})
	require.NoError(t, err)

	// IP SAN works too.
	ipLeaf, err := cm.GenerateCert("10.20.30.40")
	require.NoError(t, err)
	require.Len(t, ipLeaf.Leaf.IPAddresses, 1)
	assert.Equal(t, "10.20.30.40", ipLeaf.Leaf.IPAddresses[0].String())

	// CRL is valid DER signed by our CA.
	crlDER, err := cm.BuildCRL()
	require.NoError(t, err)
	crl, err := x509.ParseRevocationList(crlDER)
	require.NoError(t, err)
	require.NoError(t, crl.CheckSignatureFrom(cm.CACertificate()))
	assert.Empty(t, crl.RevokedCertificateEntries)

	// Reload from disk preserves exact same CA fingerprint.
	cmReload := NewCertManager(dir)
	require.True(t, cmReload.HasCA())
	assert.Equal(t, cm.FingerprintSHA256(), cmReload.FingerprintSHA256())
}

func TestTLSAutoSplice_ProcessScopedAndProtected(t *testing.T) {
	tr := NewTLSAutoSpliceTracker(AutoSpliceConfig{
		Enabled:       true,
		Threshold:     2,
		WindowSeconds: 60,
		TTLSeconds:    3600,
	})
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	tr.nowFunc = func() time.Time { return now }
	tr.SetProtectedDomains([]string{"youtube.com"})

	pinErr := errors.New("remote error: tls: unknown certificate authority")

	// 1st failure from Slack -> watching
	d1 := tr.RecordFailure("/Applications/Slack.app/Contents/MacOS/Slack", "127.0.0.1:50001", "api.slack.com", "api.slack.com", pinErr)
	assert.Equal(t, "watching", d1.State)
	assert.False(t, d1.Active)

	// 2nd failure within 60s -> activates ONLY for Slack!
	now = now.Add(5 * time.Second)
	d2 := tr.RecordFailure("Slack", "127.0.0.1:50002", "api.slack.com", "api.slack.com", pinErr)
	assert.True(t, d2.Activated)
	assert.True(t, d2.Active)
	assert.Equal(t, "auto_spliced", d2.State)

	// Slack hits auto-splice, Chrome does NOT!
	hitSlack, ttlLeft, shouldLog, matched := tr.ShouldAutoSplice("Slack", "127.0.0.1:50003", "api.slack.com", "")
	assert.True(t, hitSlack)
	assert.True(t, shouldLog)
	assert.Equal(t, "api.slack.com", matched)
	assert.Equal(t, time.Hour, ttlLeft)

	hitChrome, _, _, _ := tr.ShouldAutoSplice("Google Chrome", "127.0.0.1:50004", "api.slack.com", "")
	assert.False(t, hitChrome, "auto-splice for Slack must NOT unbump Chrome")

	// Protected host (explicit URL REJECT rule) NEVER auto-splices
	dProt := tr.RecordFailure("curl", "127.0.0.1:50005", "www.youtube.com", "www.youtube.com", pinErr)
	assert.True(t, dProt.Protected)
	assert.Equal(t, "protected", dProt.State)
	assert.False(t, dProt.Active)

	// Non-cert error (EOF/timeout) never triggers auto-splice
	dNonCert := tr.RecordFailure("Slack", "127.0.0.1:50006", "other.example.com", "other.example.com", io.EOF)
	assert.False(t, dNonCert.CertRejection)
	assert.Equal(t, "non_cert_err", dNonCert.State)

	// IP-scoped fallback (no process) respects mixedCooldown after browser success
	tr.RecordBumpSuccess("", "127.0.0.1:60000", "portal.example.org", "portal.example.org")
	dMixed := tr.RecordFailure("", "127.0.0.1:60001", "portal.example.org", "portal.example.org", pinErr)
	assert.Equal(t, "client_mixed", dMixed.State)
	assert.False(t, dMixed.Active)

	// Snapshot & ClearHost
	snap := tr.Snapshot()
	require.Len(t, snap.ActiveAutoSplices, 1)
	assert.Equal(t, "Slack", snap.ActiveAutoSplices[0].Process)
	assert.Equal(t, 1, tr.ClearHost("api.slack.com"))
	hitAfterClear, _, _, _ := tr.ShouldAutoSplice("Slack", "127.0.0.1:50007", "api.slack.com", "")
	assert.False(t, hitAfterClear)
}

func TestPeekClientHello_SNI_ALPN_And_ByteReplay(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		client := tls.Client(c1, &tls.Config{
			ServerName:         "relay.anydesk.net",
			NextProtos:         []string{"anydesk/9.7.0/macos"},
			InsecureSkipVerify: true,
		})
		_ = client.Handshake()
	}()

	alpn, sni, wrapped, hello := PeekClientHello(c2)
	assert.Equal(t, "relay.anydesk.net", sni)
	assert.Equal(t, []string{"anydesk/9.7.0/macos"}, alpn)
	nonWeb, proto := ALPNIsNonWeb(alpn)
	assert.True(t, nonWeb)
	assert.Equal(t, "anydesk/9.7.0/macos", proto)
	assert.True(t, LooksLikeTLSClientHello(hello))

	// Reading from wrapped replays the exact hello bytes verbatim.
	replayed := make([]byte, len(hello))
	_, err := io.ReadFull(wrapped, replayed)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(hello, replayed))
}

func TestPipeWebSocketFrames_FragmentReassemblyAndBlockHook(t *testing.T) {
	// Fragmented client->server masked text message: "hello " + "world"
	mask1 := [4]byte{0x11, 0x22, 0x33, 0x44}
	mask2 := [4]byte{0x55, 0x66, 0x77, 0x88}
	f1 := BuildWSFrame(false, 0x01, []byte("hello "), &mask1)
	f2 := BuildWSFrame(true, 0x00, []byte("world"), &mask2)
	stream := append(f1, f2...)

	var seenMsg string
	var dst, back bytes.Buffer
	err := PipeWebSocketFrames(&dst, bytes.NewReader(stream), &back, true, "wss://chat.example.com/ws", "chat.example.com",
		func(u, h, dir string, payload []byte) WSFrameVerdict {
			seenMsg = string(payload)
			return WSFrameVerdict{Block: true, Reason: "blocked word"}
		})
	assert.ErrorIs(t, err, io.EOF)
	assert.Equal(t, "hello world", seenMsg)
	assert.Empty(t, dst.Bytes(), "blocked frame must NOT be forwarded upstream")
	require.GreaterOrEqual(t, back.Len(), 4, "client should receive 1008 close frame")
	assert.Equal(t, byte(0x88), back.Bytes()[0]) // FIN + Close opcode
	assert.Equal(t, uint16(1008), uint16(back.Bytes()[2])<<8|uint16(back.Bytes()[3]))
}

type mockConnectAckConn struct {
	net.Conn
	acked chan error
}

func (m *mockConnectAckConn) RespondConnect(err error) error {
	select {
	case m.acked <- err:
	default:
	}
	return err
}

func TestAckAndPeekClientHello_Sends200BeforeReading(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	acked := make(chan error, 1)
	wrapped := &mockConnectAckConn{Conn: c2, acked: acked}

	// Client only transmits TLS ClientHello AFTER CONNECT is acknowledged.
	go func() {
		if err := <-acked; err != nil {
			return
		}
		client := tls.Client(c1, &tls.Config{
			ServerName:         "no-deadlock.example.com",
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: true,
		})
		_ = client.Handshake()
	}()

	alpn, sni, peeked, hello, ok := ackAndPeekClientHello(wrapped)
	require.True(t, ok)
	assert.Equal(t, "no-deadlock.example.com", sni)
	assert.Equal(t, []string{"h2", "http/1.1"}, alpn)
	assert.True(t, LooksLikeTLSClientHello(hello))
	// Confirm peeked replayConn still exposes Upstream() for CONNECT unwrapping.
	up, hasUp := peeked.(interface{ Upstream() any })
	require.True(t, hasUp)
	assert.Same(t, wrapped, up.Upstream())
}
