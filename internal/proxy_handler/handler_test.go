package proxy_handler

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/igoogolx/itun2socks/internal/conn"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
)

type spyNetConn struct {
	net.Conn
	closeCalls atomic.Int32
}

func (s *spyNetConn) Close() error {
	s.closeCalls.Add(1)
	return nil
}

type spyPacketConn struct {
	closeCalls atomic.Int32
}

func (s *spyPacketConn) ReadPacket(_ *buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, net.ErrClosed
}

func (s *spyPacketConn) WritePacket(_ *buf.Buffer, _ M.Socksaddr) error {
	return net.ErrClosed
}

func (s *spyPacketConn) Close() error {
	s.closeCalls.Add(1)
	return nil
}

func (s *spyPacketConn) LocalAddr() net.Addr                { return nil }
func (s *spyPacketConn) SetDeadline(_ time.Time) error      { return nil }
func (s *spyPacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (s *spyPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

func TestNewConnectionEx_IPv6ClosesFast(t *testing.T) {
	tcpIn := make(chan conn.TcpConnContext, 1)
	udpIn := make(chan conn.UdpConnContext, 1)
	h := New(tcpIn, udpIn)

	src := M.SocksaddrFrom(netip.MustParseAddr("2001:db8::1"), 54321)
	dst := M.SocksaddrFrom(netip.MustParseAddr("2606:4700::1"), 443)

	spy := &spyNetConn{}
	var onCloseCalled atomic.Bool
	h.NewConnectionEx(context.Background(), spy, src, dst, func(_ error) {
		onCloseCalled.Store(true)
	})

	assert.Equal(t, int32(1), spy.closeCalls.Load(), "IPv6 TCP connection must be closed immediately")
	assert.True(t, onCloseCalled.Load(), "onClose callback should be invoked for IPv6 TCP reject")
	assert.Empty(t, tcpIn, "IPv6 TCP connection must not be queued into tcpIn")
}

func TestNewConnectionEx_IPv6DestinationClosesFast(t *testing.T) {
	tcpIn := make(chan conn.TcpConnContext, 1)
	udpIn := make(chan conn.UdpConnContext, 1)
	h := New(tcpIn, udpIn)

	src := M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), 54321)
	dst := M.SocksaddrFrom(netip.MustParseAddr("2606:4700::1"), 443)

	spy := &spyNetConn{}
	h.NewConnectionEx(context.Background(), spy, src, dst, nil)

	assert.Equal(t, int32(1), spy.closeCalls.Load(), "connection with IPv6 destination must be closed immediately")
	assert.Empty(t, tcpIn)
}

func TestNewPacketConnectionEx_IPv6ClosesFast(t *testing.T) {
	tcpIn := make(chan conn.TcpConnContext, 1)
	udpIn := make(chan conn.UdpConnContext, 1)
	h := New(tcpIn, udpIn)

	src := M.SocksaddrFrom(netip.MustParseAddr("fe80::1"), 53000)
	dst := M.SocksaddrFrom(netip.MustParseAddr("2606:4700::1"), 443)

	spy := &spyPacketConn{}
	var onCloseCalled atomic.Bool
	h.NewPacketConnectionEx(context.Background(), spy, src, dst, func(_ error) {
		onCloseCalled.Store(true)
	})

	assert.Equal(t, int32(1), spy.closeCalls.Load(), "IPv6 UDP packet connection must be closed immediately")
	assert.True(t, onCloseCalled.Load(), "onClose callback should be invoked for IPv6 UDP reject")
	assert.Empty(t, udpIn, "IPv6 UDP connection must not be queued into udpIn")
}

func TestNewConnectionEx_IPv6NilConnSafe(t *testing.T) {
	h := New(make(chan conn.TcpConnContext, 1), make(chan conn.UdpConnContext, 1))
	src := M.SocksaddrFrom(netip.MustParseAddr("::1"), 1234)
	dst := M.SocksaddrFrom(netip.MustParseAddr("::1"), 443)

	assert.NotPanics(t, func() {
		h.NewConnectionEx(context.Background(), nil, src, dst, nil)
		h.NewPacketConnectionEx(context.Background(), nil, src, dst, nil)
	})
}
