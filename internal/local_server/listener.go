package local_server

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/internal/conn"
	"github.com/igoogolx/itun2socks/internal/tunnel"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter/inbound"
	P "github.com/igoogolx/itun2socks/pkg/clash/component/process"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/igoogolx/itun2socks/pkg/clash/listener/mixed"
	"github.com/igoogolx/itun2socks/pkg/clash/listener/socks"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type udpConn struct {
	C.UDPPacket
}

func (u udpConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	_, addr, err := u.readFrom(buffer.Bytes())
	return M.SocksaddrFromNet(addr), err
}

func (u udpConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	_, err := u.writeTo(buffer.Bytes(), destination)
	return err
}

func (u udpConn) readFrom(data []byte) (int, net.Addr, error) {
	n := copy(data, u.Data())
	return n, u.LocalAddr(), nil
}

func (u udpConn) writeTo(data []byte, addr net.Addr) (int, error) {
	n, err := u.WriteBack(data, addr)
	return n, err
}

func (u udpConn) Close() error {
	u.Drop()
	return nil
}

func (u udpConn) SetDeadline(_ time.Time) error {
	return nil
}

func (u udpConn) SetReadDeadline(_ time.Time) error {
	return nil
}

func (u udpConn) SetWriteDeadline(_ time.Time) error {
	return nil
}

var tcpIn = make(chan C.ConnContext, 16)
var udpIn = make(chan *inbound.PacketAdapter, 16)

type Listener struct {
	Addr        string
	tcpListener C.Listener
	udpListener C.Listener
	Port        int
}

func process() {
	for t := range tcpIn {
		go processTcp(t)
	}

	for u := range udpIn {
		go processUdp(u)
	}
}

func resolveLoopbackProcess(meta *C.Metadata) {
	if meta == nil || meta.ProcessPath != "" || !tunnel.ShouldFindTcpProcess() {
		return
	}
	if !meta.OriginDst.IsValid() || len(meta.SrcIP) == 0 || meta.SrcPort == 0 {
		return
	}
	srcIP, ok := netip.AddrFromSlice(meta.SrcIP)
	if !ok {
		return
	}
	srcIP = srcIP.Unmap()
	if !srcIP.IsLoopback() {
		return
	}
	if path, err := P.FindProcessPath(meta.NetWork.String(), netip.AddrPortFrom(srcIP, uint16(meta.SrcPort)), meta.OriginDst); err == nil && path != "" {
		meta.ProcessPath = path
	}
}

func processTcp(t C.ConnContext) {
	resolveLoopbackProcess(t.Metadata())
	var wg sync.WaitGroup
	wg.Add(1)
	ct, err := conn.NewTcpConnContext(context.Background(), t.Conn(), t.Metadata(), &wg)
	if err != nil {
		return
	}
	tunnel.TcpQueue() <- *ct
	wg.Wait()
}

func processUdp(u *inbound.PacketAdapter) {
	var wg sync.WaitGroup
	wg.Add(1)
	defer wg.Wait()
	ct, err := conn.NewUdpConnContext(context.Background(), udpConn{u.UDPPacket}, u.Metadata(), &wg)
	if err != nil {
		return
	}
	tunnel.UdpQueue() <- *ct
	return
}

func init() {
	go process()
}

func (l *Listener) Start() error {
	var tcpListener C.Listener
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		tcpListener, err = mixed.New(l.Addr, tcpIn)
		if err == nil {
			break
		}
		if attempt < 3 && strings.Contains(strings.ToLower(err.Error()), "use") {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		return err
	}
	l.tcpListener = tcpListener

	var udpListener C.Listener
	for attempt := 1; attempt <= 3; attempt++ {
		udpListener, err = socks.NewUDP(l.Addr, udpIn)
		if err == nil {
			break
		}
		if attempt < 3 && strings.Contains(strings.ToLower(err.Error()), "use") {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		_ = l.tcpListener.Close()
		return err
	}
	l.udpListener = udpListener
	return nil
}

func (l *Listener) Close() error {
	if l.udpListener != nil {
		err := l.udpListener.Close()
		if err != nil {
			return err
		}
	}

	if l.tcpListener != nil {
		err := l.tcpListener.Close()
		if err != nil {
			return err
		}
	}

	return nil
}

func NewListener(httpAddr string, port int) Listener {
	return Listener{Addr: httpAddr, Port: port}
}
