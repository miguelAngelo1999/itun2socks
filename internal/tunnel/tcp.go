package tunnel

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/igoogolx/itun2socks/internal/conn"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/dns"
	"github.com/igoogolx/itun2socks/internal/mitm"
	"github.com/igoogolx/itun2socks/internal/tunnel/statistic"
	N "github.com/igoogolx/itun2socks/pkg/clash/common/net"
	"github.com/igoogolx/itun2socks/pkg/log"
	"github.com/igoogolx/itun2socks/pkg/network_iface"
	"github.com/sagernet/sing/common/bufio"
)

var (
	tcpQueue = make(chan conn.TcpConnContext, 1024)
)

func TcpQueue() chan conn.TcpConnContext {
	return tcpQueue
}

func handleTCPConn(ct conn.TcpConnContext) {
	dialStart := time.Now()
	localConn := ct.Conn()
	var remoteConn net.Conn

	defer func() {
		ct.Wg().Done()
		if err := closeConn(localConn); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Debugln(log.FormatLog(log.TcpPrefix, "fail to close local tcp conn,err: %v"), err)
		}
		if err := closeConn(remoteConn); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Debugln(log.FormatLog(log.TcpPrefix, "fail to close remote tcp conn, err: %v"), err)
		}
	}()

	// Populate missing hostname for TUN bare-IP connections before rule/PAC/MITM
	// routing: first from Lux's DNS cache, then via a fast lossless TLS ClientHello
	// SNI peek on port 443 (client-first TLS — never stalls server-first protocols).
	meta := ct.Metadata()
	rule := ct.Rule()
	if meta.Host == "" && meta.DstIP != nil {
		if cachedHost, ok := dns.GetCachedDnsItem(meta.DstIP.String()); ok && cachedHost != "" {
			meta.Host = cachedHost
		}
	}
	if meta.Host == "" && meta.DstPort == 443 {
		if ackErr := N.RespondConnectIfPending(localConn, nil); ackErr != nil {
			log.Debugln(log.FormatLog(log.TcpPrefix, "fail to send CONNECT 200 before SNI peek: %v"), ackErr)
			return
		}
		_, sni, peekedConn, _ := mitm.PeekClientHelloTimeout(localConn, 250*time.Millisecond)
		localConn = peekedConn
		if sni != "" {
			meta.Host = sni
		}
	}
	if meta.Host != "" && ct.Rule().Type() == constants.RuleBuiltIn {
		rule = conn.RematchMetadata(meta)
	}

	// Opt-in adaptive HTTPS/HTTP MITM inspection (only active when enabled + CA
	// trusted + host matches Targeted/Broad scope, or plain HTTP URL rules).
	mitmMeta := *meta
	if passthrough, handled := mitm.DefaultEngine.HandleConn(ct.Ctx(), localConn, &mitmMeta, rule); handled {
		return
	} else if passthrough != nil {
		localConn = passthrough
	}

	target := conn.FormatTargetForLog(meta)
	procTag := conn.FormatProcessTag(meta)
	policy := rule.GetPolicy()
	policyLabel := conn.ResolvePolicyLabel(policy)

	var err error
	remoteConn, err = conn.NewTcpConn(ct.Ctx(), meta, rule, network_iface.GetDefaultInterfaceName())
	if err != nil {
		if tag, denied := ClassifyProxyError(err); denied {
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [PROXY_DENIED] [%s] %s%s via %s — %v"), tag, target, procTag, policyLabel, err)
		} else {
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DIAL_FAIL] %s%s via %s — %v"), target, procTag, policyLabel, err)
		}
		_ = N.RespondConnectIfPending(localConn, err)
		return
	}
	if ackErr := N.RespondConnectIfPending(localConn, nil); ackErr != nil {
		log.Debugln(log.FormatLog(log.TcpPrefix, "fail to send CONNECT 200 for %s: %v"), target, ackErr)
		return
	}
	tracker := statistic.NewTCPTracker(remoteConn, statistic.DefaultManager, meta, rule)
	remoteConn = tracker

	// CopyConn, rather than two bufio.Copy goroutines joined by a WaitGroup.
	//
	// The WaitGroup version required *both* directions to finish before the
	// deferred close ran, and it never propagated a half-close. For a streaming
	// response that means:
	//
	//  1. the client sends its request and goes quiet, so the client -> server
	//     copy blocks on a read that will not return while the client holds its
	//     end open
	//  2. the server finishes the response and sends FIN, so the server ->
	//     client copy returns
	//  3. Wait() is still blocked on step 1, so nothing is closed and that FIN is
	//     never passed on to the client
	//
	// The client sits waiting for the end of a body it has already received in
	// full, which is what a long-lived streaming request looks like when it
	// hangs. The connection, its two goroutines and both file descriptors also
	// leak for as long as the client keeps its side open.
	//
	// CopyConn calls CloseWrite on the peer when a direction reaches EOF, so each
	// side learns the other has finished, and closes outright on error.
	relayErr := bufio.CopyConn(ct.Ctx(), localConn, remoteConn)
	upBytes := tracker.UploadTotal.Load()
	downBytes := tracker.DownloadTotal.Load()
	if isEarlyUpstreamReset(policy, upBytes, downBytes, time.Since(dialStart), relayErr) {
		logFn := log.Warnln
		if isNoiseProxyResetTarget(target) {
			logFn = log.Debugln
		}
		if relayErr != nil {
			logFn(log.FormatLog(log.TcpPrefix, "[PROXY_RESET] %s%s via %s — upstream closed/reset right after handshake (possible SNI/TLS block, ↑%dB ↓%dB): %v"), target, procTag, policyLabel, upBytes, downBytes, relayErr)
		} else {
			logFn(log.FormatLog(log.TcpPrefix, "[PROXY_RESET] %s%s via %s — upstream closed right after handshake with no reply (possible SNI/TLS block, ↑%dB ↓%dB)"), target, procTag, policyLabel, upBytes, downBytes)
		}
	} else if relayErr != nil {
		conn.PrintPacketError(relayErr, fmt.Sprintf(log.FormatLog(log.TcpPrefix, "relay ended: %v, remote address: %v"), relayErr, target))
	}
}

func processTCP() {
	for c := range tcpQueue {
		go handleTCPConn(c)
	}
}

type CloseableConn interface {
	Close() error
}

func closeConn(conn CloseableConn) error {
	if conn != nil {
		return conn.Close()
	}
	return nil
}
