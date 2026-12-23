package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/luxwig"
	N "github.com/igoogolx/itun2socks/pkg/clash/common/net"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/igoogolx/itun2socks/pkg/log"
)

// HandleConn is Lux's adaptive MITM entrypoint called from tunnel/tcp.go.
//
// Return semantics:
//   - handled == true:  MITM handled the connection completely (bump, H1/H2/WS,
//     block page, or terminated cert-rejection); caller must NOT dial upstream.
//   - handled == false: Connection should be spliced raw through Lux's normal
//     handleTCPConn path. If passthroughConn != nil, caller MUST use it instead
//     of the original net.Conn so any peeked ClientHello bytes are replayed verbatim.
func (e *Engine) HandleConn(
	ctx context.Context,
	clientConn net.Conn,
	meta *C.Metadata,
	initialRule rule_engine.Rule,
) (passthroughConn net.Conn, handled bool) {
	if e == nil || meta == nil || clientConn == nil {
		return nil, false
	}
	initialPolicy := constants.PolicyProxy
	if initialRule != nil {
		initialPolicy = initialRule.GetPolicy()
	}
	if initialPolicy == constants.PolicyReject {
		return nil, false
	}

	hostOnly := strings.TrimSpace(meta.Host)
	portStr := strconv.Itoa(int(meta.DstPort))
	if IsNonHTTPPort(portStr) {
		return nil, false
	}

	// Plain HTTP on port 80 (e.g. TUN mode): inspect URL rules directly without TLS.
	if portStr == "80" {
		return nil, e.tryHandlePlainHTTPPort80(ctx, clientConn, hostOnly, meta, initialRule, initialPolicy)
	}

	// Determine whether this HTTPS connection should enter the MITM pipeline.
	unknownBareIP := hostOnly == "" && meta.DstIP != nil
	if unknownBareIP {
		if !e.shouldPeekUnknownIP(portStr, initialPolicy) {
			return nil, false
		}
	} else {
		if !e.ShouldInterceptHost(hostOnly, portStr, initialPolicy) {
			return nil, false
		}
	}

	procName := meta.ProcessPath
	clientIP := ""
	if len(meta.SrcIP) > 0 {
		clientIP = meta.SrcIP.String()
	} else if clientConn.RemoteAddr() != nil {
		clientIP = extractHostOnly(clientConn.RemoteAddr().String())
	}

	// Stage 1: Pre-peek per-(process, host) TLS Auto-Splice check.
	if hostOnly != "" {
		if hit, ttlLeft, shouldLog, matched := e.AutoSplice.ShouldAutoSplice(procName, clientIP, hostOnly, ""); hit {
			if shouldLog {
				log.Warnln(log.FormatLog(log.TcpPrefix, "[AUTO_SPLICE] %s%s — splicing raw (cached pinning/incompatible app, TTL %dm)"),
					matched, formatProcTag(meta), int(ttlLeft.Minutes()))
			}
			return nil, false
		}
	}

	// Stage 2: Peek ClientHello without consuming bytes (reads ALPN + SNI).
	alpn, sni, peekedConn, capturedHello, ok := ackAndPeekClientHello(clientConn)
	if !ok {
		return nil, true
	}

	// If first bytes aren't a TLS ClientHello (e.g. non-TLS protocol on 443),
	// splice raw and replay verbatim.
	if !LooksLikeTLSClientHello(capturedHello) {
		return peekedConn, false
	}

	// Stage 3: Non-web ALPN splice (AnyDesk, DB wire protocols, MQTT, XMPP, etc.).
	if nonWeb, proto := ALPNIsNonWeb(alpn); nonWeb {
		log.Infoln(log.FormatLog(log.TcpPrefix, "[MITM] %s%s — non-web ALPN %q, splicing raw"),
			firstNonEmpty(sni, hostOnly, meta.RemoteAddress()), formatProcTag(meta), proto)
		return peekedConn, false
	}

	// Stage 4: Resolve effective hostname from SNI for bare-IP TUN/CONNECT traffic
	// and re-check Targeted scope, bypasses, and post-peek auto-splice.
	effectiveHost := hostOnly
	if sni != "" && (effectiveHost == "" || net.ParseIP(effectiveHost) != nil) {
		effectiveHost = sni
	}
	if effectiveHost == "" {
		return peekedConn, false
	}
	if unknownBareIP || (sni != "" && !strings.EqualFold(sni, hostOnly)) {
		if !e.ShouldInterceptHost(effectiveHost, portStr, initialPolicy) {
			return peekedConn, false
		}
		if e.Bypass.IsUserBypassed(effectiveHost) {
			return peekedConn, false
		}
		if hit, ttlLeft, shouldLog, matched := e.AutoSplice.ShouldAutoSplice(procName, clientIP, hostOnly, sni); hit {
			if shouldLog {
				log.Warnln(log.FormatLog(log.TcpPrefix, "[AUTO_SPLICE] %s%s — splicing raw (SNI=%s, TTL %dm)"),
					matched, formatProcTag(meta), sni, int(ttlLeft.Minutes()))
			}
			return peekedConn, false
		}
	}

	targetHost := net.JoinHostPort(effectiveHost, portStr)

	// Stage 5: Probe upstream TLS — if upstream sends CertificateRequest (mTLS) or
	// fails its TLS handshake (e.g. asymmetric routing / incompatible TLS), splice
	// raw instead of attempting MITM bump.
	probeRes, probeErr := e.probeUpstreamTLS(ctx, effectiveHost, portStr, meta, initialPolicy)
	switch probeRes {
	case upstreamProbeMTLS:
		log.Infoln(log.FormatLog(log.TcpPrefix, "[MITM] %s%s — mTLS detected, splicing raw (bypass cached)"),
			effectiveHost, formatProcTag(meta))
		return peekedConn, false
	case upstreamProbeTLSFailed:
		log.Warnln(log.FormatLog(log.TcpPrefix, "[MITM] %s%s — upstream TLS handshake failed (%v), splicing raw"),
			effectiveHost, formatProcTag(meta), probeErr)
		return peekedConn, false
	}

	// Stage 6: Mint leaf certificate for effectiveHost and perform ATS-compliant
	// TLS server handshake offering ["h2", "http/1.1"].
	tlsCert, err := e.CertManager.GenerateCert(effectiveHost)
	if err != nil {
		log.Warnln(log.FormatLog(log.TcpPrefix, "[MITM] failed to mint cert for %s: %v — splicing raw"), effectiveHost, err)
		return peekedConn, false
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{*tlsCert},
		MinVersion:   tls.VersionTLS10,
		NextProtos:   []string{"h2", "http/1.1"},
		// Apple ATS requires forward secrecy (ECDHE-only on TLS 1.2; TLS 1.3 is always PFS).
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		},
	}

	tlsClientConn := tls.Server(peekedConn, tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	hsErr := tlsClientConn.HandshakeContext(hsCtx)
	cancel()

	if hsErr != nil {
		dec := e.AutoSplice.RecordFailure(procName, clientIP, hostOnly, sni, hsErr)
		if dec.Activated {
			log.Warnln(log.FormatLog(log.TcpPrefix, "[AUTO_SPLICE] %s%s — auto-spliced after %d cert rejections (TTL %dm): %v"),
				dec.TargetHost, formatProcTag(meta), dec.TotalFails, int(dec.TTLRemaining.Minutes()), hsErr)
		} else if dec.Protected && dec.CertRejection {
			log.Warnln(log.FormatLog(log.TcpPrefix, "[MITM] %s%s — client rejected cert but host is PROTECTED by REJECT rule: %v"),
				dec.TargetHost, formatProcTag(meta), hsErr)
		} else if dec.CertRejection {
			log.Infoln(log.FormatLog(log.TcpPrefix, "[MITM] %s%s — client cert rejection (%s): %v"),
				dec.TargetHost, formatProcTag(meta), dec.State, hsErr)
		}

		if dec.CertRejection {
			// Client sent a fatal TLS cert alert and closed after seeing our
			// MITM ServerHello. Next retry hits the scoped auto-splice cache.
			return nil, true
		}

		// Reactive raw tunnel fallback (Squid `on_unsupported_protocol`): replay
		// the verbatim ClientHello bytes directly to upstream.
		log.Infoln(log.FormatLog(log.TcpPrefix, "[MITM] %s%s — handshake error (%v), reactive raw tunnel"),
			effectiveHost, formatProcTag(meta), hsErr)
		return &replayConn{Conn: clientConn, prefix: bytes.NewReader(capturedHello)}, false
	}

	defer tlsClientConn.Close()
	e.AutoSplice.RecordBumpSuccess(procName, clientIP, hostOnly, sni)

	// Ensure request metadata carries the resolved hostname for upstream dialing.
	mitmMeta := *meta
	if mitmMeta.Host == "" {
		mitmMeta.Host = effectiveHost
	}

	// Stage 7: Protocol-adaptive dispatch (native HTTP/2 vs HTTP/1.1 + WebSocket).
	if tlsClientConn.ConnectionState().NegotiatedProtocol == "h2" {
		e.processDecryptedStreamH2(ctx, tlsClientConn, effectiveHost, targetHost, &mitmMeta, initialRule)
		return nil, true
	}
	e.processDecryptedStreamH1(ctx, tlsClientConn, effectiveHost, targetHost, "https", &mitmMeta, initialRule)
	return nil, true
}

type upstreamProbeResult int

const (
	upstreamProbeOK upstreamProbeResult = iota
	upstreamProbeMTLS
	upstreamProbeTLSFailed
)

func (e *Engine) tryHandlePlainHTTPPort80(
	ctx context.Context,
	clientConn net.Conn,
	hostOnly string,
	meta *C.Metadata,
	initialRule rule_engine.Rule,
	initialPolicy constants.Policy,
) bool {
	if hostOnly == "" || !e.ShouldInspectPlainHTTP(hostOnly, initialPolicy) {
		return false
	}
	if err := N.RespondConnectIfPending(clientConn, nil); err != nil {
		return true
	}
	e.processDecryptedStreamH1(ctx, clientConn, hostOnly, net.JoinHostPort(hostOnly, "80"), "http", meta, initialRule)
	return true
}

// ackAndPeekClientHello confirms a pending HTTP CONNECT with 200 before
// peeking ClientHello so the client transmits its handshake instead of waiting.
func ackAndPeekClientHello(clientConn net.Conn) (alpn []string, sni string, peeked net.Conn, hello []byte, ok bool) {
	if err := N.RespondConnectIfPending(clientConn, nil); err != nil {
		return nil, "", nil, nil, false
	}
	alpn, sni, peeked, hello = PeekClientHello(clientConn)
	return alpn, sni, peeked, hello, true
}

// probeUpstreamTLS probes whether host:port requests a client certificate (mTLS)
// or fails the upstream TLS handshake so MITM can splice raw before sending a
// ServerHello to the client.
func (e *Engine) probeUpstreamTLS(
	ctx context.Context,
	hostOnly, portStr string,
	baseMeta *C.Metadata,
	policy constants.Policy,
) (upstreamProbeResult, error) {
	if cached, ok := e.Bypass.LookupMTLS(hostOnly); ok {
		if cached {
			return upstreamProbeMTLS, nil
		}
		return upstreamProbeOK, nil
	}

	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	probeMeta := buildRequestMetadata(baseMeta, net.JoinHostPort(hostOnly, portStr))
	rawConn, err := e.dialPolicy(probeCtx, probeMeta, policy)
	if err != nil {
		// Don't permanently cache transient dial errors; allow caller to proceed.
		return upstreamProbeOK, nil
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(4 * time.Second))

	wantsClientCert := false
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         hostOnly,
		InsecureSkipVerify: true, // only inspecting handshake shape / reachability
		GetClientCertificate: func(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			wantsClientCert = true
			return nil, fmt.Errorf("mtls-detected-abort")
		},
	})
	hsErr := tlsConn.HandshakeContext(probeCtx)
	if wantsClientCert {
		e.Bypass.RecordMTLS(hostOnly, true)
		return upstreamProbeMTLS, nil
	}
	if hsErr != nil {
		// Do not cache transient/network upstream TLS errors; fall back to raw splice.
		return upstreamProbeTLSFailed, hsErr
	}

	e.Bypass.RecordMTLS(hostOnly, false)
	return upstreamProbeOK, nil
}

// processDecryptedStreamH1 handles decrypted HTTP/1.1 (and plain HTTP :80) keep-alive
// streams, evaluating URL rules per request and upgrading WebSockets through
// PipeWebSocketFrames.
func (e *Engine) processDecryptedStreamH1(
	ctx context.Context,
	clientConn net.Conn,
	hostOnly, targetHost, scheme string,
	meta *C.Metadata,
	initialRule rule_engine.Rule,
) {
	reader := bufio.NewReaderSize(clientConn, 32*1024)
	pool := newPolicyTransportPool(e, meta)
	defer pool.closeAll()

	_, defaultPort, _ := net.SplitHostPort(targetHost)

	for {
		_ = clientConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		_ = clientConn.SetReadDeadline(time.Time{})

		reqHost := strings.TrimSpace(req.Host)
		if reqHost == "" {
			reqHost = hostOnly
		}
		urlHost := reqHost
		if _, p, splitErr := net.SplitHostPort(urlHost); splitErr == nil {
			if (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
				urlHost, _, _ = net.SplitHostPort(urlHost)
			}
		} else if defaultPort != "" && !((scheme == "https" && defaultPort == "443") || (scheme == "http" && defaultPort == "80")) {
			urlHost = net.JoinHostPort(urlHost, defaultPort)
		}

		req.URL.Scheme = scheme
		req.URL.Host = urlHost
		req.RequestURI = ""

		isWS := isWebSocketUpgrade(req)
		evalURL := req.URL.String()
		if isWS {
			wsScheme := "ws"
			if scheme == "https" {
				wsScheme = "wss"
			}
			evalURL = wsScheme + "://" + urlHost + req.URL.RequestURI()
		}

		if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 100 Continue\r\n\r\n")
			req.Header.Del("Expect")
		}

		matchedRule, isURLRule := e.evaluateURL(evalURL, initialRule)
		policy := constants.PolicyProxy
		if matchedRule != nil {
			policy = matchedRule.GetPolicy()
		}

		if policy == constants.PolicyReject {
			ruleDesc := formatRuleDesc(matchedRule)
			displayURL := FormatURLForLog(evalURL, e.redactQueryEnabled())
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [RULE_REJECT] [MITM] %s %s%s matched %s → REJECT"),
				req.Method, displayURL, formatProcTag(meta), ruleDesc)
			WriteH1BlockResponse(clientConn, ruleDesc, displayURL, req.Method)
			return
		}

		if isWS {
			var clientStream io.Reader = clientConn
			if reader.Buffered() > 0 {
				clientStream = io.MultiReader(io.LimitReader(reader, int64(reader.Buffered())), clientConn)
			}
			e.handleWebSocketUpgrade(ctx, clientConn, clientStream, req, evalURL, urlHost, scheme == "https", meta, matchedRule, isURLRule)
			return
		}

		outReq := prepareUpstreamH1Request(req.WithContext(ctx))
		if luxwig.DefaultEngine.IsEnabled() {
			procPath := ""
			if meta != nil {
				procPath = meta.ProcessPath
			}
			luxwig.DefaultEngine.ApplyTenantHeaders(outReq, procPath)
			if verdict := luxwig.DefaultEngine.InspectRequest(outReq, procPath); verdict.Action == "block" {
				displayURL := FormatURLForLog(evalURL, e.redactQueryEnabled())
				ruleDesc := formatLuxWigBlockDesc(verdict)
				log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [LUXWIG_DLP] [MITM] %s %s%s matched %s → BLOCK"),
					req.Method, displayURL, formatProcTag(meta), ruleDesc)
				WriteH1BlockResponse(clientConn, ruleDesc, displayURL, req.Method)
				return
			}
		}
		resp, err := pool.get(policy).RoundTrip(outReq)
		if err != nil {
			displayURL := FormatURLForLog(evalURL, e.redactQueryEnabled())
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DIAL_FAIL] [MITM] %s %s%s via %s — %v"),
				req.Method, displayURL, formatProcTag(meta), e.policyLabel(policy), err)
			msg := fmt.Sprintf("Lux MITM upstream error: %v", err)
			_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
			return
		}

		if luxwig.DefaultEngine.IsEnabled() {
			procPath := ""
			if meta != nil {
				procPath = meta.ProcessPath
			}
			if verdict := luxwig.DefaultEngine.InspectResponse(outReq, resp, procPath); verdict.Action == "block" {
				_ = resp.Body.Close()
				displayURL := FormatURLForLog(evalURL, e.redactQueryEnabled())
				ruleDesc := formatLuxWigBlockDesc(verdict)
				log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [LUXWIG_DLP] [MITM] %s %s%s response matched %s → BLOCK"),
					req.Method, displayURL, formatProcTag(meta), ruleDesc)
				WriteH1BlockResponse(clientConn, ruleDesc, displayURL, req.Method)
				return
			}
		}

		e.logURLRequest(req.Method, evalURL, meta, matchedRule, isURLRule, resp, "H1")

		// Stream response back directly to clientConn without buffering entire body.
		writeErr := writeH1Response(clientConn, req, resp)
		_ = resp.Body.Close()
		if writeErr != nil || req.Close || resp.Close {
			return
		}
	}
}

// HandlePlainHTTPProxyRequest evaluates URL-* rules for plain HTTP requests
// arriving on Lux's local HTTP proxy (:1090) EVEN WHEN HTTPS MITM IS OFF.
// Returns (resp, true) if a URL-* rule matched and was handled; (nil, false)
// to let the default HTTP proxy path handle it untouched.
func (e *Engine) HandlePlainHTTPProxyRequest(req *http.Request, procPath string) (*http.Response, bool) {
	if e == nil || req == nil || req.URL == nil {
		return nil, false
	}
	fullURL := req.URL.String()
	matchedRule, isURLRule := e.evaluateURL(fullURL, nil)
	if !isURLRule || matchedRule == nil {
		return nil, false
	}

	meta := &C.Metadata{
		NetWork:     C.TCP,
		Type:        C.HTTP,
		Host:        req.URL.Hostname(),
		ProcessPath: procPath,
	}
	policy := matchedRule.GetPolicy()
	if policy == constants.PolicyReject {
		ruleDesc := formatRuleDesc(matchedRule)
		displayURL := FormatURLForLog(fullURL, e.redactQueryEnabled())
		log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [RULE_REJECT] %s %s%s matched %s → REJECT"),
			req.Method, displayURL, formatProcTag(meta), ruleDesc)
		return BuildPlainHTTPBlockResponse(req, ruleDesc, displayURL), true
	}

	// Execute through the URL-matched policy (DIRECT / PROXY / NamedProxy).
	pool := newPolicyTransportPool(e, meta)
	defer pool.closeAll()
	outReq := prepareUpstreamH1Request(req)
	if luxwig.DefaultEngine.IsEnabled() {
		luxwig.DefaultEngine.ApplyTenantHeaders(outReq, procPath)
		if verdict := luxwig.DefaultEngine.InspectRequest(outReq, procPath); verdict.Action == "block" {
			displayURL := FormatURLForLog(fullURL, e.redactQueryEnabled())
			ruleDesc := formatLuxWigBlockDesc(verdict)
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [LUXWIG_DLP] %s %s%s matched %s → BLOCK"),
				req.Method, displayURL, formatProcTag(meta), ruleDesc)
			return BuildPlainHTTPBlockResponse(req, ruleDesc, displayURL), true
		}
	}
	resp, err := pool.get(policy).RoundTrip(outReq)
	if err != nil {
		displayURL := FormatURLForLog(fullURL, e.redactQueryEnabled())
		log.Warnln(log.FormatLog(log.TcpPrefix, "[DIAL_FAIL] %s %s%s via %s — %v"),
			req.Method, displayURL, formatProcTag(meta), e.policyLabel(policy), err)
		body := fmt.Sprintf("Lux upstream error: %v", err)
		return &http.Response{
			Status:        "502 Bad Gateway",
			StatusCode:    http.StatusBadGateway,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, true
	}
	if luxwig.DefaultEngine.IsEnabled() {
		if verdict := luxwig.DefaultEngine.InspectResponse(outReq, resp, procPath); verdict.Action == "block" {
			_ = resp.Body.Close()
			displayURL := FormatURLForLog(fullURL, e.redactQueryEnabled())
			ruleDesc := formatLuxWigBlockDesc(verdict)
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [LUXWIG_DLP] %s %s%s response matched %s → BLOCK"),
				req.Method, displayURL, formatProcTag(meta), ruleDesc)
			return BuildPlainHTTPBlockResponse(req, ruleDesc, displayURL), true
		}
	}
	e.logURLRequest(req.Method, fullURL, meta, matchedRule, true, resp, "HTTP")
	return resp, true
}

func (e *Engine) handleWebSocketUpgrade(
	ctx context.Context,
	clientConn net.Conn,
	clientStream io.Reader,
	req *http.Request,
	evalURL, urlHost string,
	useTLS bool,
	meta *C.Metadata,
	matchedRule rule_engine.Rule,
	isURLRule bool,
) {
	_ = clientConn.SetDeadline(time.Time{})

	policy := constants.PolicyProxy
	if matchedRule != nil {
		policy = matchedRule.GetPolicy()
	}

	dialAddr := urlHost
	if _, _, err := net.SplitHostPort(dialAddr); err != nil {
		if useTLS {
			dialAddr = net.JoinHostPort(dialAddr, "443")
		} else {
			dialAddr = net.JoinHostPort(dialAddr, "80")
		}
	}
	dialHost, _, _ := net.SplitHostPort(dialAddr)

	reqMeta := buildRequestMetadata(meta, dialAddr)
	rawUpstream, err := e.dialPolicy(ctx, reqMeta, policy)
	if err != nil {
		displayURL := FormatURLForLog(evalURL, e.redactQueryEnabled())
		log.Warnln(log.FormatLog(log.TcpPrefix, "[DIAL_FAIL] [MITM] [WSS] %s%s via %s — %v"),
			displayURL, formatProcTag(meta), e.policyLabel(policy), err)
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer rawUpstream.Close()

	var upstreamConn net.Conn = rawUpstream
	if useTLS {
		tlsUp := tls.Client(rawUpstream, &tls.Config{
			ServerName: dialHost,
			RootCAs:    e.getRootCAs(),
		})
		hsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		hsErr := tlsUp.HandshakeContext(hsCtx)
		cancel()
		if hsErr != nil {
			displayURL := FormatURLForLog(evalURL, e.redactQueryEnabled())
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DIAL_FAIL] [MITM] [WSS] %s%s TLS handshake failed: %v"),
				displayURL, formatProcTag(meta), hsErr)
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			return
		}
		upstreamConn = tlsUp
	}

	hook := e.getWSFrameHookForMeta(meta)
	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")
	stripLuxHeaders(outReq.Header)
	if luxwig.DefaultEngine.IsEnabled() {
		procPath := ""
		if meta != nil {
			procPath = meta.ProcessPath
		}
		luxwig.DefaultEngine.ApplyTenantHeaders(outReq, procPath)
	}
	if hook != nil {
		// Strip permessage-deflate only when frame inspection is active so text frames are uncompressed.
		outReq.Header.Del("Sec-WebSocket-Extensions")
	}

	if err := outReq.Write(upstreamConn); err != nil {
		return
	}

	upReader := bufio.NewReaderSize(upstreamConn, 32*1024)
	resp, err := http.ReadResponse(upReader, outReq)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}

	tag := "WS"
	if useTLS {
		tag = "WSS"
	}
	e.logURLRequest("GET", evalURL, meta, matchedRule, isURLRule, resp, tag)

	if err := resp.Write(clientConn); err != nil {
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return
	}

	var upStream io.Reader = upstreamConn
	if upReader.Buffered() > 0 {
		upStream = io.MultiReader(io.LimitReader(upReader, int64(upReader.Buffered())), upstreamConn)
	}

	errCh := make(chan error, 2)
	go func() {
		errCh <- PipeWebSocketFrames(upstreamConn, clientStream, clientConn, true, evalURL, dialHost, hook)
	}()
	go func() {
		errCh <- PipeWebSocketFrames(clientConn, upStream, upstreamConn, false, evalURL, dialHost, hook)
	}()
	<-errCh
}

func isWebSocketUpgrade(req *http.Request) bool {
	if req == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range req.Header.Values("Connection") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
				return true
			}
		}
	}
	return false
}

func prepareUpstreamH1Request(req *http.Request) *http.Request {
	out := req.Clone(req.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	stripLuxHeaders(out.Header)
	return out
}

func stripLuxHeaders(hdr http.Header) {
	for k := range hdr {
		if strings.HasPrefix(strings.ToLower(k), "x-lux-") {
			hdr.Del(k)
		}
	}
}

func writeH1Response(clientConn net.Conn, req *http.Request, resp *http.Response) error {
	// Stream SSE/chunked/streaming responses cleanly using Go's resp.Write which
	// streams resp.Body incrementally (with chunked encoding when ContentLength < 0).
	return resp.Write(clientConn)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
