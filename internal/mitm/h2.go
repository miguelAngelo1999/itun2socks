package mitm

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/luxwig"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/igoogolx/itun2socks/pkg/log"
	"golang.org/x/net/http2"
)

// processDecryptedStreamH2 serves a real HTTP/2 server on the bumped TLS client
// connection so every multiplexed HTTP/2 stream (including coalesced origins,
// SSE streams, and gRPC) is independently evaluated against Lux's URL rules and
// routed to its own policy (DIRECT / PROXY / named proxy / REJECT).
func (e *Engine) processDecryptedStreamH2(
	ctx context.Context,
	clientConn net.Conn,
	hostOnly, targetHost string,
	meta *C.Metadata,
	initialRule rule_engine.Rule,
) {
	pool := newPolicyTransportPool(e, meta)
	defer pool.closeAll()

	h2srv := &http2.Server{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		e.serveH2Request(ctx, w, req, pool, hostOnly, targetHost, meta, initialRule)
	})

	h2srv.ServeConn(clientConn, &http2.ServeConnOpts{
		Context: ctx,
		Handler: handler,
	})
}

// resolveH2StreamTarget extracts the real per-stream :authority hostname and
// builds a normalized https:// URL for HTTP/2 coalesced origins.
func resolveH2StreamTarget(req *http.Request, fallbackHost, targetHost string) (streamHost, cleanURL string) {
	streamHost = fallbackHost
	_, defaultPort, _ := net.SplitHostPort(targetHost)

	authority := strings.TrimSpace(req.Host)
	if authority == "" && req.URL != nil {
		authority = strings.TrimSpace(req.URL.Host)
	}
	if authority != "" {
		if h, p, err := net.SplitHostPort(authority); err == nil && h != "" {
			streamHost = h
			if p != "" && p != "443" {
				req.URL.Host = authority
			} else {
				req.URL.Host = h
			}
		} else {
			streamHost = strings.TrimSuffix(authority, ":443")
			if defaultPort != "" && defaultPort != "443" {
				req.URL.Host = net.JoinHostPort(streamHost, defaultPort)
			} else {
				req.URL.Host = streamHost
			}
		}
	}
	if req.URL.Host == "" {
		if defaultPort != "" && defaultPort != "443" {
			req.URL.Host = net.JoinHostPort(streamHost, defaultPort)
		} else {
			req.URL.Host = streamHost
		}
	}
	if req.Host == "" {
		req.Host = req.URL.Host
	} else {
		req.Host = strings.TrimSuffix(req.Host, ":443")
	}
	req.URL.Scheme = "https"
	return streamHost, req.URL.String()
}

func (e *Engine) serveH2Request(
	connCtx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	pool *policyTransportPool,
	hostOnly, targetHost string,
	meta *C.Metadata,
	initialRule rule_engine.Rule,
) {
	_, cleanURL := resolveH2StreamTarget(req, hostOnly, targetHost)

	matchedRule, isURLRule := e.evaluateURL(cleanURL, initialRule)
	policy := constants.PolicyProxy
	if matchedRule != nil {
		policy = matchedRule.GetPolicy()
	}
	userRule := isURLRule && matchedRule != nil && matchedRule.IsUserRule()

	if policy == constants.PolicyReject {
		ruleDesc := formatRuleDesc(matchedRule)
		displayURL := FormatURLForLog(cleanURL, e.redactQueryEnabled())
		log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [RULE_REJECT] [MITM] %s %s%s matched %s → REJECT"),
			req.Method, displayURL, formatProcTag(meta), ruleDesc)
		WriteH2BlockResponse(w, ruleDesc, displayURL, req.Method)
		return
	}

	outReq := prepareUpstreamH2Request(req)
	if luxwig.DefaultEngine.IsEnabled() {
		procPath := ""
		if meta != nil {
			procPath = meta.ProcessPath
		}
		luxwig.DefaultEngine.ApplyTenantHeaders(outReq, procPath)
		if verdict := luxwig.DefaultEngine.InspectRequest(outReq, procPath); verdict.Action == "block" {
			displayURL := FormatURLForLog(cleanURL, e.redactQueryEnabled())
			ruleDesc := formatLuxWigBlockDesc(verdict)
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [LUXWIG_DLP] [MITM] %s %s%s matched %s → BLOCK"),
				req.Method, displayURL, formatProcTag(meta), ruleDesc)
			WriteH2BlockResponse(w, ruleDesc, displayURL, req.Method)
			return
		}
	}
	resp, err := pool.get(policy, userRule).RoundTrip(outReq)
	if err != nil {
		displayURL := FormatURLForLog(cleanURL, e.redactQueryEnabled())
		log.Warnln(log.FormatLog(log.TcpPrefix, "[DIAL_FAIL] [MITM] %s %s%s via %s — %v"),
			req.Method, displayURL, formatProcTag(meta), e.policyLabel(policy), err)
		http.Error(w, fmt.Sprintf("Lux MITM upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if luxwig.DefaultEngine.IsEnabled() {
		procPath := ""
		if meta != nil {
			procPath = meta.ProcessPath
		}
		if verdict := luxwig.DefaultEngine.InspectResponse(outReq, resp, procPath); verdict.Action == "block" {
			displayURL := FormatURLForLog(cleanURL, e.redactQueryEnabled())
			ruleDesc := formatLuxWigBlockDesc(verdict)
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [LUXWIG_DLP] [MITM] %s %s%s response matched %s → BLOCK"),
				req.Method, displayURL, formatProcTag(meta), ruleDesc)
			WriteH2BlockResponse(w, ruleDesc, displayURL, req.Method)
			return
		}
	}

	e.logURLRequest(req.Method, cleanURL, meta, matchedRule, isURLRule, resp, "H2")

	copyH2ResponseHeaders(w.Header(), resp.Header)
	// Announce declared trailers before WriteHeader for gRPC / HTTP/2 trailers.
	for k := range resp.Trailer {
		w.Header().Add("Trailer", k)
	}
	w.WriteHeader(resp.StatusCode)

	if isStreamingResponse(resp) || isGRPCRequest(req) {
		flushCopyStream(w, resp.Body)
	} else {
		_, _ = io.Copy(w, resp.Body)
	}

	// Propagate HTTP/2 response trailers (required for gRPC grpc-status / grpc-message).
	for k, vv := range resp.Trailer {
		for _, v := range vv {
			w.Header().Add(http.TrailerPrefix+k, v)
		}
	}
	_ = connCtx
}

func prepareUpstreamH2Request(req *http.Request) *http.Request {
	out := req.Clone(req.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Connection")
	out.Header.Del("Keep-Alive")
	out.Header.Del("Upgrade")
	// RFC 9113 §8.2.2: "TE" is forbidden in HTTP/2 EXCEPT "TE: trailers" (required by gRPC).
	if !strings.EqualFold(strings.TrimSpace(out.Header.Get("TE")), "trailers") {
		out.Header.Del("TE")
	}
	stripLuxHeaders(out.Header)
	return out
}

func copyH2ResponseHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
	dst.Del("Connection")
	dst.Del("Keep-Alive")
	dst.Del("Transfer-Encoding")
	dst.Del("Proxy-Connection")
	dst.Del("Upgrade")
	dst.Del("Te")
}

func flushCopyStream(w io.Writer, src io.Reader) {
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func isGRPCRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	return strings.HasPrefix(strings.ToLower(req.Header.Get("Content-Type")), "application/grpc")
}

func isStreamingResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/event-stream") ||
		strings.Contains(ct, "application/x-ndjson") ||
		strings.HasPrefix(ct, "application/grpc") ||
		strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/") ||
		strings.Contains(ct, "application/octet-stream")
}
