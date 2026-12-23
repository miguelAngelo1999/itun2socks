package routes

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/igoogolx/itun2socks/internal/blackbox"
	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/conn"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/manager"
	"github.com/igoogolx/itun2socks/internal/pac"
	"github.com/igoogolx/itun2socks/internal/policy"
	"github.com/igoogolx/itun2socks/internal/tunnel"
	"github.com/igoogolx/itun2socks/pkg/clash/adapter"
	"github.com/igoogolx/itun2socks/pkg/clash/component/dialer"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/igoogolx/itun2socks/pkg/log"
	"github.com/igoogolx/itun2socks/pkg/sysproxy"
)

var (
	defaultDelayTimeout = 10 * time.Second
	defaultDelayTestUrl = "https://www.google.com"
)

func proxyRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getProxies)
	r.Get("/cur-proxy", handleGetProxy)
	r.Get("/{proxyId}", getProxy) // NEW: get single proxy with password
	r.Put("/", addProxy)
	r.Delete("/all", deleteAllProxies)
	r.Delete("/", deleteProxies)
	r.Post("/{proxyId}/lock-password", lockProxyPassword)
	r.Post("/{proxyId}/reset-password", resetProxyPassword)
	r.Get("/{proxyId}/password-status", getPasswordStatus)
	r.Post("/{proxyId}", updateProxy)
	r.Get("/delay/{proxyId}", getProxyDelay)
	r.Get("/udp-test/{proxyId}", testProxyUdp)
	r.Post("/detect", detectProxies)
	r.Post("/clear-credentials", clearProxyCredentials)
	r.Post("/check-cert", checkCert)
	r.Post("/fetch-root-ca", fetchRootCA)
	r.Post("/install-cert", installCert)
	r.Post("/sync-ca-env", syncCAEnv)
	r.Get("/{proxyId}/pac-rules", getPACRules)
	r.Get("/{proxyId}/pac-upstream", getPACUpstream)
	r.Post("/{proxyId}/pac-test", testPACUrl)
	r.Get("/{proxyId}/pac-test", testPACUrl)
	return r
}

// getPACUpstream returns the first HTTP upstream proxy the PAC of a PAC-only
// proxy selects for a typical external HTTPS site. The UI uses it to probe that
// upstream for an untrusted TLS-bump CA, since a PAC-only proxy has no server
// of its own. Returns {"found":false} when the PAC says DIRECT, selects only
// non-HTTP upstreams, or is not loaded.
//
// GET /proxies/{proxyId}/pac-upstream
func getPACUpstream(w http.ResponseWriter, r *http.Request) {
	proxyId := chi.URLParam(r, "proxyId")
	if proxyId == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	if proxyOption, err := configuration.GetProxy(proxyId); err == nil {
		server, _ := proxyOption["server"].(string)
		pacUrl, _ := proxyOption["pacUrl"].(string)
		if pacUrl != "" {
			pac.DefaultRegistry.EnsureCompiled(proxyId, pacUrl, strings.TrimSpace(server) == "")
		}
	}
	host := ""
	if u, err := neturl.Parse(defaultDelayTestUrl); err == nil {
		host = u.Hostname()
	}
	directive, hasPAC, timedOut := pac.DefaultRegistry.EvalDirective(proxyId, defaultDelayTestUrl, host)
	if !hasPAC || timedOut {
		render.JSON(w, r, render.M{"found": false})
		return
	}
	for _, d := range pac.ParseDirectives(directive) {
		if d.IsDirect() || d.Scheme != "http" {
			continue
		}
		port, err := strconv.Atoi(d.Port)
		if err != nil || d.Host == "" || port <= 0 {
			continue
		}
		render.JSON(w, r, render.M{"found": true, "server": d.Host, "port": port})
		return
	}
	render.JSON(w, r, render.M{"found": false})
}

func testProxyUdp(w http.ResponseWriter, r *http.Request) {
	proxyId := chi.URLParam(r, "proxyId")
	if proxyId == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	url := chi.URLParam(r, "url")
	if url == "" {
		url = defaultDelayTestUrl
	}
	proxyOption, err := configuration.GetProxy(proxyId)
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	if s, ok := proxyOption["server"].(string); ok {
		proxyOption["server"] = strings.TrimSpace(s)
	}
	if u, ok := proxyOption["username"].(string); ok {
		proxyOption["username"] = strings.TrimSpace(u)
	}
	if n, ok := proxyOption["name"].(string); ok {
		proxyOption["name"] = strings.TrimSpace(n)
	}
	p, err := adapter.ParseProxy(proxyOption)
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	metadata, err := tunnel.CreateMetadata("0.0.0.0:0", "8.8.8.8:53", C.UDP)
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	pc, err := p.ListenPacketContext(context.Background(), metadata)
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	res, err := UdpTest(pc, "8.8.8.8:53")
	if err != nil {
		log.Warnln(log.FormatLog(log.HubPrefix, "fail to test udp, err: %v"), err)
		res = false
	}

	render.JSON(w, r, render.M{
		"result": res,
	})
}

func getProxyDelay(w http.ResponseWriter, r *http.Request) {
	proxyId := chi.URLParam(r, "proxyId")
	if proxyId == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	url := chi.URLParam(r, "url")
	if url == "" {
		url = defaultDelayTestUrl
	}
	proxyOption, err := configuration.GetProxy(proxyId)
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	if s, ok := proxyOption["server"].(string); ok {
		proxyOption["server"] = strings.TrimSpace(s)
	}
	if u, ok := proxyOption["username"].(string); ok {
		proxyOption["username"] = strings.TrimSpace(u)
	}
	if n, ok := proxyOption["name"].(string); ok {
		proxyOption["name"] = strings.TrimSpace(n)
	}
	if rawPac, ok := proxyOption["pacUrl"].(string); ok && strings.TrimSpace(rawPac) != "" {
		normalized := pac.NormalizePACURL(rawPac)
		proxyOption["pacUrl"] = normalized
		serverStr, _ := proxyOption["server"].(string)
		pac.DefaultRegistry.EnsureCompiled(proxyId, normalized, serverStr == "")
	}
	p, err := adapter.ParseProxy(proxyOption)
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultDelayTimeout)
	defer cancel()
	// Pass dialer.WithInterface("") per-dial so the proxy can be reached via
	// whatever interface its subnet requires (e.g. VPN on utun7) without
	// mutating global dialer.DefaultInterface (which would race with concurrent
	// delay tests and live DIRECT traffic).
	delay, _, err := p.URLTest(ctx, url, dialer.WithInterface(""), dialer.WithMultiIfaceFallback(true))
	username, _ := proxyOption["username"].(string)
	password, _ := proxyOption["password"].(string)
	if err != nil {
		errStr := err.Error()
		isCertErr := strings.Contains(errStr, "x509") ||
			strings.Contains(errStr, "certificate") ||
			strings.Contains(errStr, "tls:")
		isAuthErr := isProxyAuthFailure(errStr)
		server, _ := proxyOption["server"].(string)
		pacUrl, _ := proxyOption["pacUrl"].(string)
		proxyType, _ := proxyOption["type"].(string)

		// Never mask a certificate error or an explicit authentication error (HTTP 407):
		// the UI uses certError for "Trust Certificate" and authError for "Invalid username or password".
		if !isCertErr && !isAuthErr {
			if server == "" && pacUrl != "" {
				// PAC-only proxy: verify the PAC-selected upstream with a real
				// authenticated CONNECT probe so wrong credentials (407) are caught
				// while proxies that reject HEAD www.google.com still report PAC OK.
				reachable, authErr := pacUpstreamProbe(ctx, proxyId, url, username, password)
				if authErr != "" {
					render.JSON(w, r, render.M{
						"delay":     -1,
						"certError": false,
						"authError": true,
						"error":     authErr,
					})
					return
				}
				if reachable {
					finalizeDelayWithCertCheck(w, r, proxyId, proxyOption, 0, true, url, username, password)
					return
				}
			} else if server != "" && proxyType == "http" && isPolicyBlockHTTPStatus(errStr) {
				// Some corporate proxies block HEAD https://www.google.com with HTTP 403/405
				// even when credentials are completely valid. Verify via CONNECT to fallback
				// targets so valid proxies aren't falsely flagged as authError or unreachable.
				port := proxyPortFromOption(proxyOption)
				if port > 0 {
					probeMs, ok, authErr := probeHTTPConnectAuth(ctx, net.JoinHostPort(server, strconv.Itoa(port)), username, password)
					if authErr != "" {
						render.JSON(w, r, render.M{
							"delay":     -1,
							"certError": false,
							"authError": true,
							"error":     authErr,
						})
						return
					}
					if ok {
						finalizeDelayWithCertCheck(w, r, proxyId, proxyOption, uint16(probeMs), false, url, username, password)
						return
					}
				}
			}
		}

		resp := render.M{
			"delay":     -1,
			"certError": isCertErr,
			"authError": isAuthErr,
			"error":     errStr,
		}
		if isCertErr {
			envStatus := sysproxy.CheckCAEnvStatus()
			missing := append(append([]string(nil), envStatus.MissingEnvVars...), envStatus.MismatchedVars...)
			resp["systemTrusted"] = false
			resp["nodeBundleTrusted"] = false
			resp["runtimeEnvReady"] = envStatus.EnvConfigured
			if len(missing) > 0 {
				resp["missingEnvVars"] = missing
			}
		}
		render.JSON(w, r, resp)
		return
	}
	finalizeDelayWithCertCheck(w, r, proxyId, proxyOption, delay, false, url, username, password)
}

func syncCAEnv(w http.ResponseWriter, r *http.Request) {
	sysproxy.ExportCACertsAndSetEnv()
	if _, err := sysproxy.EnsureFirefoxEnterpriseRoots(); err != nil {
		log.Warnln("[recovery] EnsureFirefoxEnterpriseRoots failed: %v", err)
	}
	st := sysproxy.CheckCAEnvStatus()
	render.JSON(w, r, render.M{
		"success": true,
		"caEnv":   st,
	})
}

func resolveDelayCertProbeTarget(proxyId string, proxyOption map[string]any, testURL, username, password string) (server string, port int, outUser, outPass string, ok bool) {
	proxyType, _ := proxyOption["type"].(string)
	srv, _ := proxyOption["server"].(string)
	srv = strings.TrimSpace(srv)
	pacUrl, _ := proxyOption["pacUrl"].(string)
	pacUrl = strings.TrimSpace(pacUrl)
	if srv != "" && strings.EqualFold(proxyType, "http") {
		p := proxyPortFromOption(proxyOption)
		if p > 0 {
			return srv, p, username, password, true
		}
	}
	if srv == "" && pacUrl != "" {
		host := ""
		if u, err := neturl.Parse(testURL); err == nil {
			host = u.Hostname()
		}
		directive, hasPAC, timedOut := pac.DefaultRegistry.EvalDirective(proxyId, testURL, host)
		if hasPAC && !timedOut {
			for _, d := range pac.ParseDirectives(directive) {
				if d.IsDirect() || d.Scheme != "http" {
					continue
				}
				p, err := strconv.Atoi(d.Port)
				if err == nil && d.Host != "" && p > 0 {
					return d.Host, p, username, password, true
				}
			}
		}
	}
	return "", 0, "", "", false
}

func finalizeDelayWithCertCheck(
	w http.ResponseWriter,
	r *http.Request,
	proxyId string,
	proxyOption map[string]any,
	delay uint16,
	pacOnly bool,
	testURL, username, password string,
) {
	bumpDetected := false
	if srv, port, user, pass, ok := resolveDelayCertProbeTarget(proxyId, proxyOption, testURL, username, password); ok {
		targets := probeCertTargetsForURL(testURL)
		if len(targets) > 0 {
			certRes := probeCertWithTargets(net.JoinHostPort(srv, strconv.Itoa(port)), user, pass, targets, 6*time.Second)
			if certRes != nil && certRes.Error == "" {
				bumpDetected = certRes.BumpDetected
				if certRes.Intercepted || !certRes.SystemTrusted {
					issuerLabel := strings.TrimSpace(certRes.Issuer)
					msg := "Proxy certificate not trusted system-wide"
					if issuerLabel != "" {
						msg = fmt.Sprintf("Proxy certificate not trusted system-wide (%s)", issuerLabel)
					}
					render.JSON(w, r, render.M{
						"delay":             -1,
						"certError":         true,
						"authError":         false,
						"systemTrusted":     false,
						"nodeBundleTrusted": certRes.NodeBundleTrusted,
						"runtimeEnvReady":   certRes.RuntimeEnvReady,
						"missingEnvVars":    certRes.MissingEnvVars,
						"bumpDetected":      certRes.BumpDetected,
						"error":             msg,
					})
					return
				}
				if certRes.BumpDetected && (!certRes.NodeBundleTrusted || !certRes.RuntimeEnvReady) {
					msg := certRes.RuntimeTrustIssue
					if msg == "" {
						msg = "Node.js/Electron certificate trust not configured"
					}
					render.JSON(w, r, render.M{
						"delay":             -1,
						"certError":         true,
						"authError":         false,
						"systemTrusted":     true,
						"nodeBundleTrusted": certRes.NodeBundleTrusted,
						"runtimeEnvReady":   certRes.RuntimeEnvReady,
						"missingEnvVars":    certRes.MissingEnvVars,
						"bumpDetected":      true,
						"error":             msg,
					})
					return
				}
			}
		}
	}
	if pacOnly {
		render.JSON(w, r, render.M{
			"delay":             0,
			"pacOnly":           true,
			"systemTrusted":     true,
			"nodeBundleTrusted": true,
			"runtimeEnvReady":   true,
			"bumpDetected":      bumpDetected,
		})
		return
	}
	proxyOption["delay"] = delay
	if err := configuration.UpdateProxy(proxyId, proxyOption); err != nil {
		render.JSON(w, r, render.M{"delay": -1})
		return
	}
	render.JSON(w, r, render.M{
		"delay":             delay,
		"systemTrusted":     true,
		"nodeBundleTrusted": true,
		"runtimeEnvReady":   true,
		"bumpDetected":      bumpDetected,
	})
}

func isProxyAuthFailure(errStr string) bool {
	lower := strings.ToLower(errStr)
	return strings.Contains(errStr, "407") ||
		strings.Contains(lower, "authentication required") ||
		strings.Contains(lower, "need auth") ||
		strings.Contains(lower, "proxy authentication") ||
		strings.Contains(lower, "auth failed") ||
		strings.Contains(lower, "rejected username/password") ||
		strings.Contains(lower, "invalid credentials")
}

func isPolicyBlockHTTPStatus(errStr string) bool {
	return strings.Contains(errStr, "HTTP 403") || strings.Contains(errStr, "HTTP 405")
}

func proxyPortFromOption(opt map[string]any) int {
	switch v := opt["port"].(type) {
	case int:
		return v
	case float64:
		return int(v)
	case string:
		p, _ := strconv.Atoi(strings.TrimSpace(v))
		return p
	default:
		return 0
	}
}

// probeHTTPConnectAuth checks an HTTP proxy via CONNECT across representative
// HTTPS targets using the provided credentials. Returns (latencyMs, ok, authErr):
//   - HTTP 200 -> ok=true
//   - HTTP 407 -> authErr non-empty (invalid credentials)
//   - HTTP 403/405 across all targets -> proxy accepted credentials (no 407) and
//     is reachable, just policy-blocking probe targets -> ok=true
func probeHTTPConnectAuth(ctx context.Context, proxyAddr, username, password string) (int, bool, string) {
	targets := []string{"www.microsoft.com:443", "example.com:443", "www.google.com:443"}
	sawPolicyResponse := false
	firstLatency := 0
	for _, target := range targets {
		start := time.Now()
		dialCtx, dialCancel := context.WithTimeout(ctx, 4*time.Second)
		c, err := dialer.DialContext(dialCtx, "tcp", proxyAddr, dialer.WithInterface(""), dialer.WithMultiIfaceFallback(true))
		dialCancel()
		if err != nil {
			// TCP connect to proxy failed — no point trying other targets.
			return 0, false, ""
		}

		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
		if username != "" {
			auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
			req += "Proxy-Authorization: Basic " + auth + "\r\n"
		}
		req += "\r\n"

		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, wErr := c.Write([]byte(req)); wErr != nil {
			_ = c.Close()
			continue
		}
		resp, rErr := http.ReadResponse(bufio.NewReader(c), nil)
		_ = c.Close()
		if rErr != nil {
			continue
		}
		_ = resp.Body.Close()
		lat := int(time.Since(start) / time.Millisecond)
		if lat <= 0 {
			lat = 1
		}
		if resp.StatusCode == http.StatusOK {
			return lat, true, ""
		}
		if resp.StatusCode == http.StatusProxyAuthRequired {
			return 0, false, fmt.Sprintf("upstream proxy %s authentication required (HTTP 407)", proxyAddr)
		}
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusMethodNotAllowed {
			sawPolicyResponse = true
			if firstLatency == 0 {
				firstLatency = lat
			}
			continue
		}
	}
	if sawPolicyResponse {
		return firstLatency, true, ""
	}
	return 0, false, ""
}

// pacUpstreamProbe evaluates a PAC-only proxy's PAC for testURL and probes the
// selected upstream(s) using the proxy's credentials so genuine 407 auth errors
// are surfaced while working PAC proxies aren't falsely marked unreachable.
func pacUpstreamProbe(ctx context.Context, proxyId, testURL, username, password string) (bool, string) {
	host := ""
	if u, err := neturl.Parse(testURL); err == nil {
		host = u.Hostname()
	}
	directive, hasPAC, timedOut := pac.DefaultRegistry.EvalDirective(proxyId, testURL, host)
	if !hasPAC || timedOut {
		return false, ""
	}
	var authErr string
	for _, d := range pac.ParseDirectives(directive) {
		if d.IsDirect() {
			return true, ""
		}
		addr := net.JoinHostPort(d.Host, d.Port)
		if d.Scheme == "http" {
			_, ok, aErr := probeHTTPConnectAuth(ctx, addr, username, password)
			if ok {
				return true, ""
			}
			if aErr != "" {
				authErr = aErr
			}
			continue
		}
		dialCtx, dialCancel := context.WithTimeout(ctx, 4*time.Second)
		c, err := dialer.DialContext(dialCtx, "tcp", addr, dialer.WithInterface(""), dialer.WithMultiIfaceFallback(true))
		dialCancel()
		if err == nil {
			_ = c.Close()
			return true, ""
		}
	}
	return false, authErr
}

// getProxies returns all proxies with passwords STRIPPED for security.
// The web dashboard cannot see passwords through this endpoint.
func getProxies(w http.ResponseWriter, r *http.Request) {
	proxiesMap, err := configuration.GetProxies()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	selectedId, err := configuration.GetSelectedId("proxy")
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	proxies := make([]any, 0)
	for _, proxy := range proxiesMap {
		// Strip passwords from the list — use getProxy/:id to retrieve them
		proxies = append(proxies, configuration.StripProxyPasswords(proxy))
	}
	render.JSON(w, r, render.M{
		"proxies":    proxies,
		"selectedId": selectedId,
	})
}

// getProxy returns a single proxy INCLUDING its password.
// If the proxy is locked, passwords are stripped from the response.
func getProxy(w http.ResponseWriter, r *http.Request) {
	proxyId := chi.URLParam(r, "proxyId")
	if proxyId == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	proxy, err := configuration.GetProxy(proxyId)
	if err != nil {
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	locked, _ := proxy["passwordLocked"].(bool)
	if locked || (policy.IsRestrictedSession() && !isHttpOrSocks5Type(proxy["type"])) {
		result := configuration.StripProxyPasswords(proxy)
		if locked {
			result["passwordLocked"] = true
		}
		render.JSON(w, r, result)
		return
	}
	render.JSON(w, r, proxy)
}

func getCurProxy() (string, string) {
	name := ""
	addr := ""

	if manager.GetIsStarted() {
		curAutoProxy, err := conn.GetProxy(constants.PolicyProxy)
		if err == nil {
			if curAutoProxy.Type() == C.URLTest || curAutoProxy.Type() == C.Fallback {
				curAutoProxy = curAutoProxy.Unwrap(&C.Metadata{})
			}
		}
		if curAutoProxy != nil {
			name = curAutoProxy.Name()
			addr = curAutoProxy.Addr()
		}
	} else {
		curSelectedProxy, err := configuration.GetSelectedProxy()
		if err == nil {
			if proxyName, ok := curSelectedProxy["name"].(string); ok {
				name = proxyName
			}
			if proxyAddr, ok := curSelectedProxy["server"].(string); ok {
				addr = proxyAddr
			}
		}
	}

	return name, addr
}

func handleGetProxy(w http.ResponseWriter, r *http.Request) {
	name, addr := getCurProxy()
	render.JSON(w, r, render.M{
		"name": name,
		"addr": addr,
	})
}

func addProxy(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var req map[string]any
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	if rawPac, ok := req["pacUrl"].(string); ok {
		normalized := pac.NormalizePACURL(rawPac)
		if normalized == "" {
			delete(req, "pacUrl")
		} else {
			req["pacUrl"] = normalized
		}
	}
	id, err := configuration.AddProxy(req)
	if err != nil {
		log.Warnln(log.FormatLog(log.HubPrefix, "fail to add proxy: %v"), err)
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	if pacUrl, _ := req["pacUrl"].(string); pacUrl != "" {
		server, _ := req["server"].(string)
		go pac.DefaultRegistry.EnsureCompiled(id, pacUrl, strings.TrimSpace(server) == "")
	}
	render.JSON(w, r, render.M{"id": id})
}

func deleteProxies(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var req map[string][]string
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	err := configuration.DeleteProxies(req["ids"])
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	for _, id := range req["ids"] {
		pac.DefaultRegistry.Remove(id)
	}
	render.NoContent(w, r)
}

func deleteAllProxies(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	err := configuration.DeleteAllProxies()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	pac.DefaultRegistry.Clear()
	render.NoContent(w, r)
}

func proxyFieldEqual(a, b any) bool {
	if sa, ok := a.(string); ok {
		if sb, ok2 := b.(string); ok2 {
			return strings.TrimSpace(sa) == strings.TrimSpace(sb)
		}
		return false
	}
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	if errA == nil && errB == nil {
		return string(ja) == string(jb)
	}
	return reflect.DeepEqual(a, b)
}

func isHttpOrSocks5Type(v any) bool {
	t, _ := v.(string)
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "http", "socks5":
		return true
	default:
		return false
	}
}

func clearProxyCredentials(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClearUsername bool `json:"clearUsername"`
	}
	if r.Body != nil {
		if err := render.DecodeJSON(r.Body, &req); err != nil && !errors.Is(err, io.EOF) {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}
	}
	cleared, err := configuration.ClearHttpSocksCredentials(req.ClearUsername)
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	blackbox.ClearAuthLatch()
	render.JSON(w, r, render.M{"cleared": cleared})
}

func updateProxy(w http.ResponseWriter, r *http.Request) {
	proxyId := chi.URLParam(r, "proxyId")
	var req map[string]any
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	if rawPac, ok := req["pacUrl"].(string); ok {
		normalized := pac.NormalizePACURL(rawPac)
		if normalized == "" {
			delete(req, "pacUrl")
		} else {
			req["pacUrl"] = normalized
		}
	}

	effectiveProxy := req
	if policy.IsRestrictedSession() {
		existing, err := configuration.GetProxy(proxyId)
		if err != nil || !isHttpOrSocks5Type(existing["type"]) {
			render.Status(r, http.StatusForbidden)
			render.JSON(w, r, render.M{"error": "restricted by administrator policy"})
			return
		}
		for k, incomingVal := range req {
			if k == "username" || k == "password" {
				continue
			}
			existingVal, exists := existing[k]
			if !exists {
				if incomingVal == nil {
					continue
				}
				if s, ok := incomingVal.(string); ok && strings.TrimSpace(s) == "" {
					continue
				}
				render.Status(r, http.StatusForbidden)
				render.JSON(w, r, render.M{"error": "restricted by administrator policy"})
				return
			}
			if k == "pacUrl" {
				if rawExisting, ok := existingVal.(string); ok {
					existingVal = pac.NormalizePACURL(rawExisting)
				}
			}
			if !proxyFieldEqual(existingVal, incomingVal) {
				render.Status(r, http.StatusForbidden)
				render.JSON(w, r, render.M{"error": "restricted by administrator policy"})
				return
			}
		}
		merged := make(map[string]any, len(existing)+2)
		for k, v := range existing {
			merged[k] = v
		}
		if u, ok := req["username"]; ok {
			if uStr, ok := u.(string); ok {
				merged["username"] = uStr
			} else {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, ErrBadRequest)
				return
			}
		}
		if p, ok := req["password"]; ok {
			if pStr, ok := p.(string); ok {
				merged["password"] = pStr
				delete(merged, "passwd")
				delete(merged, "auth_str")
			} else {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, ErrBadRequest)
				return
			}
		}
		effectiveProxy = merged
	}

	// Auto stop/start if the manager is running (allows save while active).
	// Serialize under switchCtrl.transitionMu so concurrent watchdog / net-switch
	// transitions cannot interleave during the brief Close->Start window.
	switchCtrl.transitionMu.Lock()
	defer switchCtrl.transitionMu.Unlock()

	wasRunning := manager.GetIsStarted()
	if wasRunning {
		_ = manager.Close()
	}

	if err := configuration.UpdateProxy(proxyId, effectiveProxy); err != nil {
		// Restart if we stopped
		if wasRunning {
			_ = manager.Start()
		}
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}

	// Credentials or proxy config changed — clear any prior auth latch and
	// synchronize the PAC registry immediately (even while disconnected).
	blackbox.ClearAuthLatch()
	pacUrl, _ := effectiveProxy["pacUrl"].(string)
	server, _ := effectiveProxy["server"].(string)

	// Restart if it was running
	if wasRunning {
		_ = manager.Start()
	} else if pacUrl != "" {
		go pac.DefaultRegistry.EnsureCompiled(proxyId, pacUrl, strings.TrimSpace(server) == "")
	} else {
		pac.DefaultRegistry.Remove(proxyId)
	}

	render.NoContent(w, r)
}

func lockProxyPassword(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	proxyId := chi.URLParam(r, "proxyId")
	if proxyId == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	if err := configuration.LockProxyPassword(proxyId); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	render.NoContent(w, r)
}

func resetProxyPassword(w http.ResponseWriter, r *http.Request) {
	proxyId := chi.URLParam(r, "proxyId")
	if proxyId == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	if policy.IsRestrictedSession() {
		existing, err := configuration.GetProxy(proxyId)
		if err != nil || !isHttpOrSocks5Type(existing["type"]) {
			render.Status(r, http.StatusForbidden)
			render.JSON(w, r, render.M{"error": "restricted by administrator policy"})
			return
		}
	}
	if err := configuration.ResetProxyPassword(proxyId); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	render.NoContent(w, r)
}

func getPasswordStatus(w http.ResponseWriter, r *http.Request) {
	proxyId := chi.URLParam(r, "proxyId")
	if proxyId == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	proxy, err := configuration.GetProxy(proxyId)
	if err != nil {
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, NewError(err.Error()))
		return
	}

	mode, _ := proxy["passwordMode"].(string)
	locked, _ := proxy["passwordLocked"].(bool)
	expired := configuration.CheckPasswordExpiry(proxy)
	hasPassword := false
	for _, field := range []string{"password", "passwd", "auth_str"} {
		if val, ok := proxy[field].(string); ok && val != "" {
			hasPassword = true
			break
		}
	}

	render.JSON(w, r, render.M{
		"mode":        mode,
		"locked":      locked,
		"expired":     expired,
		"hasPassword": hasPassword,
		"setAt":       proxy["passwordSetAt"],
		"ttlMinutes":  proxy["passwordTTLMinutes"],
	})
}
