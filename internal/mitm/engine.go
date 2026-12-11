package mitm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/luxwig"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
	"github.com/igoogolx/itun2socks/pkg/log"
)

// Config holds runtime HTTPS inspection preferences.
type Config struct {
	Enabled            bool     `json:"enabled"`
	Scope              string   `json:"scope"` // "targeted" (default) | "broad"
	AutoSplice         bool     `json:"autoSplice"`
	ProtectRejectRules bool     `json:"protectRejectRules"`
	RedactUrlQuery     bool     `json:"redactUrlQuery"`
	BypassDomains      []string `json:"bypassDomains"`
}

// StatusSnapshot is returned by GET /mitm/status.
type StatusSnapshot struct {
	Enabled               bool     `json:"enabled"`
	Active                bool     `json:"active"`
	Scope                 string   `json:"scope"`
	AutoSplice            bool     `json:"autoSplice"`
	ProtectRejectRules    bool     `json:"protectRejectRules"`
	RedactUrlQuery        bool     `json:"redactUrlQuery"`
	BypassDomains         []string `json:"bypassDomains"`
	CAExists              bool     `json:"caExists"`
	CATrusted             bool     `json:"caTrusted"`
	CASubject             string   `json:"caSubject,omitempty"`
	CAFingerprint         string   `json:"caFingerprint,omitempty"`
	CANotAfter            string   `json:"caNotAfter,omitempty"`
	TargetedHosts         []string `json:"targetedHosts"`
	ProtectedRejectHosts  []string `json:"protectedRejectHosts"`
	HasUnanchoredRules    bool     `json:"hasUnanchoredRules"`
	ActiveAutoSpliceCount int      `json:"activeAutoSpliceCount"`
}

// Engine orchestrates opt-in HTTPS inspection, adaptive H1/H2/WebSocket routing,
// per-(process, host) TLS auto-splice, and per-URL rule evaluation.
type Engine struct {
	CertManager *CertManager
	AutoSplice  *TLSAutoSpliceTracker
	Bypass      *BypassList

	mu                   sync.RWMutex
	cfg                  Config
	targetedExact        map[string]struct{}
	targetedWildcards    []string // base domain without "*."
	targetedHostsList    []string
	protectedRejectHosts []string
	hasUnanchored        bool
	hasAnyURLRules       bool

	caTrusted      atomic.Bool
	skipTrustCheck bool // true only in unit tests

	// Runtime hooks wired by executor / routes (mockable in tests).
	dialPolicyFunc         func(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error)
	matchURLFunc           func(fullURL string) (rule_engine.Rule, error)
	resolvePolicyLabelFunc func(policy constants.Policy) string
	rootCAsFunc            func() *x509.CertPool
	checkCATrustedFunc     func(cert *x509.Certificate) bool
	wsFrameHook            WSFrameHook
	wsHookIsLuxWig         bool
}

// DefaultEngine is the process-wide MITM engine used by Lux's tunnel and API.
var DefaultEngine = NewEngine(constants.Path.HomeDir())

func init() {
	luxwig.DefaultEngine.OnStateChange(func(enabled bool) {
		if DefaultEngine != nil {
			DefaultEngine.syncLuxWigWSFrameHook(enabled)
		}
	})
}

// NewEngine constructs an Engine storing CA files in caDir.
func NewEngine(caDir string) *Engine {
	return &Engine{
		CertManager: NewCertManager(caDir),
		AutoSplice: NewTLSAutoSpliceTracker(AutoSpliceConfig{
			Enabled:       true,
			Threshold:     defaultAutoSpliceThreshold,
			WindowSeconds: defaultAutoSpliceWindowSeconds,
			TTLSeconds:    defaultAutoSpliceTTLSeconds,
			MaxEntries:    defaultAutoSpliceMaxEntries,
		}),
		Bypass: NewBypassList(nil),
		cfg: Config{
			Enabled:            false,
			Scope:              "targeted",
			AutoSplice:         true,
			ProtectRejectRules: true,
			RedactUrlQuery:     true,
		},
		targetedExact: make(map[string]struct{}),
	}
}

// SetCallbacks wires Lux's routing, dialing, policy formatting, and CA pool hooks.
func (e *Engine) SetCallbacks(
	dialPolicy func(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error),
	matchURL func(fullURL string) (rule_engine.Rule, error),
	resolvePolicyLabel func(policy constants.Policy) string,
) {
	e.mu.Lock()
	e.dialPolicyFunc = dialPolicy
	e.matchURLFunc = matchURL
	e.resolvePolicyLabelFunc = resolvePolicyLabel
	e.mu.Unlock()
}

// SetRootCAsFunc sets the upstream TLS RootCAs provider (system + corporate CA bundle).
func (e *Engine) SetRootCAsFunc(fn func() *x509.CertPool) {
	e.mu.Lock()
	e.rootCAsFunc = fn
	e.mu.Unlock()
}

// SetCATrustedChecker injects the OS trust store check (System.keychain / Cert:\LocalMachine\Root).
func (e *Engine) SetCATrustedChecker(fn func(cert *x509.Certificate) bool) {
	e.mu.Lock()
	e.checkCATrustedFunc = fn
	e.mu.Unlock()
	e.RefreshCATrust()
}

// SetWSFrameHook registers an optional RFC 6455 WebSocket text frame hook.
// Passing nil restores the zero-copy io.Copy fast path.
func (e *Engine) SetWSFrameHook(hook WSFrameHook) {
	e.mu.Lock()
	e.wsFrameHook = hook
	e.wsHookIsLuxWig = false
	e.mu.Unlock()
}

func (e *Engine) getWSFrameHook() WSFrameHook {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.wsFrameHook
}

// HasWSFrameHook reports whether a WebSocket frame inspection hook is currently registered.
func (e *Engine) HasWSFrameHook() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.wsFrameHook != nil
}

func (e *Engine) syncLuxWigWSFrameHook(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if enabled {
		if e.wsFrameHook == nil {
			e.wsFrameHook = defaultLuxWigWSFrameHook
			e.wsHookIsLuxWig = true
		}
		return
	}
	if e.wsHookIsLuxWig {
		e.wsFrameHook = nil
		e.wsHookIsLuxWig = false
	}
}

func defaultLuxWigWSFrameHook(url, host, dir string, payload []byte) WSFrameVerdict {
	v := luxwig.DefaultEngine.InspectWSFrame(url, host, dir, payload, "")
	return WSFrameVerdict{
		Block:            v.Block,
		Reason:           v.Reason,
		SyntheticReply:   v.SyntheticReply,
		RewrittenPayload: v.RewrittenPayload,
	}
}

// getWSFrameHookForMeta returns the active WSFrameHook, preserving the zero-copy
// nil fast path whenever no custom hook is set and LuxWig is disabled.
func (e *Engine) getWSFrameHookForMeta(meta *C.Metadata) WSFrameHook {
	e.mu.RLock()
	h := e.wsFrameHook
	isLuxWig := e.wsHookIsLuxWig
	e.mu.RUnlock()
	if h != nil && !isLuxWig {
		return h
	}
	if !luxwig.DefaultEngine.IsEnabled() {
		return nil
	}
	procPath := ""
	if meta != nil {
		procPath = meta.ProcessPath
	}
	return func(url, host, dir string, payload []byte) WSFrameVerdict {
		v := luxwig.DefaultEngine.InspectWSFrame(url, host, dir, payload, procPath)
		return WSFrameVerdict{
			Block:            v.Block,
			Reason:           v.Reason,
			SyntheticReply:   v.SyntheticReply,
			RewrittenPayload: v.RewrittenPayload,
		}
	}
}

func formatLuxWigBlockDesc(v luxwig.DLPVerdict) string {
	if msg := strings.TrimSpace(v.Message); msg != "" {
		if v.RuleID != "" {
			return fmt.Sprintf("LuxWig DLP [%s]: %s", v.RuleID, msg)
		}
		return "LuxWig DLP: " + msg
	}
	if v.RuleID != "" {
		if v.Detail != "" {
			return fmt.Sprintf("LuxWig DLP [%s]: %s", v.RuleID, v.Detail)
		}
		return fmt.Sprintf("LuxWig DLP [%s]", v.RuleID)
	}
	return "LuxWig DLP Policy"
}

// RefreshCATrust checks the OS trust store for Lux's current MITM CA and updates
// the lock-free cached trust bit.
func (e *Engine) RefreshCATrust() bool {
	cert := e.CertManager.CACertificate()
	if cert == nil {
		e.caTrusted.Store(false)
		return false
	}
	e.mu.RLock()
	checker := e.checkCATrustedFunc
	e.mu.RUnlock()
	if checker == nil {
		return e.caTrusted.Load()
	}
	trusted := checker(cert)
	e.caTrusted.Store(trusted)
	return trusted
}

// SetCATrusted sets the cached CA trust state directly (called after install/uninstall).
func (e *Engine) SetCATrusted(trusted bool) {
	e.caTrusted.Store(trusted)
}

// UpdateConfig applies updated MITM settings atomically.
func (e *Engine) UpdateConfig(cfg Config) {
	if cfg.Scope != "broad" {
		cfg.Scope = "targeted"
	}
	e.mu.Lock()
	e.cfg = cfg
	prot := e.protectedRejectHosts
	e.mu.Unlock()

	e.AutoSplice.SetEnabled(cfg.AutoSplice)
	if cfg.ProtectRejectRules {
		e.AutoSplice.SetProtectedDomains(prot)
	} else {
		e.AutoSplice.SetProtectedDomains(nil)
	}
	e.Bypass.SetUserEntries(cfg.BypassDomains)
}

// GetConfig returns a snapshot of the current MITM config.
func (e *Engine) GetConfig() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := e.cfg
	cp.BypassDomains = append([]string(nil), e.cfg.BypassDomains...)
	return cp
}

// SetTargets updates the host set derived from active URL rules.
func (e *Engine) SetTargets(targetedHosts, protectedRejectHosts []string, hasUnanchored bool) {
	exact := make(map[string]struct{}, len(targetedHosts))
	var wildcards []string
	cleanedTargets := make([]string, 0, len(targetedHosts))
	for _, raw := range targetedHosts {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" {
			continue
		}
		cleanedTargets = append(cleanedTargets, h)
		if strings.HasPrefix(h, "*.") {
			base := strings.TrimPrefix(h, "*.")
			if base != "" {
				wildcards = append(wildcards, base)
			}
		} else {
			exact[h] = struct{}{}
		}
	}
	sort.Strings(cleanedTargets)

	cleanedProt := make([]string, 0, len(protectedRejectHosts))
	for _, raw := range protectedRejectHosts {
		if n := normalizeDomainRule(raw); n != "" {
			cleanedProt = append(cleanedProt, n)
		}
	}
	sort.Strings(cleanedProt)

	e.mu.Lock()
	e.targetedExact = exact
	e.targetedWildcards = wildcards
	e.targetedHostsList = cleanedTargets
	e.protectedRejectHosts = cleanedProt
	e.hasUnanchored = hasUnanchored
	e.hasAnyURLRules = len(cleanedTargets) > 0 || hasUnanchored
	protectOn := e.cfg.ProtectRejectRules
	e.mu.Unlock()

	if protectOn {
		e.AutoSplice.SetProtectedDomains(cleanedProt)
	} else {
		e.AutoSplice.SetProtectedDomains(nil)
	}
}

// IsActive reports whether HTTPS MITM inspection is currently armed (enabled,
// CA generated, and trusted by the OS).
func (e *Engine) IsActive() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	enabled := e.cfg.Enabled
	skipTrust := e.skipTrustCheck
	e.mu.RUnlock()
	if !enabled || !e.CertManager.HasCA() {
		return false
	}
	if skipTrust {
		return true
	}
	return e.caTrusted.Load()
}

// matchesTargetedLocked checks if host matches any anchored URL rule host.
func (e *Engine) matchesTargetedLocked(host string) bool {
	h := normalizeHostToken(host)
	if h == "" {
		return false
	}
	if _, ok := e.targetedExact[h]; ok {
		return true
	}
	for _, base := range e.targetedWildcards {
		if h == base || strings.HasSuffix(h, "."+base) {
			return true
		}
	}
	return false
}

// ShouldInterceptHost decides whether HTTPS traffic to host:port should enter
// Lux's adaptive MITM pipeline.
func (e *Engine) ShouldInterceptHost(host, port string, initialPolicy constants.Policy) bool {
	if !e.IsActive() {
		return false
	}
	if initialPolicy == constants.PolicyReject {
		return false
	}
	if IsNonHTTPPort(port) {
		return false
	}
	h := normalizeHostToken(host)
	if h == "" {
		return false
	}
	if e.Bypass.IsUserBypassed(h) {
		return false
	}

	e.mu.RLock()
	scope := e.cfg.Scope
	targeted := e.matchesTargetedLocked(h)
	e.mu.RUnlock()

	if targeted {
		return true
	}
	if luxwig.DefaultEngine.IsEnabled() {
		explicit, wildcard := luxwig.DefaultEngine.HostMatchMode(h)
		if explicit {
			return true
		}
		if wildcard && !IsBuiltinBypassed(h) {
			return true
		}
	}
	if scope == "broad" {
		if IsBuiltinBypassed(h) {
			return false
		}
		return true
	}
	return false
}

// shouldPeekUnknownIP reports whether a bare-IP connection on port 443 (TUN
// mode without DNS/FakeIP host) should peek the ClientHello SNI before deciding
// whether to bump or splice raw.
func (e *Engine) shouldPeekUnknownIP(port string, initialPolicy constants.Policy) bool {
	if !e.IsActive() || initialPolicy == constants.PolicyReject || IsNonHTTPPort(port) {
		return false
	}
	if port != "443" && port != "8443" {
		return false
	}
	if luxwig.DefaultEngine.IsEnabled() && luxwig.DefaultEngine.HasActiveRules() {
		return true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg.Scope == "broad" || len(e.targetedExact) > 0 || len(e.targetedWildcards) > 0
}

// ShouldInspectPlainHTTP reports whether plain HTTP (:80) traffic to host
// should be inspected for URL-* rules (works even when HTTPS MITM is OFF!).
func (e *Engine) ShouldInspectPlainHTTP(host string, initialPolicy constants.Policy) bool {
	if e == nil || initialPolicy == constants.PolicyReject {
		return false
	}
	if luxwig.DefaultEngine.IsEnabled() && luxwig.DefaultEngine.ShouldInspectHost(host) {
		return true
	}
	e.mu.RLock()
	hasAny := e.hasAnyURLRules
	hasUnanchored := e.hasUnanchored
	targeted := e.matchesTargetedLocked(host)
	e.mu.RUnlock()
	if !hasAny {
		return false
	}
	return targeted || hasUnanchored
}

// ShouldBlockQuicForHost returns true when UDP/443 (QUIC/HTTP3) to host should
// be rejected so browsers fall back cleanly to TCP/443 HTTP/2 for URL rules.
func (e *Engine) ShouldBlockQuicForHost(host string) bool {
	if !e.IsActive() {
		return false
	}
	return e.ShouldInterceptHost(host, "443", constants.PolicyProxy)
}

// Status builds a full snapshot for GET /mitm/status.
func (e *Engine) Status(refreshTrust bool) StatusSnapshot {
	if refreshTrust {
		e.RefreshCATrust()
	}
	cert := e.CertManager.CACertificate()
	e.mu.RLock()
	cfg := e.cfg
	targets := append([]string(nil), e.targetedHostsList...)
	prot := append([]string(nil), e.protectedRejectHosts...)
	unanchored := e.hasUnanchored
	e.mu.RUnlock()

	if targets == nil {
		targets = []string{}
	}
	if prot == nil {
		prot = []string{}
	}
	bypasses := e.Bypass.UserEntries()
	if bypasses == nil {
		bypasses = []string{}
	}

	snap := StatusSnapshot{
		Enabled:               cfg.Enabled,
		Active:                e.IsActive(),
		Scope:                 cfg.Scope,
		AutoSplice:            cfg.AutoSplice,
		ProtectRejectRules:    cfg.ProtectRejectRules,
		RedactUrlQuery:        cfg.RedactUrlQuery,
		BypassDomains:         bypasses,
		CAExists:              cert != nil,
		CATrusted:             e.caTrusted.Load(),
		CAFingerprint:         e.CertManager.FingerprintSHA256(),
		TargetedHosts:         targets,
		ProtectedRejectHosts:  prot,
		HasUnanchoredRules:    unanchored,
		ActiveAutoSpliceCount: len(e.AutoSplice.Snapshot().ActiveAutoSplices),
	}
	if cert != nil {
		snap.CASubject = cert.Subject.CommonName
		snap.CANotAfter = cert.NotAfter.Format("2006-01-02")
	}
	return snap
}

func (e *Engine) redactQueryEnabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg.RedactUrlQuery
}

func (e *Engine) evaluateURL(fullURL string, fallbackRule rule_engine.Rule) (rule rule_engine.Rule, matchedURLRule bool) {
	e.mu.RLock()
	matchFn := e.matchURLFunc
	e.mu.RUnlock()
	if matchFn != nil {
		if r, err := matchFn(fullURL); err == nil && r != nil {
			return r, true
		}
	}
	return fallbackRule, false
}

func (e *Engine) policyLabel(policy constants.Policy) string {
	e.mu.RLock()
	fn := e.resolvePolicyLabelFunc
	e.mu.RUnlock()
	if fn != nil {
		return fn(policy)
	}
	return string(policy)
}

func (e *Engine) dialPolicy(ctx context.Context, meta *C.Metadata, policy constants.Policy, userRule bool) (net.Conn, error) {
	e.mu.RLock()
	fn := e.dialPolicyFunc
	e.mu.RUnlock()
	if fn == nil {
		return nil, fmt.Errorf("MITM dialPolicy callback not initialized")
	}
	return fn(ctx, meta, policy, userRule)
}

func (e *Engine) getRootCAs() *x509.CertPool {
	e.mu.RLock()
	fn := e.rootCAsFunc
	e.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if home := constants.Path.HomeDir(); home != "" {
		if data, err := os.ReadFile(filepath.Join(home, "proxy_ca_bundle.pem")); err == nil && len(data) > 0 {
			roots.AppendCertsFromPEM(data)
		}
	}
	return roots
}

// policyTransportPool caches one *http.Transport per routing policy for the
// lifetime of a single client MITM connection so requests on the same H1/H2
// connection can independently route to DIRECT, PROXY, or named proxies while
// keeping keep-alive pooling and preserving the calling app's ProcessPath.
type transportKey struct {
	policy   constants.Policy
	userRule bool
}

type policyTransportPool struct {
	engine     *Engine
	baseMeta   *C.Metadata
	mu         sync.Mutex
	transports map[transportKey]*http.Transport
}

func newPolicyTransportPool(e *Engine, baseMeta *C.Metadata) *policyTransportPool {
	return &policyTransportPool{
		engine:     e,
		baseMeta:   baseMeta,
		transports: make(map[transportKey]*http.Transport),
	}
}

// get returns (and caches) the transport for a routing policy. userRule marks
// that the policy came from an explicit user URL rule, so dialPolicy lets it
// override the proxy's PAC verdict. Transports are keyed by both so a user-rule
// dial and a default dial to the same policy never share a routing decision.
func (p *policyTransportPool) get(policy constants.Policy, userRule bool) *http.Transport {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := transportKey{policy: policy, userRule: userRule}
	if tr, ok := p.transports[key]; ok {
		return tr
	}
	tr := &http.Transport{
		Proxy: nil, // Routing is handled explicitly by Lux's dialPolicy!
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			reqMeta := buildRequestMetadata(p.baseMeta, addr)
			return p.engine.dialPolicy(ctx, reqMeta, policy, userRule)
		},
		TLSClientConfig: &tls.Config{
			RootCAs: p.engine.getRootCAs(),
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true, // Preserve origin Content-Encoding transparently
	}
	p.transports[key] = tr
	return tr
}

func (p *policyTransportPool) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, tr := range p.transports {
		tr.CloseIdleConnections()
	}
	p.transports = nil
}

func buildRequestMetadata(base *C.Metadata, addr string) *C.Metadata {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		portStr = "443"
	}
	portNum, _ := strconv.Atoi(portStr)
	m := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.HTTPCONNECT,
		DstPort: C.Port(portNum),
	}
	if ip := net.ParseIP(host); ip != nil {
		m.DstIP = ip
	} else {
		m.Host = host
	}
	if base != nil {
		m.SrcIP = base.SrcIP
		m.SrcPort = base.SrcPort
		m.ProcessPath = base.ProcessPath
		m.OriginDst = base.OriginDst
	}
	return m
}

func formatProcTag(meta *C.Metadata) string {
	if meta == nil || meta.ProcessPath == "" {
		return ""
	}
	p := strings.TrimSpace(meta.ProcessPath)
	if idx := strings.LastIndexAny(p, `/\`); idx >= 0 && idx+1 < len(p) {
		p = p[idx+1:]
	}
	if p == "" {
		return ""
	}
	return " [" + p + "]"
}

func formatRuleDesc(r rule_engine.Rule) string {
	if r == nil {
		return ""
	}
	rt := r.Type()
	val := strings.TrimSpace(r.Value())
	if rt == "" || rt == constants.RuleBuiltIn {
		return ""
	}
	if val != "" {
		return fmt.Sprintf("%s:%s", rt, val)
	}
	return string(rt)
}

func (e *Engine) logURLRequest(method, rawURL string, meta *C.Metadata, rule rule_engine.Rule, matchedURL bool, resp *http.Response, extraTag string) {
	displayURL := FormatURLForLog(rawURL, e.redactQueryEnabled())
	procTag := formatProcTag(meta)
	policy := constants.PolicyProxy
	if rule != nil {
		policy = rule.GetPolicy()
	}
	policyLabel := e.policyLabel(policy)
	ruleDesc := formatRuleDesc(rule)

	if resp != nil {
		if denied, hint := IsUpstreamHTTPProxyDenial(resp); denied {
			hintSuffix := ""
			if hint != "" {
				hintSuffix = " [" + hint + "]"
			}
			log.Warnln(log.FormatLog(log.TcpPrefix, "[DENY] [PROXY_DENIED] [HTTP %d] [MITM] %s %s%s via %s — upstream proxy returned %s%s"),
				resp.StatusCode, method, displayURL, procTag, policyLabel, resp.Status, hintSuffix)
			return
		}
	}

	tag := "[MITM]"
	if extraTag != "" {
		tag = "[MITM] [" + extraTag + "]"
	}
	if matchedURL && ruleDesc != "" {
		log.Infoln(log.FormatLog(log.TcpPrefix, "%s %s %s%s → %s (%s)"), tag, method, displayURL, procTag, policyLabel, ruleDesc)
	} else {
		log.Debugln(log.FormatLog(log.TcpPrefix, "%s %s %s%s → %s"), tag, method, displayURL, procTag, policyLabel)
	}
}
