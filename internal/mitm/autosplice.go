package mitm

import (
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultAutoSpliceThreshold     = 2
	defaultAutoSpliceWindowSeconds = 60
	defaultAutoSpliceTTLSeconds    = 7200 // 2 hours
	defaultAutoSpliceMaxEntries    = 4096
	defaultAutoSpliceMixedCooldown = 30 * time.Minute
	autoSpliceLogMinInterval       = 60 * time.Second
)

// AutoSpliceConfig configures Lux's scoped self-healing TLS auto-splice tracker
// (ported from openswg-sidecar's TLSAutoSpliceTracker and enhanced with
// on-device process-scoped isolation).
type AutoSpliceConfig struct {
	Enabled       bool
	Threshold     int
	WindowSeconds int
	TTLSeconds    int
	MaxEntries    int
}

// AutoSpliceDecision describes the outcome of recording a TLS handshake failure.
type AutoSpliceDecision struct {
	TargetHost    string
	Scope         string
	Process       string
	TotalFails    uint64
	HostBumpOK    uint64
	CertRejection bool
	Protected     bool
	Activated     bool
	Active        bool
	State         string
	TTLRemaining  time.Duration
}

// ActiveAutoSpliceInfo is returned in the MITM telemetry API snapshot.
type ActiveAutoSpliceInfo struct {
	Host                string `json:"host"`
	SNI                 string `json:"sni,omitempty"`
	Process             string `json:"process,omitempty"`
	Fails               uint64 `json:"fails"`
	SpliceHits          uint64 `json:"spliceHits"`
	TTLRemainingSeconds int    `json:"ttlRemainingSeconds"`
	LastError           string `json:"lastError"`
	ActivatedAt         string `json:"activatedAt"`
	ExpiresAt           string `json:"expiresAt"`
}

// HostTLSTelemetry summarizes TLS bump health for one destination host.
type HostTLSTelemetry struct {
	Host              string `json:"host"`
	SNI               string `json:"sni,omitempty"`
	TotalFails        uint64 `json:"totalFails"`
	CertFails         uint64 `json:"certFails"`
	BumpOK            uint64 `json:"bumpOk"`
	State             string `json:"state"`
	Protected         bool   `json:"protected"`
	AutoSplicedScopes int    `json:"autoSplicedScopes"`
	LastProcess       string `json:"lastProcess,omitempty"`
	LastError         string `json:"lastError,omitempty"`
	LastSeen          string `json:"lastSeen,omitempty"`
}

// AutoSpliceSnapshot is returned by GET /mitm/telemetry.
type AutoSpliceSnapshot struct {
	Enabled           bool                   `json:"enabled"`
	Threshold         int                    `json:"threshold"`
	WindowSeconds     int                    `json:"windowSeconds"`
	TTLSeconds        int                    `json:"ttlSeconds"`
	ProtectedCount    int                    `json:"protectedCount"`
	ActiveAutoSplices []ActiveAutoSpliceInfo `json:"activeAutoSplices"`
	Hosts             []HostTLSTelemetry     `json:"hosts"`
}

type scopeHostKey struct {
	scope string // process name (when known) or client IP fallback
	host  string
}

type activeAutoSplice struct {
	Host        string
	SNI         string
	Scope       string
	Process     string
	Fails       uint64
	SpliceHits  uint64
	ActivatedAt time.Time
	ExpiresAt   time.Time
	LastHit     time.Time
	LastLog     time.Time
	LastError   string
}

type hostTLSStats struct {
	Host        string
	LastSNI     string
	TotalFails  uint64
	CertFails   uint64
	BumpOK      uint64
	LastState   string
	LastProcess string
	LastError   string
	LastSeen    time.Time
	LastOK      time.Time
}

// TLSAutoSpliceTracker tracks per-(process, host) TLS handshake health and
// activates TTL-bounded auto-splicing when an app rejects our MITM certificate
// (certificate pinning or private CA bundle).
type TLSAutoSpliceTracker struct {
	enabled       bool
	threshold     int
	window        time.Duration
	ttl           time.Duration
	mixedCooldown time.Duration
	maxEntries    int
	nowFunc       func() time.Time

	mu            sync.Mutex
	protected     []string // hosts with explicit REJECT URL rules (never auto-unbumped)
	failWindows   map[scopeHostKey][]time.Time
	active        map[scopeHostKey]*activeAutoSplice
	scopeSuccess  map[scopeHostKey]time.Time
	hosts         map[string]*hostTLSStats
}

// NewTLSAutoSpliceTracker constructs a tracker with safe defaults.
func NewTLSAutoSpliceTracker(cfg AutoSpliceConfig) *TLSAutoSpliceTracker {
	threshold := cfg.Threshold
	if threshold <= 0 {
		threshold = defaultAutoSpliceThreshold
	}
	winSec := cfg.WindowSeconds
	if winSec <= 0 {
		winSec = defaultAutoSpliceWindowSeconds
	}
	ttlSec := cfg.TTLSeconds
	if ttlSec <= 0 {
		ttlSec = defaultAutoSpliceTTLSeconds
	}
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultAutoSpliceMaxEntries
	}
	return &TLSAutoSpliceTracker{
		enabled:       cfg.Enabled,
		threshold:     threshold,
		window:        time.Duration(winSec) * time.Second,
		ttl:           time.Duration(ttlSec) * time.Second,
		mixedCooldown: defaultAutoSpliceMixedCooldown,
		maxEntries:    maxEntries,
		nowFunc:       func() time.Time { return time.Now().UTC() },
		failWindows:   make(map[scopeHostKey][]time.Time),
		active:        make(map[scopeHostKey]*activeAutoSplice),
		scopeSuccess:  make(map[scopeHostKey]time.Time),
		hosts:         make(map[string]*hostTLSStats),
	}
}

// SetEnabled enables or disables automatic splicing at runtime.
func (t *TLSAutoSpliceTracker) SetEnabled(enabled bool) {
	t.mu.Lock()
	t.enabled = enabled
	t.mu.Unlock()
}

// SetProtectedDomains updates the set of domains that MUST NEVER be
// auto-unbumped (e.g. hosts covered by explicit URL-* -> REJECT rules).
func (t *TLSAutoSpliceTracker) SetProtectedDomains(domains []string) {
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		n := normalizeDomainRule(raw)
		if n == "" {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	t.mu.Lock()
	t.protected = out
	t.mu.Unlock()
}

// IsProtected reports whether hostOnly or sni matches a protected domain.
func (t *TLSAutoSpliceTracker) IsProtected(hostOnly, sni string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	prot := t.protected
	t.mu.Unlock()
	return isProtectedInList(prot, hostOnly, sni)
}

func isProtectedInList(prot []string, hostOnly, sni string) bool {
	h := normalizeHostToken(hostOnly)
	sn := normalizeHostToken(sni)
	for _, rule := range prot {
		if domainMatchesRule(h, rule) || domainMatchesRule(sn, rule) {
			return true
		}
	}
	return false
}

// IsClientCertRejectionError returns true ONLY for TLS alerts proving the
// client explicitly rejected the proxy's MITM leaf certificate (cert pinning or
// untrusted CA). Transient EOFs, timeouts, resets, MAC errors, and non-TLS bytes
// return false so they trigger reactive raw tunneling instead of auto-splice.
func IsClientCertRejectionError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "bad certificate"),
		strings.Contains(msg, "unknown certificate authority"),
		strings.Contains(msg, "unknown ca"),
		strings.Contains(msg, "certificate unknown"),
		strings.Contains(msg, "unsupported certificate"),
		strings.Contains(msg, "bad certificate status response"),
		strings.Contains(msg, "certificate required"):
		return true
	default:
		return false
	}
}

// canonicalScope prefers the calling app's process name so a cert-pinned app
// (e.g. Slack or curl) auto-splices ONLY for itself without unbumping Chrome on
// the same host. Falls back to clientIP when process info is unavailable.
func canonicalScope(processName, clientIP string) (scope, cleanProc string) {
	p := strings.TrimSpace(processName)
	if idx := strings.LastIndexAny(p, `/\`); idx >= 0 && idx+1 < len(p) {
		p = p[idx+1:]
	}
	if p != "" {
		return "proc:" + strings.ToLower(p), p
	}
	ip := extractHostOnly(clientIP)
	if ip == "" {
		ip = "local"
	}
	return "ip:" + ip, ""
}

func canonicalTLSTarget(hostOnly, sni string) string {
	h := normalizeHostToken(hostOnly)
	sn := normalizeHostToken(sni)
	if h != "" && net.ParseIP(h) != nil && sn != "" && net.ParseIP(sn) == nil {
		return sn
	}
	if h != "" {
		return h
	}
	return sn
}

// ShouldAutoSplice checks whether (process/clientIP, host/sni) has an active,
// unexpired auto-splice entry. Protected hosts ALWAYS return false.
func (t *TLSAutoSpliceTracker) ShouldAutoSplice(processName, clientIP, hostOnly, sni string) (hit bool, ttlLeft time.Duration, shouldLog bool, matchedHost string) {
	if t == nil {
		return false, 0, false, ""
	}
	scope, _ := canonicalScope(processName, clientIP)
	candidates := candidateHosts(hostOnly, sni)
	if len(candidates) == 0 {
		return false, 0, false, ""
	}

	now := t.nowFunc()
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.enabled || isProtectedInList(t.protected, hostOnly, sni) {
		return false, 0, false, ""
	}

	for _, cand := range candidates {
		k := scopeHostKey{scope: scope, host: cand}
		ent, ok := t.active[k]
		if !ok {
			continue
		}
		if !now.Before(ent.ExpiresAt) {
			delete(t.active, k)
			continue
		}
		ent.SpliceHits++
		ent.LastHit = now
		logNow := ent.LastLog.IsZero() || now.Sub(ent.LastLog) >= autoSpliceLogMinInterval
		if logNow {
			ent.LastLog = now
		}
		return true, ent.ExpiresAt.Sub(now), logNow, cand
	}
	return false, 0, false, ""
}

// RecordBumpSuccess records a successful MITM TLS handshake for (scope, host).
func (t *TLSAutoSpliceTracker) RecordBumpSuccess(processName, clientIP, hostOnly, sni string) {
	if t == nil {
		return
	}
	target := canonicalTLSTarget(hostOnly, sni)
	if target == "" {
		return
	}
	scope, _ := canonicalScope(processName, clientIP)
	now := t.nowFunc()

	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.getOrCreateHostLocked(target)
	st.BumpOK++
	st.LastOK = now
	if sn := normalizeHostToken(sni); sn != "" {
		st.LastSNI = sn
	}

	k := scopeHostKey{scope: scope, host: target}
	t.scopeSuccess[k] = now
	delete(t.failWindows, k)
	delete(t.active, k)
	t.pruneSuccessMapLocked(now)
}

// RecordFailure records a failed MITM TLS handshake and decides whether to
// activate a scoped (process/clientIP, host) auto-splice.
func (t *TLSAutoSpliceTracker) RecordFailure(processName, clientIP, hostOnly, sni string, err error) AutoSpliceDecision {
	target := canonicalTLSTarget(hostOnly, sni)
	scope, cleanProc := canonicalScope(processName, clientIP)
	cleanSNI := normalizeHostToken(sni)
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}

	dec := AutoSpliceDecision{
		TargetHost:    target,
		Scope:         scope,
		Process:       cleanProc,
		CertRejection: IsClientCertRejectionError(err),
		State:         "non_cert_err",
	}
	if t == nil || target == "" {
		return dec
	}

	now := t.nowFunc()
	t.mu.Lock()
	defer t.mu.Unlock()

	dec.Protected = isProtectedInList(t.protected, hostOnly, sni)

	st := t.getOrCreateHostLocked(target)
	st.TotalFails++
	st.LastSeen = now
	if cleanProc != "" {
		st.LastProcess = cleanProc
	}
	if cleanSNI != "" {
		st.LastSNI = cleanSNI
	}
	if errStr != "" {
		st.LastError = errStr
	}

	dec.TotalFails = st.TotalFails
	dec.HostBumpOK = st.BumpOK

	if !dec.CertRejection {
		st.LastState = "non_cert_err"
		dec.State = "non_cert_err"
		return dec
	}

	st.CertFails++

	if !t.enabled {
		st.LastState = "disabled"
		dec.State = "disabled"
		return dec
	}

	if dec.Protected {
		st.LastState = "protected"
		dec.State = "protected"
		return dec
	}

	k := scopeHostKey{scope: scope, host: target}

	// Guardrail: when process info wasn't available (ip-scoped fallback) OR even
	// within the same process, if this exact scope bumped cleanly recently,
	// refuse auto-splice to prevent a transient/CLI failure from unbumping a browser.
	if lastOK, ok := t.scopeSuccess[k]; ok && now.Sub(lastOK) <= t.mixedCooldown {
		st.LastState = "client_mixed"
		dec.State = "client_mixed"
		return dec
	}

	if ent, ok := t.active[k]; ok && now.Before(ent.ExpiresAt) {
		ent.Fails++
		ent.LastError = errStr
		st.LastState = "auto_spliced"
		dec.State = "auto_spliced"
		dec.Active = true
		dec.TTLRemaining = ent.ExpiresAt.Sub(now)
		return dec
	}

	cutoff := now.Add(-t.window)
	prev := t.failWindows[k]
	kept := prev[:0]
	for _, ts := range prev {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)

	if len(kept) >= t.threshold {
		t.evictIfFullLocked(now)
		ent := &activeAutoSplice{
			Host:        target,
			SNI:         cleanSNI,
			Scope:       scope,
			Process:     cleanProc,
			Fails:       uint64(len(kept)),
			ActivatedAt: now,
			ExpiresAt:   now.Add(t.ttl),
			LastError:   errStr,
		}
		t.active[k] = ent
		delete(t.failWindows, k)
		st.LastState = "auto_spliced"
		dec.State = "auto_spliced"
		dec.Activated = true
		dec.Active = true
		dec.TTLRemaining = t.ttl
		return dec
	}

	t.failWindows[k] = kept
	st.LastState = "watching"
	dec.State = "watching"
	return dec
}

// ClearHost removes active auto-splice entries (and pending failure windows)
// for host, or all hosts when host == "". Returns the number of cleared entries.
func (t *TLSAutoSpliceTracker) ClearHost(host string) int {
	if t == nil {
		return 0
	}
	norm := normalizeHostToken(host)
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for k := range t.active {
		if norm == "" || k.host == norm {
			delete(t.active, k)
			removed++
		}
	}
	for k := range t.failWindows {
		if norm == "" || k.host == norm {
			delete(t.failWindows, k)
		}
	}
	return removed
}

// Snapshot returns a thread-safe, sorted view of active auto-splices and host telemetry.
func (t *TLSAutoSpliceTracker) Snapshot() AutoSpliceSnapshot {
	snap := AutoSpliceSnapshot{
		ActiveAutoSplices: []ActiveAutoSpliceInfo{},
		Hosts:             []HostTLSTelemetry{},
	}
	if t == nil {
		return snap
	}

	now := t.nowFunc()
	t.mu.Lock()
	defer t.mu.Unlock()

	snap.Enabled = t.enabled
	snap.Threshold = t.threshold
	snap.WindowSeconds = int(t.window.Seconds())
	snap.TTLSeconds = int(t.ttl.Seconds())
	snap.ProtectedCount = len(t.protected)

	activePerHost := make(map[string]int)
	for k, ent := range t.active {
		if !now.Before(ent.ExpiresAt) {
			delete(t.active, k)
			continue
		}
		activePerHost[ent.Host]++
		snap.ActiveAutoSplices = append(snap.ActiveAutoSplices, ActiveAutoSpliceInfo{
			Host:                ent.Host,
			SNI:                 ent.SNI,
			Process:             ent.Process,
			Fails:               ent.Fails,
			SpliceHits:          ent.SpliceHits,
			TTLRemainingSeconds: int(ent.ExpiresAt.Sub(now).Seconds()),
			LastError:           ent.LastError,
			ActivatedAt:         ent.ActivatedAt.Format(time.RFC3339),
			ExpiresAt:           ent.ExpiresAt.Format(time.RFC3339),
		})
	}
	sort.Slice(snap.ActiveAutoSplices, func(i, j int) bool {
		if snap.ActiveAutoSplices[i].ActivatedAt != snap.ActiveAutoSplices[j].ActivatedAt {
			return snap.ActiveAutoSplices[i].ActivatedAt > snap.ActiveAutoSplices[j].ActivatedAt
		}
		return snap.ActiveAutoSplices[i].Host < snap.ActiveAutoSplices[j].Host
	})

	for _, st := range t.hosts {
		if st.TotalFails == 0 {
			continue
		}
		activeCount := activePerHost[st.Host]
		prot := isProtectedInList(t.protected, st.Host, st.LastSNI)
		state := st.LastState
		if activeCount > 0 {
			state = "auto_spliced"
		} else if prot {
			state = "protected"
		} else if state == "auto_spliced" {
			state = "expired"
		}
		lastSeen := ""
		if !st.LastSeen.IsZero() {
			lastSeen = st.LastSeen.Format(time.RFC3339)
		}
		snap.Hosts = append(snap.Hosts, HostTLSTelemetry{
			Host:              st.Host,
			SNI:               st.LastSNI,
			TotalFails:        st.TotalFails,
			CertFails:         st.CertFails,
			BumpOK:            st.BumpOK,
			State:             state,
			Protected:         prot,
			AutoSplicedScopes: activeCount,
			LastProcess:       st.LastProcess,
			LastError:         st.LastError,
			LastSeen:          lastSeen,
		})
	}
	sort.Slice(snap.Hosts, func(i, j int) bool {
		if (snap.Hosts[i].AutoSplicedScopes > 0) != (snap.Hosts[j].AutoSplicedScopes > 0) {
			return snap.Hosts[i].AutoSplicedScopes > 0
		}
		if snap.Hosts[i].CertFails != snap.Hosts[j].CertFails {
			return snap.Hosts[i].CertFails > snap.Hosts[j].CertFails
		}
		return snap.Hosts[i].Host < snap.Hosts[j].Host
	})
	if len(snap.Hosts) > 200 {
		snap.Hosts = snap.Hosts[:200]
	}
	return snap
}

func (t *TLSAutoSpliceTracker) getOrCreateHostLocked(host string) *hostTLSStats {
	if st, ok := t.hosts[host]; ok {
		return st
	}
	if len(t.hosts) >= t.maxEntries*2 {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range t.hosts {
			if v.TotalFails > 0 {
				continue
			}
			if oldestKey == "" || v.LastOK.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.LastOK
			}
		}
		if oldestKey != "" {
			delete(t.hosts, oldestKey)
		}
	}
	st := &hostTLSStats{Host: host}
	t.hosts[host] = st
	return st
}

func (t *TLSAutoSpliceTracker) evictIfFullLocked(now time.Time) {
	if len(t.active) < t.maxEntries {
		return
	}
	for k, ent := range t.active {
		if !now.Before(ent.ExpiresAt) {
			delete(t.active, k)
		}
	}
	if len(t.active) < t.maxEntries {
		return
	}
	var oldestKey scopeHostKey
	var oldestExp time.Time
	first := true
	for k, ent := range t.active {
		if first || ent.ExpiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = ent.ExpiresAt
			first = false
		}
	}
	if !first {
		delete(t.active, oldestKey)
	}
}

func (t *TLSAutoSpliceTracker) pruneSuccessMapLocked(now time.Time) {
	if len(t.scopeSuccess) <= t.maxEntries {
		return
	}
	for k, ts := range t.scopeSuccess {
		if now.Sub(ts) > t.mixedCooldown {
			delete(t.scopeSuccess, k)
		}
	}
}

func candidateHosts(hostOnly, sni string) []string {
	out := make([]string, 0, 3)
	add := func(h string) {
		if h == "" {
			return
		}
		for _, e := range out {
			if e == h {
				return
			}
		}
		out = append(out, h)
	}
	add(canonicalTLSTarget(hostOnly, sni))
	add(normalizeHostToken(hostOnly))
	add(normalizeHostToken(sni))
	return out
}

func normalizeHostToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	} else if idx := strings.LastIndexByte(s, ':'); idx > 0 && strings.Count(s, ":") == 1 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.TrimRight(s, ".")
	return s
}

func normalizeDomainRule(raw string) string {
	s := normalizeHostToken(raw)
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	return s
}

func domainMatchesRule(host, rule string) bool {
	if host == "" || rule == "" {
		return false
	}
	return host == rule || strings.HasSuffix(host, "."+rule)
}

func extractHostOnly(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}
