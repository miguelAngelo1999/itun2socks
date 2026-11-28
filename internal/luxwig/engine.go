package luxwig

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/pkg/clash/component/process"
	"github.com/igoogolx/itun2socks/pkg/log"
)

// Engine orchestrates the undercover LuxWig endpoint SWG subsystem:
// isolated configuration, tenant header injection, DLP inspection (HTTP + WS),
// signed remote policy pull, admin-PIN tamper lock, and central audit shipping.
type Engine struct {
	enabled atomic.Bool
	locked  atomic.Bool

	mu              sync.RWMutex
	explicitDir     string // non-empty when constructed with explicit dir (tests)
	initializedDir  string
	cfg             Config
	compiledDLP     []compiledDLPRule
	lastPolicyETag  string
	lastPolicySync  string
	lastPolicyError string
	httpClient      *http.Client

	audit          *AuditShipper
	stateListeners []func(enabled bool)

	workerMu       sync.Mutex
	policyCancel   context.CancelFunc
	policyDone     chan struct{}
}

// DefaultEngine is the process-wide undercover LuxWig engine (OFF by default).
var DefaultEngine = newDefaultEngine()

func newDefaultEngine() *Engine {
	e := &Engine{
		cfg:        DefaultConfig(),
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}
	e.audit = NewAuditShipper(e.cfg.Audit, e.httpClient)
	if os.Getenv(EnvEnableKey) == "1" {
		e.cfg.Enabled = true
		e.enabled.Store(true)
	}
	return e
}

// NewEngine constructs an isolated LuxWig engine backed by dir/luxwig.json.
func NewEngine(dir string) *Engine {
	e := &Engine{
		explicitDir: dir,
		cfg:         DefaultConfig(),
		httpClient:  &http.Client{Timeout: 15 * time.Second},
	}
	e.audit = NewAuditShipper(e.cfg.Audit, e.httpClient)
	_ = e.InitFromDir(dir)
	return e
}

// EnsureInitialized lazily loads luxwig.json from constants.Path.HomeDir() once
// HomeDir has been configured by main(). Safe to call multiple times.
func (e *Engine) EnsureInitialized() {
	if e == nil {
		return
	}
	e.mu.RLock()
	dir := e.explicitDir
	if dir == "" {
		dir = constants.Path.HomeDir()
	}
	already := e.initializedDir != "" && e.initializedDir == dir
	e.mu.RUnlock()

	if already {
		return
	}
	if dir == "" {
		// Even without a homeDir, honor LUXWIG=1 env gate.
		if os.Getenv(EnvEnableKey) == "1" && !e.enabled.Load() {
			e.enabled.Store(true)
			e.notifyStateChange(true)
			e.reconcileWorkers()
		}
		return
	}
	_ = e.InitFromDir(dir)
}

// InitFromDir loads luxwig.json (and cached policy if configured) from dir and
// evaluates the LUXWIG=1 easter-egg environment gate.
func (e *Engine) InitFromDir(dir string) error {
	var (
		cfg    Config
		exists bool
		err    error
	)
	if dir != "" {
		cfg, exists, err = loadConfigFile(filepath.Join(dir, ConfigFileName))
		if err != nil {
			log.Warnln("[LUXWIG] failed to load %s: %v", filepath.Join(dir, ConfigFileName), err)
			cfg = DefaultConfig()
		}
	} else {
		cfg = DefaultConfig()
	}

	// Easter-egg gate: auto-enable when LUXWIG=1 or luxwig.json has enabled=true.
	if os.Getenv(EnvEnableKey) == "1" {
		cfg.Enabled = true
	}

	compiled, compErr := compileDLPRules(cfg.DLPRules)
	if compErr != nil {
		log.Warnln("[LUXWIG] failed to compile DLP rules: %v", compErr)
		compiled = nil
	}

	e.mu.Lock()
	e.explicitDir = dir
	e.initializedDir = dir
	e.cfg = cfg
	e.compiledDLP = compiled
	e.mu.Unlock()

	e.enabled.Store(cfg.Enabled)
	e.locked.Store(cfg.Tamper.Locked)
	e.audit.UpdateConfig(cfg.Audit)

	// Offline resilience: if policy sync is configured and no rules were loaded
	// yet from luxwig.json, hydrate from luxwig_policy_cache.json.
	if cfg.Enabled && cfg.PolicySync.URL != "" && len(cfg.TenantRules) == 0 && len(cfg.DLPRules) == 0 {
		_ = e.loadCachedPolicyFromDisk()
	}
	_ = exists

	e.notifyStateChange(cfg.Enabled)
	e.reconcileWorkers()
	return err
}

// IsEnabled is the ~1ns lock-free zero-allocation fast-path gate checked by MITM hooks.
func (e *Engine) IsEnabled() bool {
	if e == nil {
		return false
	}
	return e.enabled.Load()
}

// IsLocked reports whether the admin-PIN tamper lock is currently engaged.
func (e *Engine) IsLocked() bool {
	if e == nil {
		return false
	}
	return e.locked.Load()
}

// OnStateChange registers a listener invoked whenever LuxWig transitions
// enabled/disabled (used by internal/mitm to attach/detach WSFrameHook).
func (e *Engine) OnStateChange(fn func(enabled bool)) {
	if e == nil || fn == nil {
		return
	}
	e.mu.Lock()
	e.stateListeners = append(e.stateListeners, fn)
	currentlyEnabled := e.enabled.Load()
	e.mu.Unlock()
	if currentlyEnabled {
		fn(true)
	}
}

func (e *Engine) notifyStateChange(enabled bool) {
	e.mu.RLock()
	listeners := append([]func(bool){}, e.stateListeners...)
	e.mu.RUnlock()
	for _, fn := range listeners {
		fn(enabled)
	}
}

// SetHTTPClient overrides the HTTP client used for policy sync and audit shipping (tests).
func (e *Engine) SetHTTPClient(c *http.Client) {
	if e == nil || c == nil {
		return
	}
	e.mu.Lock()
	e.httpClient = c
	e.mu.Unlock()

	e.audit.mu.Lock()
	e.audit.client = c
	e.audit.mu.Unlock()
}

// SetEnabled enables or disables LuxWig and persists luxwig.json.
// When locked, disabling returns ErrLocked.
func (e *Engine) SetEnabled(enabled bool) error {
	val := enabled
	_, err := e.UpdateConfig(ConfigUpdate{Enabled: &val}, "")
	return err
}

// SetLockPIN hashes pin with a random salt (SHA-256) and saves it to luxwig.json.
// If LuxWig is already locked, callers must unlock first (or use SetLockPINWithAuth).
func (e *Engine) SetLockPIN(pin string) error {
	return e.SetLockPINWithAuth(pin, "")
}

// SetLockPINWithAuth sets a new admin PIN; when already locked with a PIN,
// currentPin must verify against the existing PIN.
func (e *Engine) SetLockPINWithAuth(newPin, currentPin string) error {
	if strings.TrimSpace(newPin) == "" {
		return ErrInvalidPIN
	}
	salt, err := generateSaltHex()
	if err != nil {
		return err
	}
	hash := hashPIN(newPin, salt)

	e.mu.Lock()
	if e.cfg.Tamper.Locked {
		if e.cfg.Tamper.PinHash == "" || !verifyPINHash(currentPin, e.cfg.Tamper.PinSalt, e.cfg.Tamper.PinHash) {
			e.mu.Unlock()
			return ErrLocked
		}
	}
	e.cfg.Tamper.PinSalt = salt
	e.cfg.Tamper.PinHash = hash
	cfgSnapshot := cloneConfig(e.cfg)
	cfgPath := e.configPathLocked()
	e.mu.Unlock()

	if cfgPath != "" {
		return saveConfigFile(cfgPath, cfgSnapshot)
	}
	return nil
}

// Lock engages tamper protection so disabling or loosening policies requires
// a valid X-LuxWig-Pin header or Unlock(pin).
func (e *Engine) Lock() error {
	e.mu.Lock()
	e.cfg.Tamper.Locked = true
	e.locked.Store(true)
	cfgSnapshot := cloneConfig(e.cfg)
	cfgPath := e.configPathLocked()
	e.mu.Unlock()

	if cfgPath != "" {
		return saveConfigFile(cfgPath, cfgSnapshot)
	}
	return nil
}

// Unlock verifies pin against the stored salted SHA-256 PIN hash and disengages
// the tamper lock when valid.
func (e *Engine) Unlock(pin string) bool {
	e.mu.Lock()
	if !e.cfg.Tamper.Locked {
		e.mu.Unlock()
		return true
	}
	if !verifyPINHash(pin, e.cfg.Tamper.PinSalt, e.cfg.Tamper.PinHash) {
		e.mu.Unlock()
		return false
	}
	e.cfg.Tamper.Locked = false
	e.locked.Store(false)
	cfgSnapshot := cloneConfig(e.cfg)
	cfgPath := e.configPathLocked()
	e.mu.Unlock()

	if cfgPath != "" {
		_ = saveConfigFile(cfgPath, cfgSnapshot)
	}
	return true
}

// VerifyPIN reports whether pin matches the configured salted SHA-256 PIN hash.
func (e *Engine) VerifyPIN(pin string) bool {
	e.mu.RLock()
	salt := e.cfg.Tamper.PinSalt
	hash := e.cfg.Tamper.PinHash
	e.mu.RUnlock()
	return verifyPINHash(pin, salt, hash)
}

// GetConfig returns a secret-redacted copy of the current configuration.
func (e *Engine) GetConfig() PublicConfig {
	e.mu.RLock()
	cfg := cloneConfig(e.cfg)
	e.mu.RUnlock()

	if cfg.TenantRules == nil {
		cfg.TenantRules = []HeaderRule{}
	}
	if cfg.DLPRules == nil {
		cfg.DLPRules = []DLPRule{}
	}
	auditNorm := normalizeAuditConfig(cfg.Audit)
	return PublicConfig{
		Enabled:     cfg.Enabled,
		Locked:      cfg.Tamper.Locked,
		HasPin:      cfg.Tamper.PinHash != "",
		TenantRules: cfg.TenantRules,
		DLPRules:    cfg.DLPRules,
		PolicySync: PublicPolicySyncConfig{
			URL:              cfg.PolicySync.URL,
			IntervalSec:      cfg.PolicySync.IntervalSec,
			RequireSignature: cfg.PolicySync.RequireSignature,
			HasHMACSecret:    cfg.PolicySync.HMACSecret != "",
		},
		Audit: PublicAuditConfig{
			AuditURL:         auditNorm.AuditURL,
			BatchSize:        auditNorm.BatchSize,
			FlushIntervalSec: auditNorm.FlushIntervalSec,
			RingSize:         auditNorm.RingSize,
			HasBearerToken:   cfg.Audit.BearerToken != "",
			HasHMACSecret:    cfg.Audit.HMACSecret != "",
		},
	}
}

// UpdateConfig validates, enforces tamper lock, applies, and persists a config update.
func (e *Engine) UpdateConfig(update ConfigUpdate, pin string) (StatusSnapshot, error) {
	e.mu.Lock()
	cur := cloneConfig(e.cfg)
	next := cloneConfig(e.cfg)

	if update.Enabled != nil {
		next.Enabled = *update.Enabled
	}
	if update.TenantRules != nil {
		next.TenantRules = append([]HeaderRule(nil), (*update.TenantRules)...)
	}
	if update.DLPRules != nil {
		next.DLPRules = append([]DLPRule(nil), (*update.DLPRules)...)
	}
	if update.PolicySync != nil {
		ps := *update.PolicySync
		if ps.HMACSecret == "" && cur.PolicySync.HMACSecret != "" && ps.URL == cur.PolicySync.URL {
			ps.HMACSecret = cur.PolicySync.HMACSecret
		}
		next.PolicySync = ps
	}
	if update.Audit != nil {
		ac := *update.Audit
		if ac.BearerToken == "" && cur.Audit.BearerToken != "" && ac.AuditURL == cur.Audit.AuditURL {
			ac.BearerToken = cur.Audit.BearerToken
		}
		if ac.HMACSecret == "" && cur.Audit.HMACSecret != "" && ac.AuditURL == cur.Audit.AuditURL {
			ac.HMACSecret = cur.Audit.HMACSecret
		}
		next.Audit = ac
	}

	if err := ValidateConfig(&next); err != nil {
		e.mu.Unlock()
		return StatusSnapshot{}, err
	}

	// Enforce tamper lock when locked and caller did not present valid PIN.
	if cur.Tamper.Locked && !verifyPINHash(pin, cur.Tamper.PinSalt, cur.Tamper.PinHash) {
		if err := CheckTamperViolation(cur, next); err != nil {
			e.mu.Unlock()
			return StatusSnapshot{}, err
		}
	}

	compiled, err := compileDLPRules(next.DLPRules)
	if err != nil {
		e.mu.Unlock()
		return StatusSnapshot{}, err
	}

	wasEnabled := e.cfg.Enabled
	e.cfg = next
	e.compiledDLP = compiled
	e.enabled.Store(next.Enabled)
	e.locked.Store(next.Tamper.Locked)
	cfgPath := e.configPathLocked()
	cfgSnapshot := cloneConfig(next)
	e.mu.Unlock()

	e.audit.UpdateConfig(cfgSnapshot.Audit)
	if cfgPath != "" {
		if err := saveConfigFile(cfgPath, cfgSnapshot); err != nil {
			return StatusSnapshot{}, fmt.Errorf("persist luxwig.json: %w", err)
		}
	}
	if wasEnabled != next.Enabled {
		e.notifyStateChange(next.Enabled)
	}
	e.reconcileWorkers()
	return e.Status(), nil
}

// Status returns a safe runtime summary for GET /luxwig/status.
func (e *Engine) Status() StatusSnapshot {
	e.mu.RLock()
	snap := StatusSnapshot{
		Enabled:         e.enabled.Load(),
		Locked:          e.locked.Load(),
		HasPin:          e.cfg.Tamper.PinHash != "",
		TenantRuleCount: len(e.cfg.TenantRules),
		DLPRuleCount:    len(e.cfg.DLPRules),
		LastPolicySync:  e.lastPolicySync,
		LastPolicyError: e.lastPolicyError,
		AuditBuffered:   e.audit.BufferedCount(),
		AuditSent:       e.audit.SentCount(),
	}
	e.mu.RUnlock()
	return snap
}

// HasActiveRules reports whether LuxWig is enabled and has at least one enabled rule.
func (e *Engine) HasActiveRules() bool {
	if !e.IsEnabled() {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, r := range e.cfg.TenantRules {
		if r.Enabled {
			return true
		}
	}
	for _, r := range e.compiledDLP {
		if r.raw.Enabled {
			return true
		}
	}
	return false
}

// HostMatchMode reports whether host matches an explicit LuxWig rule suffix
// (e.g. "login.microsoftonline.com") and/or a wildcard/global DLP rule.
func (e *Engine) HostMatchMode(host string) (explicit bool, wildcard bool) {
	if !e.IsEnabled() {
		return false, false
	}
	h := normalizeHost(host)
	if h == "" {
		return false, false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	for _, r := range e.cfg.TenantRules {
		if !r.Enabled {
			continue
		}
		for _, s := range r.HostSuffixes {
			norm := normalizeHostSuffix(s)
			if norm == "*" {
				wildcard = true
			} else if matchHostSuffix(h, norm) {
				explicit = true
				return true, wildcard
			}
		}
	}
	for i := range e.compiledDLP {
		r := &e.compiledDLP[i]
		if !r.raw.Enabled {
			continue
		}
		if r.hasExplicit && hostMatchesAnySuffix(h, r.raw.HostSuffixes, false) {
			for _, s := range r.raw.HostSuffixes {
				if normalizeHostSuffix(s) != "*" && matchHostSuffix(h, s) {
					return true, wildcard
				}
			}
		}
		if r.hasWildcard {
			wildcard = true
		}
	}
	return explicit, wildcard
}

// ShouldInspectHost reports whether host matches any enabled LuxWig rule.
func (e *Engine) ShouldInspectHost(host string) bool {
	explicit, wildcard := e.HostMatchMode(host)
	return explicit || wildcard
}

// ApplyTenantHeaders injects matching tenant restriction headers and SafeSearch
// enforcement onto req. Returns nil immediately when LuxWig is disabled.
func (e *Engine) ApplyTenantHeaders(req *http.Request, processPath string) []string {
	if !e.IsEnabled() || req == nil {
		return nil
	}
	e.mu.RLock()
	rules := e.cfg.TenantRules
	e.mu.RUnlock()
	if len(rules) == 0 {
		return nil
	}

	applied := applyTenantRules(rules, req)
	if len(applied) == 0 {
		return nil
	}

	host := requestHost(req)
	reqURL := ""
	if req.URL != nil {
		reqURL = req.URL.String()
	}
	procName, appID := resolveProcIdentity(processPath)
	ids := make([]string, 0, len(applied))
	for _, a := range applied {
		ids = append(ids, a.RuleID)
		detail := ""
		if len(a.Headers) > 0 {
			detail = "headers=" + strings.Join(a.Headers, ",")
		}
		if a.Safe {
			if detail != "" {
				detail += " "
			}
			detail += "safeSearch=true"
		}
		e.RecordAudit(AuditEvent{
			Kind:    "tenant_inject",
			Host:    host,
			URL:     reqURL,
			Process: procName,
			AppId:   appID,
			RuleID:  a.RuleID,
			Action:  "inject",
			Detail:  detail,
		})
	}
	return ids
}

// InspectRequest evaluates DLP rules against an outbound HTTP request.
func (e *Engine) InspectRequest(req *http.Request, processPath string) DLPVerdict {
	if !e.IsEnabled() || req == nil {
		return DLPVerdict{}
	}
	e.mu.RLock()
	rules := e.compiledDLP
	e.mu.RUnlock()
	if len(rules) == 0 {
		return DLPVerdict{}
	}

	verdict, events := inspectHTTPRequest(rules, req)
	if len(events) > 0 {
		host := requestHost(req)
		reqURL := ""
		if req.URL != nil {
			reqURL = req.URL.String()
		}
		procName, appID := resolveProcIdentity(processPath)
		for _, ev := range events {
			e.RecordAudit(AuditEvent{
				Kind:    ev.Kind,
				Host:    host,
				URL:     reqURL,
				Process: procName,
				AppId:   appID,
				RuleID:  ev.RuleID,
				Action:  ev.Action,
				Detail:  ev.Detail,
			})
		}
	}
	return verdict
}

// InspectResponse evaluates DLP rules against an inbound HTTP response.
func (e *Engine) InspectResponse(req *http.Request, resp *http.Response, processPath string) DLPVerdict {
	if !e.IsEnabled() || resp == nil {
		return DLPVerdict{}
	}
	e.mu.RLock()
	rules := e.compiledDLP
	e.mu.RUnlock()
	if len(rules) == 0 {
		return DLPVerdict{}
	}

	verdict, events := inspectHTTPResponse(rules, req, resp)
	if len(events) > 0 {
		host := requestHost(req)
		reqURL := ""
		if req != nil && req.URL != nil {
			reqURL = req.URL.String()
		}
		procName, appID := resolveProcIdentity(processPath)
		for _, ev := range events {
			e.RecordAudit(AuditEvent{
				Kind:    ev.Kind,
				Host:    host,
				URL:     reqURL,
				Process: procName,
				AppId:   appID,
				RuleID:  ev.RuleID,
				Action:  ev.Action,
				Detail:  ev.Detail,
			})
		}
	}
	return verdict
}

// InspectWSFrame evaluates DLP rules against a reassembled RFC 6455 WebSocket text frame.
func (e *Engine) InspectWSFrame(rawURL, host, dir string, payload []byte, processPath string) WSVerdict {
	if !e.IsEnabled() {
		return WSVerdict{}
	}
	e.mu.RLock()
	rules := e.compiledDLP
	e.mu.RUnlock()
	if len(rules) == 0 {
		return WSVerdict{}
	}

	verdict, events := inspectWSPayload(rules, host, dir, payload)
	if len(events) > 0 {
		procName, appID := resolveProcIdentity(processPath)
		for _, ev := range events {
			e.RecordAudit(AuditEvent{
				Kind:    ev.Kind,
				Host:    normalizeHost(host),
				URL:     rawURL,
				Process: procName,
				AppId:   appID,
				RuleID:  ev.RuleID,
				Action:  ev.Action,
				Detail:  ev.Detail,
			})
		}
	}
	return verdict
}

// RecordAudit records a structured audit event into the ring buffer and shipper queue.
func (e *Engine) RecordAudit(ev AuditEvent) {
	if e == nil || e.audit == nil {
		return
	}
	e.audit.Record(ev)
}

// RecentAudit returns up to limit most recent audit events from the ring buffer.
func (e *Engine) RecentAudit(limit int) []AuditEvent {
	if e == nil || e.audit == nil {
		return []AuditEvent{}
	}
	return e.audit.Recent(limit)
}

// FlushAudit synchronously ships pending audit events to AuditURL.
func (e *Engine) FlushAudit(ctx context.Context) (int, error) {
	if e == nil || e.audit == nil {
		return 0, nil
	}
	return e.audit.Flush(ctx)
}

// Close stops background policy sync and audit shipping workers cleanly.
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.stopPolicyWorker()
	if e.audit != nil {
		e.audit.Stop()
	}
}

func (e *Engine) dirLocked() string {
	if e.explicitDir != "" {
		return e.explicitDir
	}
	return constants.Path.HomeDir()
}

func (e *Engine) configPathLocked() string {
	dir := e.dirLocked()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, ConfigFileName)
}

func (e *Engine) policyCachePath() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	dir := e.dirLocked()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, PolicyCacheFileName)
}

func (e *Engine) reconcileWorkers() {
	if !e.IsEnabled() {
		e.stopPolicyWorker()
		e.audit.Stop()
		return
	}

	e.mu.RLock()
	psCfg := e.cfg.PolicySync
	auditURL := strings.TrimSpace(e.cfg.Audit.AuditURL)
	e.mu.RUnlock()

	if auditURL != "" {
		e.audit.Start()
	} else {
		e.audit.Stop()
	}

	e.stopPolicyWorker()
	if strings.TrimSpace(psCfg.URL) != "" && psCfg.IntervalSec > 0 {
		e.startPolicyWorker(time.Duration(psCfg.IntervalSec) * time.Second)
	}
}

func (e *Engine) startPolicyWorker(interval time.Duration) {
	e.workerMu.Lock()
	defer e.workerMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	e.policyCancel = cancel
	e.policyDone = done

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				syncCtx, syncCancel := context.WithTimeout(ctx, 15*time.Second)
				_, _ = e.SyncNow(syncCtx)
				syncCancel()
			}
		}
	}()
}

func (e *Engine) stopPolicyWorker() {
	e.workerMu.Lock()
	cancel := e.policyCancel
	done := e.policyDone
	e.policyCancel = nil
	e.policyDone = nil
	e.workerMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func resolveProcIdentity(processPath string) (procName, appID string) {
	p := strings.TrimSpace(processPath)
	if p == "" {
		return "", ""
	}
	id := process.ResolveAppIdentity(p)
	procName = id.Name
	if procName == "" {
		if idx := strings.LastIndexAny(p, `/\`); idx >= 0 && idx+1 < len(p) {
			procName = p[idx+1:]
		} else {
			procName = p
		}
	}
	return procName, id.AppId
}
