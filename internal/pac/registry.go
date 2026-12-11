package pac

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/pkg/log"
)

// NormalizePACURL trims whitespace and ensures a scheme (defaulting to http://)
// when a user enters a bare host/path like "wpad/wpad.dat" or "10.60.0.1/proxy.pac".
func NormalizePACURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return s
}

// Registry holds a compiled PAC per proxy. Each proxy can declare its own PAC URL,
// and routing consults it after a rule has chosen that proxy but before dialing.
//
// The registry is safe for concurrent use. Hot-path reads (Eval) take an RLock;
// refreshes and updates do not hold locks during network fetches.
type Registry struct {
	mu      sync.RWMutex
	entries map[string]*entry // keyed by proxy id

	fetchProxy  string
	refreshStop chan struct{}
	refreshMu   sync.Mutex
}

type entry struct {
	proxyId   string
	pacUrl    string
	pacOnly   bool         // true when this proxy has no fixed server (PAC supplies the upstream)
	compiled  *CompiledPAC // nil means fetch/compile failed; traffic goes through the proxy
	lastRetry time.Time
	retrying  bool
}

const (
	retryCompileCooldown = 5 * time.Second
	registryFetchTimeout = 4 * time.Second
)

// DefaultRegistry is the process-wide PAC registry, populated on manager start.
var DefaultRegistry = NewRegistry()

func NewRegistry() *Registry {
	return &Registry{
		entries: make(map[string]*entry),
	}
}

// Update synchronises the registry with the current proxy list. Proxies without
// a pacUrl are removed (no PAC = all traffic goes through the proxy). New or
// changed URLs are fetched and compiled concurrently without holding the lock.
func (r *Registry) Update(proxies []map[string]any, fetchProxy string) {
	r.updateInternal(proxies, "", fetchProxy, true)
}

// UpdateWithPriority synchronises the registry with the current proxy list.
// When selectedProxyId is non-empty, only that proxy's PAC fetch is awaited
// synchronously (bounded by registryFetchTimeout) so unreachable PAC URLs on
// inactive/other-office proxies can never stall manager startup. Non-selected
// proxies finish compiling concurrently in the background.
func (r *Registry) UpdateWithPriority(proxies []map[string]any, selectedProxyId, fetchProxy string) {
	r.updateInternal(proxies, selectedProxyId, fetchProxy, false)
}

func (r *Registry) updateInternal(proxies []map[string]any, selectedProxyId, fetchProxy string, waitAll bool) {
	type toFetch struct {
		id      string
		pacUrl  string
		pacOnly bool
	}

	var needed []toFetch
	seen := make(map[string]bool, len(proxies))

	r.mu.Lock()
	r.fetchProxy = fetchProxy
	for _, p := range proxies {
		id, _ := p["id"].(string)
		pacUrlRaw, _ := p["pacUrl"].(string)
		pacUrl := NormalizePACURL(pacUrlRaw)
		server, _ := p["server"].(string)
		pacOnly := strings.TrimSpace(server) == ""
		if id == "" || pacUrl == "" {
			continue
		}
		seen[id] = true

		existing := r.entries[id]
		if existing != nil && existing.pacUrl == pacUrl && existing.compiled != nil {
			// URL unchanged and already compiled — keep compiled PAC, but update pacOnly in case server changed
			existing.pacOnly = pacOnly
			continue
		}

		// Register entry immediately so GetPacHosts() and retry loops see it
		// even while the async fetch is still running.
		if existing == nil || existing.pacUrl != pacUrl {
			r.entries[id] = &entry{
				proxyId: id,
				pacUrl:  pacUrl,
				pacOnly: pacOnly,
			}
		} else {
			existing.pacOnly = pacOnly
		}

		needed = append(needed, toFetch{id: id, pacUrl: pacUrl, pacOnly: pacOnly})
	}

	// Remove entries for proxies that no longer carry a PAC URL
	for id := range r.entries {
		if !seen[id] {
			delete(r.entries, id)
		}
	}
	r.mu.Unlock()

	if len(needed) == 0 {
		return
	}

	var waitWG sync.WaitGroup
	for _, item := range needed {
		item := item
		shouldWait := waitAll || (selectedProxyId != "" && item.id == selectedProxyId)
		if shouldWait {
			waitWG.Add(1)
		}
		go func() {
			if shouldWait {
				defer waitWG.Done()
			}
			compiled := fetchAndCompileWithTimeout(item.pacUrl, fetchProxy, registryFetchTimeout)
			r.mu.Lock()
			if cur, ok := r.entries[item.id]; ok && cur.pacUrl == item.pacUrl {
				if compiled != nil {
					cur.compiled = compiled
					log.Infoln("[pac-registry] compiled PAC for proxy %s from %s", item.id, item.pacUrl)
				} else if cur.compiled == nil {
					log.Warnln("[pac-registry] failed to compile PAC for proxy %s from %s", item.id, item.pacUrl)
				}
			}
			r.mu.Unlock()
		}()
	}
	waitWG.Wait()
}

// GetPacHosts returns unique hostnames of all registered PAC URLs.
func (r *Registry) GetRawScript(proxyId string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e := r.entries[proxyId]
	if e != nil && e.compiled != nil {
		return e.compiled.RawJS()
	}
	return ""
}

func (r *Registry) GetPacHosts() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	seen := make(map[string]bool)
	var hosts []string
	for _, e := range r.entries {
		if e.pacUrl == "" {
			continue
		}
		u, err := url.Parse(e.pacUrl)
		if err != nil {
			continue
		}
		h := u.Hostname()
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// GetUpstreamHosts returns unique hostnames of all upstreams declared across all compiled PACs.
func (r *Registry) GetUpstreamHosts() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	seen := make(map[string]bool)
	var hosts []string
	for _, e := range r.entries {
		if e.compiled == nil {
			continue
		}
		for _, h := range e.compiled.ExtractUpstreamHosts() {
			if h != "" && !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	return hosts
}

// Eval evaluates the PAC for proxy [proxyId] against the given URL and host.
// Returns:
//   - ("DIRECT", true)  if the PAC says DIRECT
//   - ("PROXY", true)   if the PAC says anything else (go through the proxy)
//   - ("", false)       if this proxy has no PAC (go through the proxy)
func (r *Registry) Eval(proxyId, url, host string) (result string, hasPAC bool) {
	r.mu.RLock()
	e := r.entries[proxyId]
	r.mu.RUnlock()

	if e == nil || e.compiled == nil {
		return "", false
	}

	raw := e.compiled.Eval(url, host)
	if IsDirectResult(raw) {
		return "DIRECT", true
	}
	return "PROXY", true
}

// EvalDirective evaluates the PAC for proxy [proxyId] against the given URL and
// host and returns the RAW directive without collapsing it to DIRECT/PROXY.
func (r *Registry) EvalDirective(proxyId, url, host string) (directive string, hasPAC bool, timedOut bool) {
	r.mu.RLock()
	e := r.entries[proxyId]
	r.mu.RUnlock()

	if e == nil || e.compiled == nil {
		return "", false, false
	}

	res, to := e.compiled.EvalRaw(url, host)
	if to {
		return "", true, true
	}
	return res, true, false
}

// IsPacOnly reports whether proxy [proxyId] is a PAC-only proxy (no fixed server).
func (r *Registry) IsPacOnly(proxyId string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e := r.entries[proxyId]
	return e != nil && e.pacOnly
}

// Upstreams returns all non-DIRECT proxy directives declared by the compiled PAC
// for proxy [proxyId] (used when an explicit user PROXY rule overrides a PAC
// DIRECT verdict on a PAC-only proxy).
func (r *Registry) Upstreams(proxyId string) []Directive {
	r.mu.RLock()
	e := r.entries[proxyId]
	r.mu.RUnlock()
	if e == nil || e.compiled == nil {
		return nil
	}
	return e.compiled.ExtractUpstreams()
}

// FormatEvalURL builds the FindProxyForURL(url, host) url argument cleanly for
// hostnames, IPv4 literals, and IPv6 literals. Standard HTTP/HTTPS ports (:80 /
// :443) are omitted to match browser PAC behavior; non-standard ports (e.g.
// 3389, 8080, 9876) are preserved.
func FormatEvalURL(host, port string, isTLS bool) string {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	scheme := "http"
	if isTLS {
		scheme = "https"
	}
	hostPart := host
	if strings.Contains(hostPart, ":") && !strings.HasPrefix(hostPart, "[") {
		hostPart = "[" + hostPart + "]"
	}
	omitPort := port == "" || (!isTLS && port == "80") || (isTLS && port == "443")
	if omitPort {
		return fmt.Sprintf("%s://%s/", scheme, hostPart)
	}
	return fmt.Sprintf("%s://%s:%s/", scheme, hostPart, port)
}

// ShouldDirect is the convenience check for the routing hook.
// Accepts hostnames or bare IP literals (e.g. raw TCP destinations in TUN mode).
func (r *Registry) ShouldDirect(proxyId, host string, port string, isTLS bool) bool {
	if proxyId == "" {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}

	evalURL := FormatEvalURL(host, port, isTLS)
	result, hasPAC := r.Eval(proxyId, evalURL, host)
	if !hasPAC && r.RetryCompile(proxyId) {
		result, hasPAC = r.Eval(proxyId, evalURL, host)
	}
	return hasPAC && result == "DIRECT"
}

// EnsureCompiled makes sure proxyId is registered with pacUrl and has a
// compiled PAC ready for immediate evaluation (e.g. right after addProxy,
// updateProxy, selectProxy, or before getProxyDelay). If already compiled for
// the same URL, this is an O(1) lock-protected fast path with no network I/O.
// If pacUrl is empty, any stale entry for proxyId is removed and false is returned.
func (r *Registry) EnsureCompiled(proxyId, pacUrl string, pacOnly bool) bool {
	return r.EnsureCompiledWithTimeout(proxyId, pacUrl, pacOnly, registryFetchTimeout)
}

// EnsureCompiledWithTimeout behaves like EnsureCompiled with a custom upper-bound
// fetch timeout, deduplicating concurrent fetches for the same proxyId.
func (r *Registry) EnsureCompiledWithTimeout(proxyId, pacUrl string, pacOnly bool, timeout time.Duration) bool {
	if proxyId == "" {
		return false
	}
	pacUrl = NormalizePACURL(pacUrl)
	if pacUrl == "" {
		r.Remove(proxyId)
		return false
	}

	r.mu.Lock()
	existing := r.entries[proxyId]
	if existing != nil && existing.pacUrl == pacUrl && existing.compiled != nil {
		existing.pacOnly = pacOnly
		r.mu.Unlock()
		return true
	}
	if existing != nil && existing.pacUrl == pacUrl && existing.retrying {
		existing.pacOnly = pacOnly
		r.mu.Unlock()
		return false
	}
	if existing == nil || existing.pacUrl != pacUrl {
		existing = &entry{
			proxyId: proxyId,
			pacUrl:  pacUrl,
			pacOnly: pacOnly,
		}
		r.entries[proxyId] = existing
	} else {
		existing.pacOnly = pacOnly
	}
	existing.retrying = true
	existing.lastRetry = time.Now()
	fetchProxy := r.fetchProxy
	r.mu.Unlock()

	compiled := fetchAndCompileWithTimeout(pacUrl, fetchProxy, timeout)

	r.mu.Lock()
	defer r.mu.Unlock()
	if cur := r.entries[proxyId]; cur != nil && cur.pacUrl == pacUrl {
		cur.retrying = false
		if compiled != nil {
			cur.compiled = compiled
			log.Infoln("[pac-registry] compiled PAC on demand for proxy %s from %s", proxyId, pacUrl)
			return true
		}
		return cur.compiled != nil
	}
	return false
}

// Remove deletes any PAC registry entry for proxyId.
func (r *Registry) Remove(proxyId string) {
	if proxyId == "" {
		return
	}
	r.mu.Lock()
	delete(r.entries, proxyId)
	r.mu.Unlock()
}

// RetryCompile performs a rate-limited on-demand fetch and compile for proxyId
// when its PAC is not yet compiled. Returns true if a compiled PAC is available.
func (r *Registry) RetryCompile(proxyId string) bool {
	if proxyId == "" {
		return false
	}

	r.mu.Lock()
	e := r.entries[proxyId]
	if e == nil || e.pacUrl == "" {
		r.mu.Unlock()
		return false
	}
	if e.compiled != nil {
		r.mu.Unlock()
		return true
	}
	if e.retrying || (!e.lastRetry.IsZero() && time.Since(e.lastRetry) < retryCompileCooldown) {
		r.mu.Unlock()
		return false
	}
	e.retrying = true
	e.lastRetry = time.Now()
	pacUrl := e.pacUrl
	fetchProxy := r.fetchProxy
	r.mu.Unlock()

	compiled := fetchAndCompile(pacUrl, fetchProxy)

	r.mu.Lock()
	defer r.mu.Unlock()
	if cur := r.entries[proxyId]; cur != nil && cur.pacUrl == pacUrl {
		cur.retrying = false
		if compiled != nil {
			cur.compiled = compiled
			log.Infoln("[pac-registry] compiled PAC on demand for proxy %s from %s", proxyId, pacUrl)
			return true
		}
		return cur.compiled != nil
	}
	return false
}

// StartRefreshLoop re-fetches and re-compiles all registered PACs every interval,
// and retries any uncompiled PAC entries every 10 seconds.
func (r *Registry) StartRefreshLoop(interval time.Duration, fetchProxy string) {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	r.mu.Lock()
	r.fetchProxy = fetchProxy
	r.mu.Unlock()

	if r.refreshStop != nil {
		close(r.refreshStop)
	}
	r.refreshStop = make(chan struct{})
	stop := r.refreshStop

	go func() {
		ticker := time.NewTicker(interval)
		retryTicker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		defer retryTicker.Stop()
		for {
			select {
			case <-ticker.C:
				r.refresh(fetchProxy)
			case <-retryTicker.C:
				if r.hasUncompiled() {
					r.refreshEntries(fetchProxy, true)
				}
			case <-stop:
				return
			}
		}
	}()
}

// StopRefreshLoop stops the background refresh.
func (r *Registry) StopRefreshLoop() {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	if r.refreshStop != nil {
		close(r.refreshStop)
		r.refreshStop = nil
	}
}

// Clear drops all entries (on disconnect).
func (r *Registry) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = make(map[string]*entry)
}

func (r *Registry) hasUncompiled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.entries {
		if e.compiled == nil && e.pacUrl != "" {
			return true
		}
	}
	return false
}

func (r *Registry) refresh(fetchProxy string) {
	r.refreshEntries(fetchProxy, false)
}

func (r *Registry) refreshEntries(fetchProxy string, onlyUncompiled bool) {
	type refreshTarget struct {
		id      string
		pacUrl  string
		pacOnly bool
	}

	r.mu.RLock()
	targets := make([]refreshTarget, 0, len(r.entries))
	for id, e := range r.entries {
		if onlyUncompiled && e.compiled != nil {
			continue
		}
		targets = append(targets, refreshTarget{id: id, pacUrl: e.pacUrl, pacOnly: e.pacOnly})
	}
	r.mu.RUnlock()

	if len(targets) == 0 {
		return
	}

	type refreshResult struct {
		id       string
		pacUrl   string
		pacOnly  bool
		compiled *CompiledPAC
	}
	var results []refreshResult
	for _, t := range targets {
		compiled := fetchAndCompile(t.pacUrl, fetchProxy)
		if compiled != nil {
			results = append(results, refreshResult{
				id:       t.id,
				pacUrl:   t.pacUrl,
				pacOnly:  t.pacOnly,
				compiled: compiled,
			})
		}
	}

	r.mu.Lock()
	for _, res := range results {
		if cur, ok := r.entries[res.id]; ok && cur.pacUrl == res.pacUrl {
			wasNil := cur.compiled == nil
			r.entries[res.id] = &entry{
				proxyId:  res.id,
				pacUrl:   res.pacUrl,
				pacOnly:  res.pacOnly,
				compiled: res.compiled,
			}
			if wasNil {
				log.Infoln("[pac-registry] compiled PAC on retry for proxy %s from %s", res.id, res.pacUrl)
			}
		}
	}
	r.mu.Unlock()
}

// fetchAndCompile downloads and compiles a PAC script. Returns nil on failure.
func fetchAndCompile(pacURL, fetchProxy string) *CompiledPAC {
	return fetchAndCompileWithTimeout(pacURL, fetchProxy, registryFetchTimeout)
}

func fetchAndCompileWithTimeout(pacURL, fetchProxy string, timeout time.Duration) *CompiledPAC {
	js, err := FetchWithTimeout(pacURL, timeout)
	if err != nil {
		log.Debugln("[pac-registry] fetch %s failed: %v", pacURL, err)
		return nil
	}
	compiled, err := Compile(js)
	if err != nil {
		log.Debugln("[pac-registry] compile %s failed: %v", pacURL, err)
		return nil
	}
	return compiled
}

// FetchViaProxy downloads a PAC script using a specific proxy (or DIRECT if empty).
func FetchViaProxy(pacURL, proxy string) (string, error) {
	return Fetch(pacURL)
}
