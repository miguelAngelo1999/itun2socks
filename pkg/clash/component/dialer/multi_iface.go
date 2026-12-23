package dialer

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	multiIfaceCacheTTL             = 60 * time.Second
	multiIfaceStagger              = 400 * time.Millisecond
	multiIfacePrimaryRecentStagger = 1200 * time.Millisecond
	multiIfacePrimarySuccessTTL    = 60 * time.Second
)

type cachedIface struct {
	ifaceName string
	expiresAt time.Time
}

var (
	multiIfaceCacheMu   sync.RWMutex
	multiIfaceCache     = make(map[string]cachedIface)
	primarySuccessCache = make(map[string]time.Time)

	dialSingleFn     = dialSingle
	listCandidatesFn = listMultiIfaceCandidates
	nowFn            = time.Now
)

// ClearMultiIfaceCache clears the cached working interface per proxy endpoint.
func ClearMultiIfaceCache() {
	multiIfaceCacheMu.Lock()
	multiIfaceCache = make(map[string]cachedIface)
	primarySuccessCache = make(map[string]time.Time)
	multiIfaceCacheMu.Unlock()
}

func setPrimaryRecentSuccess(key string) {
	multiIfaceCacheMu.Lock()
	primarySuccessCache[key] = nowFn().Add(multiIfacePrimarySuccessTTL)
	multiIfaceCacheMu.Unlock()
}

func evictPrimaryRecentSuccess(key string) {
	multiIfaceCacheMu.Lock()
	delete(primarySuccessCache, key)
	multiIfaceCacheMu.Unlock()
}

func hasPrimaryRecentSuccess(key string) bool {
	multiIfaceCacheMu.RLock()
	expiresAt, ok := primarySuccessCache[key]
	multiIfaceCacheMu.RUnlock()
	if !ok {
		return false
	}
	if nowFn().After(expiresAt) {
		multiIfaceCacheMu.Lock()
		if cur, exists := primarySuccessCache[key]; exists && nowFn().After(cur) {
			delete(primarySuccessCache, key)
		}
		multiIfaceCacheMu.Unlock()
		return false
	}
	return true
}

func effectiveMultiIfaceStagger(key string) time.Duration {
	if hasPrimaryRecentSuccess(key) {
		return multiIfacePrimaryRecentStagger
	}
	return multiIfaceStagger
}

func getCachedMultiIface(key string) string {
	multiIfaceCacheMu.RLock()
	entry, ok := multiIfaceCache[key]
	multiIfaceCacheMu.RUnlock()
	if !ok {
		return ""
	}
	if nowFn().After(entry.expiresAt) {
		multiIfaceCacheMu.Lock()
		if cur, exists := multiIfaceCache[key]; exists && nowFn().After(cur.expiresAt) {
			delete(multiIfaceCache, key)
		}
		multiIfaceCacheMu.Unlock()
		return ""
	}
	return entry.ifaceName
}

func setCachedMultiIface(key, ifaceName string) {
	if ifaceName == "" {
		return
	}
	multiIfaceCacheMu.Lock()
	multiIfaceCache[key] = cachedIface{
		ifaceName: ifaceName,
		expiresAt: nowFn().Add(multiIfaceCacheTTL),
	}
	multiIfaceCacheMu.Unlock()
}

func evictCachedMultiIface(key, ifaceName string) {
	multiIfaceCacheMu.Lock()
	if cur, exists := multiIfaceCache[key]; exists && cur.ifaceName == ifaceName {
		delete(multiIfaceCache, key)
	}
	multiIfaceCacheMu.Unlock()
}

func isExcludedMultiIfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	if strings.Contains(lower, "luxtun") || strings.Contains(lower, "wintun") {
		return true
	}
	for _, prefix := range []string{"lo", "bridge", "awdl", "llw", "anpi", "ap", "vmnet", "veth", "docker"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isExcludedMultiIfaceIP(ip net.IP, wantV6 bool) bool {
	if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	ip4 := ip.To4()
	if wantV6 {
		if ip4 != nil {
			return true
		}
		return false
	}
	if ip4 == nil {
		return true
	}
	// Exclude Lux's own TUN / Fake-IP ranges.
	if ip4[0] == 10 && ip4[1] == 255 {
		return true
	}
	if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
		return true
	}
	return false
}

func listMultiIfaceCandidates(network string) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	wantV6 := strings.HasSuffix(network, "6")
	var candidates []string
	for _, nif := range ifaces {
		if (nif.Flags&net.FlagUp) == 0 || (nif.Flags&net.FlagLoopback) != 0 {
			continue
		}
		if isExcludedMultiIfaceName(nif.Name) {
			continue
		}
		addrs, err := nif.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if !isExcludedMultiIfaceIP(ipn.IP, wantV6) {
				candidates = append(candidates, nif.Name)
				break
			}
		}
	}
	return candidates
}

type multiIfaceAttempt struct {
	ifaceName string
	conn      net.Conn
	err       error
}

// dialContextMultiIface races an unbound dial (kernel primary route) against
// interface-bound dials across active NICs/VPNs after a short Happy-Eyeballs
// stagger so proxies only reachable via a secondary interface (e.g. Wi-Fi LAN
// while Ethernet owns the primary default route) still succeed seamlessly.
func dialContextMultiIface(ctx context.Context, network string, destination net.IP, port string, opt *option) (net.Conn, error) {
	dialFn := dialSingleFn
	listFn := listCandidatesFn
	key := net.JoinHostPort(destination.String(), port)

	// Fast path: reuse last known working interface for this endpoint.
	if cached := getCachedMultiIface(key); cached != "" {
		cachedOpt := *opt
		cachedOpt.interfaceName = cached
		cachedOpt.multiIfaceFallback = false
		if conn, err := dialFn(ctx, network, destination, port, &cachedOpt); err == nil {
			setCachedMultiIface(key, cached)
			return conn, nil
		}
		evictCachedMultiIface(key, cached)
	}

	candidates := listFn(network)
	if len(candidates) <= 1 {
		return dialFn(ctx, network, destination, port, opt)
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	// Primary attempt: unbound kernel default route.
	primaryCh := make(chan multiIfaceAttempt, 1)
	go func() {
		primaryOpt := *opt
		primaryOpt.interfaceName = ""
		primaryOpt.multiIfaceFallback = false
		c, err := dialFn(raceCtx, network, destination, port, &primaryOpt)
		primaryCh <- multiIfaceAttempt{ifaceName: "", conn: c, err: err}
	}()

	var primaryErr error
	timer := time.NewTimer(effectiveMultiIfaceStagger(key))
	select {
	case res := <-primaryCh:
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if res.err == nil && res.conn != nil {
			setPrimaryRecentSuccess(key)
			return res.conn, nil
		}
		evictPrimaryRecentSuccess(key)
		primaryErr = res.err
	case <-timer.C:
		// Stagger elapsed and primary hasn't connected yet; launch alternates while
		// still letting primary keep racing in the background.
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		return nil, ctx.Err()
	}

	// Launch parallel interface-bound candidates + collect any in-flight primary result.
	var totalWorkers int
	for _, name := range candidates {
		if name != "" {
			totalWorkers++
		}
	}
	if primaryErr == nil {
		totalWorkers++
	}

	results := make(chan multiIfaceAttempt, totalWorkers)
	var wg sync.WaitGroup

	if primaryErr == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := <-primaryCh
			results <- res
		}()
	}

	for _, name := range candidates {
		if name == "" {
			continue
		}
		ifaceName := name
		wg.Add(1)
		go func() {
			defer wg.Done()
			candOpt := *opt
			candOpt.interfaceName = ifaceName
			candOpt.multiIfaceFallback = false
			c, err := dialFn(raceCtx, network, destination, port, &candOpt)
			results <- multiIfaceAttempt{ifaceName: ifaceName, conn: c, err: err}
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	var lastErr = primaryErr
	for res := range results {
		if res.err == nil && res.conn != nil {
			raceCancel()
			if res.ifaceName != "" {
				setCachedMultiIface(key, res.ifaceName)
			} else {
				setPrimaryRecentSuccess(key)
			}
			// Drain and close any extra concurrent connections so no FDs leak.
			go func() {
				for extra := range results {
					if extra.conn != nil {
						_ = extra.conn.Close()
					}
				}
			}()
			return res.conn, nil
		}
		if res.err != nil {
			if res.ifaceName == "" {
				evictPrimaryRecentSuccess(key)
			}
			lastErr = res.err
		}
	}

	if primaryErr != nil {
		return nil, primaryErr
	}
	return nil, lastErr
}
