package blackbox

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/pkg/clash/component/dialer"
	"github.com/igoogolx/itun2socks/pkg/log"
)

var (
	healthMu   sync.Mutex
	healthStop chan struct{}
	wasHealthy = true
)

// ProxyTargetResolver returns the currently active upstream proxy address
// (host:port) and whether it uses SOCKS5 (where HTTP CONNECT is not applicable).
// Returning an empty addr means direct internet mode.
type ProxyTargetResolver func() (proxyAddr string, isSocks bool)

// StartHealthCheck probes connectivity every interval using a fixed proxyAddr.
func StartHealthCheck(interval time.Duration, proxyAddr string) {
	StartHealthCheckDynamic(interval, func() (string, bool) {
		return proxyAddr, false
	})
}

// StartHealthCheckDynamic probes connectivity every interval, resolving the
// active upstream proxy dynamically so switching proxies or using a PAC-only
// proxy probes the real upstream instead of blindly dialing 8.8.8.8:53 direct.
func StartHealthCheckDynamic(interval time.Duration, resolve ProxyTargetResolver) {
	healthMu.Lock()
	defer healthMu.Unlock()
	if healthStop != nil {
		close(healthStop)
	}
	healthStop = make(chan struct{})
	stop := healthStop
	wasHealthy = true

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		consecutiveFails := 0

		for {
			select {
			case <-ticker.C:
				proxyAddr, isSocks := "", false
				if resolve != nil {
					proxyAddr, isSocks = resolve()
				}
				ok := probeConnectivity(proxyAddr, isSocks)
				if ok {
					if consecutiveFails >= 2 {
						ConnectivityRestored()
						log.Infoln("[healthcheck] connectivity restored")
					}
					consecutiveFails = 0
					wasHealthy = true
				} else {
					consecutiveFails++
					if consecutiveFails == 2 && wasHealthy {
						target := proxyAddr
						if target == "" {
							target = "direct"
						}
						ConnectivityLost("health probe failed 2x consecutively via " + target)
						wasHealthy = false
					}
				}
			case <-stop:
				return
			}
		}
	}()
}

// StopHealthCheck stops the background probe.
func StopHealthCheck() {
	healthMu.Lock()
	defer healthMu.Unlock()
	if healthStop != nil {
		close(healthStop)
		healthStop = nil
	}
}

// probeConnectivity tries to reach the active proxy (or direct internet if none).
func probeConnectivity(proxyAddr string, isSocks bool) bool {
	if proxyAddr == "" {
		// Direct mode — check TCP connectivity via the physical default interface
		// (avoiding looping through TUN or relying solely on port 53).
		opts := []dialer.Option{dialer.WithInterface(""), dialer.WithMultiIfaceFallback(true)}
		if defIface := dialer.DefaultInterface.Load(); defIface != "" {
			opts = []dialer.Option{dialer.WithInterface(defIface)}
		}
		for _, target := range []string{"1.1.1.1:443", "8.8.8.8:53"} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			conn, err := dialer.DialContext(ctx, "tcp", target, opts...)
			cancel()
			if err == nil {
				_ = conn.Close()
				return true
			}
		}
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr, dialer.WithInterface(""), dialer.WithMultiIfaceFallback(true))
	cancel()
	if err != nil {
		return false
	}
	defer conn.Close()

	if isSocks {
		return true
	}

	// Send a minimal HTTP CONNECT to verify the proxy responds cleanly.
	req := "CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\n\r\n"
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		return false
	}

	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		return false
	}

	// 200 = tunnel established, 407/403/405 = proxy is alive and answering
	// (this probe intentionally sends no Proxy-Authorization header, so 407
	// must not invalidate saved creds).
	response := string(buf[:n])
	if len(response) >= 12 {
		code := response[9:12]
		if code == "200" || code == "407" || code == "403" || code == "405" {
			return true
		}
	}
	return false
}

// IsHealthy returns current connectivity state.
func IsHealthy() bool {
	return wasHealthy
}

// unused but satisfies the import
var _ = http.StatusOK
