package outbound

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/pkg/clash/component/process"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
)

var (
	appIdentityMu      sync.RWMutex
	appIdentityEnabled = true // ON by default (sent ONLY on HTTP CONNECT, never to origins)
	appIdentitySecret  string

	cachedDeviceOnce sync.Once
	cachedDeviceName string
)

// SetAppIdentityConfig updates the global defaults for X-Lux-App* CONNECT headers.
func SetAppIdentityConfig(enabled bool, secret string) {
	appIdentityMu.Lock()
	appIdentityEnabled = enabled
	appIdentitySecret = strings.TrimSpace(secret)
	appIdentityMu.Unlock()
}

// IsAppIdentityEnabled reports whether global X-Lux-App* CONNECT headers are enabled.
func IsAppIdentityEnabled() bool {
	appIdentityMu.RLock()
	defer appIdentityMu.RUnlock()
	return appIdentityEnabled
}

func getAppIdentityConfig() (enabled bool, secret string) {
	appIdentityMu.RLock()
	defer appIdentityMu.RUnlock()
	return appIdentityEnabled, appIdentitySecret
}

func localDeviceName() string {
	cachedDeviceOnce.Do(func() {
		if h, err := os.Hostname(); err == nil {
			cachedDeviceName = sanitizeHeaderToken(h, 64)
		}
	})
	return cachedDeviceName
}

// sanitizeHeaderToken removes CR/LF and control characters so header injection
// is impossible even from odd executable paths or hostnames.
func sanitizeHeaderToken(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
			if maxLen > 0 && b.Len() >= maxLen {
				break
			}
		}
	}
	return strings.TrimSpace(b.String())
}

// applyAppIdentityHeaders attaches hop-by-hop X-Lux-App* headers to an upstream
// HTTP CONNECT request so upstream proxies (Squid, OpenSWG, corporate gateways)
// can apply per-app policy and logging. Because these headers are ONLY ever
// placed on CONNECT (never on origin HTTP requests), origin servers never see them.
func applyAppIdentityHeaders(
	hdr http.Header,
	metadata *C.Metadata,
	targetAddr string,
	perProxyOverride *bool,
	perProxySecret string,
) {
	if hdr == nil {
		return
	}
	enabled, secret := getAppIdentityConfig()
	if perProxyOverride != nil {
		enabled = *perProxyOverride
	}
	if !enabled {
		return
	}
	if strings.TrimSpace(perProxySecret) != "" {
		secret = strings.TrimSpace(perProxySecret)
	}

	var id process.AppIdentity
	if metadata != nil && strings.TrimSpace(metadata.ProcessPath) != "" {
		id = process.ResolveAppIdentity(metadata.ProcessPath)
	}

	appName := sanitizeHeaderToken(id.Name, 128)
	appId := sanitizeHeaderToken(id.AppId, 128)
	appSigner := sanitizeHeaderToken(id.Signer, 128)
	device := localDeviceName()

	if appName != "" {
		hdr.Set("X-Lux-App", appName)
	}
	if appId != "" {
		hdr.Set("X-Lux-App-Id", appId)
	}
	if appSigner != "" {
		hdr.Set("X-Lux-App-Signer", appSigner)
	}
	if device != "" {
		hdr.Set("X-Lux-Device", device)
	}

	if secret != "" && (appName != "" || appId != "" || device != "") {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "|" + appName + "|" + appId + "|" + appSigner + "|" + device + "|" + targetAddr))
		hdr.Set("X-Lux-App-Ts", ts)
		hdr.Set("X-Lux-App-Sig", hex.EncodeToString(mac.Sum(nil)))
	}
}
