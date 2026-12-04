package outbound

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/pkg/clash/component/process"
	C "github.com/igoogolx/itun2socks/pkg/clash/constant"
)

const (
	deviceIdentityEnvVar      = "LUX_DEVICE_IDENTITY_FILE"
	defaultUnixIdentityFile   = "/etc/lux/device-identity.json"
	defaultWinIdentityFile    = `C:\ProgramData\Lux\device-identity.json`
	luxTokenVersion           = "v1"
	luxTokenNonceSize         = 12
	deviceIdentityKeyLenBytes = 32
)

var (
	appIdentityMu      sync.RWMutex
	appIdentityEnabled = true // ON by default (sent ONLY on HTTP CONNECT, never to origins)
	appIdentitySecret  string

	cachedDeviceOnce sync.Once
	cachedDeviceName string

	// Clock and reload interval hooks (overridable in unit tests).
	deviceIdentityNow            = time.Now
	deviceIdentityReloadInterval = 30 * time.Second
)

// deviceIdentityFileJSON is the on-disk schema for /etc/lux/device-identity.json
// (and C:\ProgramData\Lux\device-identity.json on Windows).
type deviceIdentityFileJSON struct {
	KeyVer    string `json:"key_ver"`
	DeviceID  string `json:"device_id"`
	DeviceKey string `json:"device_key"`
}

// loadedDeviceIdentity holds a validated key + prebuilt AES-256-GCM AEAD and AAD.
type loadedDeviceIdentity struct {
	keyVer   string
	deviceID string
	aead     cipher.AEAD
	aad      []byte
}

// luxTokenPayload is the exact compact JSON plaintext encrypted inside X-Lux-Token v1.
type luxTokenPayload struct {
	Ts     int64  `json:"ts"`
	App    string `json:"app,omitempty"`
	AppID  string `json:"app_id,omitempty"`
	Signer string `json:"signer,omitempty"`
	Device string `json:"device"`
	Target string `json:"target"`
	User   string `json:"user,omitempty"`
}

type deviceIdentityLoader struct {
	mu             sync.RWMutex
	override       *loadedDeviceIdentity
	configFilePath string
	loadedPath     string
	lastCheck      time.Time
	lastModTime    time.Time
	lastSize       int64
	cached         *loadedDeviceIdentity
}

var globalDeviceIdentity = &deviceIdentityLoader{lastSize: -1}

// SetAppIdentityConfig updates the global defaults for X-Lux-App* / X-Lux-Token CONNECT headers.
func SetAppIdentityConfig(enabled bool, secret string) {
	appIdentityMu.Lock()
	appIdentityEnabled = enabled
	appIdentitySecret = strings.TrimSpace(secret)
	appIdentityMu.Unlock()
}

// IsAppIdentityEnabled reports whether global app identity CONNECT headers are enabled.
func IsAppIdentityEnabled() bool {
	appIdentityMu.RLock()
	defer appIdentityMu.RUnlock()
	return appIdentityEnabled
}

// HasDeviceIdentityKey reports whether a valid per-device AES-256-GCM key file
// (or test override) is currently loaded so upstream CONNECT headers use
// encrypted X-Lux-Token v1 instead of cleartext X-Lux-App* headers.
func HasDeviceIdentityKey() bool {
	return globalDeviceIdentity.get() != nil
}

func getAppIdentityConfig() (enabled bool, secret string) {
	appIdentityMu.RLock()
	defer appIdentityMu.RUnlock()
	return appIdentityEnabled, appIdentitySecret
}

// SetDeviceIdentityFile configures an optional path to the per-device identity JSON file.
// The LUX_DEVICE_IDENTITY_FILE environment variable takes precedence if set.
func SetDeviceIdentityFile(path string) {
	p := strings.TrimSpace(path)
	globalDeviceIdentity.mu.Lock()
	if globalDeviceIdentity.configFilePath != p {
		globalDeviceIdentity.configFilePath = p
		globalDeviceIdentity.lastCheck = time.Time{}
	}
	globalDeviceIdentity.mu.Unlock()
}

// SetDeviceIdentityKey installs an in-memory per-device AES-256-GCM key override
// (intended primarily for unit tests). Passing empty keyVer, deviceID, and key
// clears the override and resets the file loader cache.
func SetDeviceIdentityKey(keyVer, deviceID string, key []byte) error {
	if keyVer == "" && deviceID == "" && len(key) == 0 {
		globalDeviceIdentity.mu.Lock()
		globalDeviceIdentity.override = nil
		globalDeviceIdentity.loadedPath = ""
		globalDeviceIdentity.lastCheck = time.Time{}
		globalDeviceIdentity.lastModTime = time.Time{}
		globalDeviceIdentity.lastSize = -1
		globalDeviceIdentity.cached = nil
		globalDeviceIdentity.mu.Unlock()
		return nil
	}

	loaded, err := buildLoadedDeviceIdentity(keyVer, deviceID, key)
	if err != nil {
		return err
	}

	globalDeviceIdentity.mu.Lock()
	globalDeviceIdentity.override = loaded
	globalDeviceIdentity.mu.Unlock()
	return nil
}

func defaultDeviceIdentityPath() string {
	if runtime.GOOS == "windows" {
		return defaultWinIdentityFile
	}
	return defaultUnixIdentityFile
}

func (l *deviceIdentityLoader) resolvePathLocked() string {
	if envPath := strings.TrimSpace(os.Getenv(deviceIdentityEnvVar)); envPath != "" {
		return envPath
	}
	if l.configFilePath != "" {
		return l.configFilePath
	}
	return defaultDeviceIdentityPath()
}

// get returns the currently active device identity (either the explicit in-memory
// override or a hot-reloaded on-disk key file), or nil if no valid key is available.
func (l *deviceIdentityLoader) get() *loadedDeviceIdentity {
	now := deviceIdentityNow()

	l.mu.RLock()
	if l.override != nil {
		ov := l.override
		l.mu.RUnlock()
		return ov
	}
	path := l.resolvePathLocked()
	if path == l.loadedPath && !l.lastCheck.IsZero() && now.Sub(l.lastCheck) < deviceIdentityReloadInterval {
		cached := l.cached
		l.mu.RUnlock()
		return cached
	}
	l.mu.RUnlock()

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.override != nil {
		return l.override
	}
	path = l.resolvePathLocked()
	if path != l.loadedPath {
		l.loadedPath = path
		l.lastCheck = time.Time{}
		l.lastModTime = time.Time{}
		l.lastSize = -1
		l.cached = nil
	}
	if !l.lastCheck.IsZero() && now.Sub(l.lastCheck) < deviceIdentityReloadInterval {
		return l.cached
	}
	l.lastCheck = now

	fi, err := os.Stat(path)
	if err != nil {
		// Preserve last known good key on transient stat/read errors.
		return l.cached
	}
	if l.cached != nil && fi.ModTime().Equal(l.lastModTime) && fi.Size() == l.lastSize {
		return l.cached
	}

	loaded, err := loadDeviceIdentityFile(path)
	if err != nil {
		// Preserve last known good key on transient read/parse/validation errors.
		return l.cached
	}
	l.cached = loaded
	l.lastModTime = fi.ModTime()
	l.lastSize = fi.Size()
	return l.cached
}

func loadDeviceIdentityFile(path string) (*loadedDeviceIdentity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg deviceIdentityFileJSON
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse device identity JSON: %w", err)
	}
	key, err := decodeDeviceKey(cfg.DeviceKey)
	if err != nil {
		return nil, fmt.Errorf("decode device_key: %w", err)
	}
	return buildLoadedDeviceIdentity(cfg.KeyVer, cfg.DeviceID, key)
}

func buildLoadedDeviceIdentity(keyVer, deviceID string, key []byte) (*loadedDeviceIdentity, error) {
	if !isValidIdentitySegment(keyVer) {
		return nil, fmt.Errorf("invalid key_ver %q: must match [A-Za-z0-9_-]{1,64}", keyVer)
	}
	lowerDeviceID := strings.ToLower(deviceID)
	if !isValidIdentitySegment(lowerDeviceID) {
		return nil, fmt.Errorf("invalid device_id %q: must match [A-Za-z0-9_-]{1,64}", deviceID)
	}
	if len(key) != deviceIdentityKeyLenBytes {
		return nil, fmt.Errorf("invalid device key length %d: must be %d bytes", len(key), deviceIdentityKeyLenBytes)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &loadedDeviceIdentity{
		keyVer:   keyVer,
		deviceID: lowerDeviceID,
		aead:     aead,
		aad:      []byte(luxTokenVersion + "|" + keyVer + "|" + lowerDeviceID),
	}, nil
}

// isValidIdentitySegment validates that s matches ^[A-Za-z0-9_-]{1,64}$
// (strictly no dots, whitespace, or control characters).
func isValidIdentitySegment(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isUpper && !isLower && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// decodeDeviceKey decodes device_key supporting:
//   - "hex:<64-hex-chars>"
//   - "b64:<standard-or-rawurl-base64>"
//   - raw 32-byte key
//
// Rejects any decoded key whose length is not exactly 32 bytes.
func decodeDeviceKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	switch {
	case len(trimmed) >= 4 && strings.EqualFold(trimmed[:4], "hex:"):
		decoded, err := hex.DecodeString(strings.TrimSpace(trimmed[4:]))
		if err != nil {
			return nil, err
		}
		if len(decoded) != deviceIdentityKeyLenBytes {
			return nil, fmt.Errorf("hex key decoded to %d bytes, want %d", len(decoded), deviceIdentityKeyLenBytes)
		}
		return decoded, nil

	case len(trimmed) >= 4 && strings.EqualFold(trimmed[:4], "b64:"):
		payload := strings.TrimSpace(trimmed[4:])
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.URLEncoding,
			base64.RawURLEncoding,
		} {
			if decoded, err := enc.DecodeString(payload); err == nil {
				if len(decoded) != deviceIdentityKeyLenBytes {
					return nil, fmt.Errorf("b64 key decoded to %d bytes, want %d", len(decoded), deviceIdentityKeyLenBytes)
				}
				return decoded, nil
			}
		}
		return nil, errors.New("invalid base64 encoding in device_key")

	default:
		b := []byte(raw)
		if len(b) != deviceIdentityKeyLenBytes {
			return nil, fmt.Errorf("raw key length %d bytes, want %d", len(b), deviceIdentityKeyLenBytes)
		}
		return b, nil
	}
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

// normalizeTargetAddr converts a CONNECT target to normalized lowercase host:port
// using net.SplitHostPort + net.JoinHostPort so IPv6 literals keep brackets
// (e.g. "[2001:DB8::1]:443" -> "[2001:db8::1]:443").
func normalizeTargetAddr(targetAddr string) string {
	t := strings.TrimSpace(targetAddr)
	if t == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(t); err == nil {
		return sanitizeHeaderToken(net.JoinHostPort(strings.ToLower(strings.TrimSpace(h)), strings.TrimSpace(p)), 512)
	}
	return sanitizeHeaderToken(strings.ToLower(t), 512)
}

func buildEncryptedLuxToken(
	dev *loadedDeviceIdentity,
	appName string,
	appID string,
	appSigner string,
	targetAddr string,
	proxyUser string,
) (string, error) {
	payload := luxTokenPayload{
		Ts:     deviceIdentityNow().Unix(),
		App:    appName,
		AppID:  appID,
		Signer: appSigner,
		Device: dev.deviceID,
		Target: normalizeTargetAddr(targetAddr),
		User:   strings.TrimSpace(proxyUser),
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, luxTokenNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := dev.aead.Seal(nil, nonce, plaintext, dev.aad)
	return luxTokenVersion + "." +
		dev.keyVer + "." +
		dev.deviceID + "." +
		base64.RawURLEncoding.EncodeToString(nonce) + "." +
		base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

// applyAppIdentityHeaders attaches hop-by-hop app identity headers to an upstream
// HTTP CONNECT request so upstream proxies (Squid, OpenSWG, corporate gateways)
// can apply per-app policy and logging. Because these headers are ONLY ever
// placed on CONNECT (never on origin HTTP requests), origin servers never see them.
//
// When a valid per-device AES-256-GCM key file is loaded, a single encrypted
// X-Lux-Token (v1) header is emitted and NO cleartext X-Lux-App* headers are set.
// Otherwise, Lux falls back to the legacy cleartext + optional HMAC X-Lux-App* headers.
func applyAppIdentityHeaders(
	hdr http.Header,
	metadata *C.Metadata,
	targetAddr string,
	proxyUser string,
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
	appId := sanitizeHeaderToken(id.AppId, 256)
	appSigner := sanitizeHeaderToken(id.Signer, 128)

	if dev := globalDeviceIdentity.get(); dev != nil {
		token, err := buildEncryptedLuxToken(dev, appName, appId, appSigner, targetAddr, proxyUser)
		if err != nil {
			return
		}
		// Never leak cleartext app identity headers when encrypted X-Lux-Token is emitted.
		hdr.Del("X-Lux-App")
		hdr.Del("X-Lux-App-Id")
		hdr.Del("X-Lux-App-Signer")
		hdr.Del("X-Lux-Device")
		hdr.Del("X-Lux-App-Ts")
		hdr.Del("X-Lux-App-Sig")
		hdr.Set("X-Lux-Token", token)
		return
	}

	// Legacy fallback (no per-device key configured/present).
	legacyAppId := sanitizeHeaderToken(id.AppId, 128)
	device := localDeviceName()

	if appName != "" {
		hdr.Set("X-Lux-App", appName)
	}
	if legacyAppId != "" {
		hdr.Set("X-Lux-App-Id", legacyAppId)
	}
	if appSigner != "" {
		hdr.Set("X-Lux-App-Signer", appSigner)
	}
	if device != "" {
		hdr.Set("X-Lux-Device", device)
	}

	if secret != "" && (appName != "" || legacyAppId != "" || device != "") {
		ts := strconv.FormatInt(deviceIdentityNow().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "|" + appName + "|" + legacyAppId + "|" + appSigner + "|" + device + "|" + targetAddr))
		hdr.Set("X-Lux-App-Ts", ts)
		hdr.Set("X-Lux-App-Sig", hex.EncodeToString(mac.Sum(nil)))
	}
}
