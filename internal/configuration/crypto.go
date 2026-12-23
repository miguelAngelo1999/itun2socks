package configuration

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/igoogolx/itun2socks/internal/blackbox"
	"github.com/igoogolx/itun2socks/internal/policy"
)

const encPrefix = "enc:"

// getMachineKey derives a 32-byte AES key from a machine-specific identifier.
// On Windows it uses the MachineGuid registry value.
// On macOS it uses the hardware UUID from IOPlatformExpertDevice.
// Falls back to hostname on other platforms.
func getMachineKey() ([]byte, error) {
	var machineID string

	if runtime.GOOS == "windows" {
		out, err := exec.Command("reg", "query",
			`HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "MachineGuid") {
					parts := strings.Fields(line)
					if len(parts) >= 3 {
						machineID = strings.TrimSpace(parts[len(parts)-1])
						break
					}
				}
			}
		}
	} else if runtime.GOOS == "darwin" {
		// Use macOS hardware UUID which is stable across reboots and hostname changes
		out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "IOPlatformUUID") {
					parts := strings.Split(line, "=")
					if len(parts) >= 2 {
						machineID = strings.Trim(strings.TrimSpace(parts[1]), "\"")
						break
					}
				}
			}
		}
	}

	if machineID == "" {
		h, err := os.Hostname()
		if err != nil {
			machineID = "lux-default-key"
		} else {
			machineID = h
		}
	}

	salt := "lux_proxy_encryption_v1"
	hash := sha256.Sum256([]byte(salt + ":" + machineID))
	return hash[:], nil
}

// encryptPassword encrypts a plaintext password using AES-GCM.
// Returns "enc:<base64>" or the original string on error.
func encryptPassword(plaintext string) string {
	if plaintext == "" || strings.HasPrefix(plaintext, encPrefix) {
		return plaintext
	}

	key, err := getMachineKey()
	if err != nil {
		return plaintext
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return plaintext
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return plaintext
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return plaintext
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(ciphertext)
}

// decryptPassword decrypts an "enc:<base64>" password.
// Returns the original string if it's not encrypted or on error.
func decryptPassword(encrypted string) string {
	if !strings.HasPrefix(encrypted, encPrefix) {
		return encrypted
	}

	key, err := getMachineKey()
	if err != nil {
		return encrypted
	}

	data, err := base64.StdEncoding.DecodeString(encrypted[len(encPrefix):])
	if err != nil {
		return encrypted
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return encrypted
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return encrypted
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return encrypted
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return encrypted
	}

	return string(plaintext)
}

// isEncrypted returns true if the value has the enc: prefix.
func isEncrypted(value string) bool {
	return strings.HasPrefix(value, encPrefix)
}

// passwordFields are the proxy map keys that hold sensitive credentials.
var passwordFields = []string{"password", "passwd", "auth_str"}

// encryptProxyPasswords returns a copy of the proxy map with passwords encrypted.
func encryptProxyPasswords(proxy map[string]any) map[string]any {
	result := make(map[string]any, len(proxy))
	for k, v := range proxy {
		result[k] = v
	}
	for _, field := range passwordFields {
		if val, ok := result[field]; ok {
			if str, ok := val.(string); ok && str != "" && !isEncrypted(str) {
				result[field] = encryptPassword(str)
			}
		}
	}
	return result
}

// decryptProxyPasswords returns a copy of the proxy map with passwords decrypted.
func decryptProxyPasswords(proxy map[string]any) map[string]any {
	result := make(map[string]any, len(proxy))
	for k, v := range proxy {
		result[k] = v
	}
	for _, field := range passwordFields {
		if val, ok := result[field]; ok {
			if str, ok := val.(string); ok && isEncrypted(str) {
				result[field] = decryptPassword(str)
			}
		}
	}
	return result
}

// stripProxyPasswords returns a copy of the proxy map with password fields removed.
func stripProxyPasswords(proxy map[string]any) map[string]any {
	result := make(map[string]any, len(proxy))
	for k, v := range proxy {
		result[k] = v
	}
	for _, field := range passwordFields {
		delete(result, field)
	}
	return result
}

// StripProxyPasswords is the exported version for use by other packages.
func StripProxyPasswords(proxy map[string]any) map[string]any {
	return stripProxyPasswords(proxy)
}

func isHttpOrSocks5Proxy(proxy map[string]any) bool {
	if proxy == nil {
		return false
	}
	t, _ := proxy["type"].(string)
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "http", "socks5":
		return true
	default:
		return false
	}
}

// StripProxyCredentials returns a copy of proxies with password fields
// ("password", "passwd", "auth_str") removed from http/socks5 proxies, and
// "username" removed as well when stripUsernameForHttpSocks is true.
// Non-http/socks5 proxy types are copied untouched so shared protocol secrets
// are not broken.
func StripProxyCredentials(proxies []map[string]any, stripUsernameForHttpSocks bool) []map[string]any {
	if proxies == nil {
		return nil
	}
	out := make([]map[string]any, len(proxies))
	for i, p := range proxies {
		if p == nil {
			continue
		}
		cp := make(map[string]any, len(p))
		for k, v := range p {
			cp[k] = v
		}
		if isHttpOrSocks5Proxy(cp) {
			for _, field := range passwordFields {
				delete(cp, field)
			}
			if stripUsernameForHttpSocks {
				delete(cp, "username")
			}
		}
		out[i] = cp
	}
	return out
}

// ClearHttpSocksCredentials wipes password fields (and username when
// clearUsername is true) from all http/socks5 proxies in the current config
// file. Returns the number of proxy entries that had credentials cleared.
func ClearHttpSocksCredentials(clearUsername bool) (int, error) {
	mux.Lock()
	defer mux.Unlock()
	cfgPath := configFilePath.Load()
	cleared, err := clearHttpSocksCredentialsAtPath(cfgPath, clearUsername, true)
	return cleared, err
}

// ClearHttpSocksCredentialsAtPath wipes password fields (and username when
// clearUsername is true) from all http/socks5 proxies in the config.json at
// configPath directly on disk, leaving non-http/socks5 entries untouched.
// Safe to call from LuxCoreService during WTS_SESSION_LOGOFF.
func ClearHttpSocksCredentialsAtPath(configPath string, clearUsername bool) (int, error) {
	if configPath == "" {
		return 0, nil
	}
	if configPath == configFilePath.Load() {
		mux.Lock()
		defer mux.Unlock()
		return clearHttpSocksCredentialsAtPath(configPath, clearUsername, true)
	}
	return clearHttpSocksCredentialsAtPath(configPath, clearUsername, false)
}

func clearHttpSocksCredentialsAtPath(configPath string, clearUsername bool, mirrorLegacy bool) (int, error) {
	if configPath == "" {
		return 0, nil
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read config for credential wipe: %w", err)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	// Preserve unknown top-level keys by editing via generic map.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, fmt.Errorf("parse config for credential wipe: %w", err)
	}
	rawProxies, ok := doc["proxy"].([]any)
	if !ok || len(rawProxies) == 0 {
		return 0, nil
	}

	cleared := 0
	for _, entry := range rawProxies {
		pm, ok := entry.(map[string]any)
		if !ok || !isHttpOrSocks5Proxy(pm) {
			continue
		}
		entryCleared := false
		for _, field := range passwordFields {
			if val, exists := pm[field]; exists {
				if str, ok := val.(string); ok && str != "" {
					entryCleared = true
				}
				delete(pm, field)
			}
		}
		if clearUsername {
			if val, exists := pm["username"]; exists {
				if str, ok := val.(string); ok && str != "" {
					entryCleared = true
				}
				delete(pm, "username")
			}
		}
		if entryCleared {
			delete(pm, "passwordSetAt")
			cleared++
		}
	}

	if cleared == 0 {
		return 0, nil
	}

	out, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return 0, fmt.Errorf("marshal config after credential wipe: %w", err)
	}
	tmpPath := configPath + ".wipe.tmp"
	if err := os.WriteFile(tmpPath, out, 0600); err != nil {
		return 0, fmt.Errorf("write temp config for credential wipe: %w", err)
	}
	if err := os.Rename(tmpPath, configPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, fmt.Errorf("replace config after credential wipe: %w", err)
	}
	policy.ChownToSudoUser(configPath)
	if mirrorLegacy {
		mirrorLegacyWindowsConfig(out)
	}
	return cleared, nil
}

// LockProxyPassword sets the passwordLocked flag on a proxy.
// The password is kept intact (encrypted on disk) so the proxy still works,
// but the API will refuse to reveal it until unlocked.
func LockProxyPassword(proxyId string) error {
	config, err := Read()
	if err != nil {
		return err
	}

	found := false
	for i, proxy := range config.Proxy {
		if id, ok := proxy["id"].(string); ok && id == proxyId {
			config.Proxy[i]["passwordLocked"] = true
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("proxy not found: %s", proxyId)
	}

	return Write(config)
}

// ResetProxyPassword removes the lock AND wipes the stored password.
// The user must re-enter the password via the edit form afterward.
func ResetProxyPassword(proxyId string) error {
	config, err := Read()
	if err != nil {
		return err
	}

	found := false
	for i, proxy := range config.Proxy {
		if id, ok := proxy["id"].(string); ok && id == proxyId {
			config.Proxy[i]["passwordLocked"] = false
			for _, field := range passwordFields {
				config.Proxy[i][field] = ""
			}
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("proxy not found: %s", proxyId)
	}

	return Write(config)
}

// MigrateEncryptPasswords checks if any proxy passwords are stored in plaintext
// and encrypts them. Called once at startup to transparently upgrade old configs.
func MigrateEncryptPasswords() error {
	config, err := Read()
	if err != nil {
		return err
	}

	needsWrite := false
	for _, proxy := range config.Proxy {
		for _, field := range passwordFields {
			if val, ok := proxy[field]; ok {
				if str, ok := val.(string); ok && str != "" && !isEncrypted(str) {
					needsWrite = true
					break
				}
			}
		}
		if needsWrite {
			break
		}
	}

	if needsWrite {
		// Write() will encrypt all plaintext passwords
		return Write(config)
	}
	return nil
}

// CheckPasswordExpiry checks if a proxy's password has expired based on its mode.
// Returns true if the password should be cleared.
func CheckPasswordExpiry(proxy map[string]any) bool {
	mode, _ := proxy["passwordMode"].(string)
	if mode == "" || mode == "persistent" {
		return false
	}
	if mode == "timed" {
		ttl, ok := proxy["passwordTTLMinutes"].(float64)
		if !ok || ttl <= 0 {
			return false
		}
		setAt, ok := proxy["passwordSetAt"].(string)
		if !ok || setAt == "" {
			return false
		}
		t, err := time.Parse(time.RFC3339, setAt)
		if err != nil {
			return false
		}
		return time.Since(t).Minutes() > ttl
	}
	return false
}

// ClearExpiredPasswords checks all proxies and clears expired timed passwords.
func ClearExpiredPasswords() error {
	config, err := Read()
	if err != nil {
		return err
	}

	changed := false
	for i, proxy := range config.Proxy {
		if CheckPasswordExpiry(proxy) {
			for _, field := range passwordFields {
				config.Proxy[i][field] = ""
			}
			delete(config.Proxy[i], "passwordSetAt")
			config.Proxy[i]["passwordExpired"] = true
			changed = true
		}
	}

	if changed {
		if err := Write(config); err != nil {
			return err
		}
		// Try to failover to another proxy that still has credentials.
		// Only prompt the user if ALL proxies are exhausted.
		expiredIds := []string{}
		for _, proxy := range config.Proxy {
			if expired, _ := proxy["passwordExpired"].(bool); expired {
				if id, ok := proxy["id"].(string); ok {
					expiredIds = append(expiredIds, id)
				}
			}
		}
		if len(expiredIds) > 0 {
			blackbox.CredentialExpired(expiredIds)
			// Attempt failover: find a proxy with valid credentials and switch to it.
			failedOver := tryFailoverProxy(config, expiredIds)
			if !failedOver && NotifyCredentialExpired != nil {
				// All proxies exhausted — tell the UI to prompt for new creds.
				NotifyCredentialExpired(expiredIds)
			}
		}
		return nil
	}
	return nil
}

// ClearOneTimePassword clears the password for a specific proxy if it's in one-time mode.
func ClearOneTimePassword(proxyId string) error {
	config, err := Read()
	if err != nil {
		return err
	}

	for i, proxy := range config.Proxy {
		if id, ok := proxy["id"].(string); ok && id == proxyId {
			mode, _ := proxy["passwordMode"].(string)
			if mode == "one-time" {
				for _, field := range passwordFields {
					config.Proxy[i][field] = ""
				}
				delete(config.Proxy[i], "passwordSetAt")
				config.Proxy[i]["passwordExpired"] = true
				return Write(config)
			}
			break
		}
	}
	return nil
}
