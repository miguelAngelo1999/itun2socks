package configuration

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/internal/blackbox"
	"github.com/igoogolx/itun2socks/internal/oscompat"
	"github.com/igoogolx/itun2socks/internal/policy"
	"github.com/igoogolx/itun2socks/pkg/log"
	"go.uber.org/atomic"
)

var mux sync.RWMutex
var configFilePath = atomic.NewString("")

//go:embed assets/config.json
var defaultConfigContent []byte

func Read() (Config, error) {
	mux.RLock()
	defer mux.RUnlock()
	var err error
	config, err := readFile()
	if err != nil {
		return Config{}, err
	}

	//FIXME: remove in v2
	if len(config.Setting.Stack) == 0 {
		config.Setting.Stack = "system"
	}
	if len(config.Setting.Theme) == 0 {
		config.Setting.Theme = "system"
	}
	if config.Subscriptions == nil {
		config.Subscriptions = []SubscriptionCfg{}
	}

	// Decrypt passwords so the rest of the app always works with plaintext
	for i, proxy := range config.Proxy {
		config.Proxy[i] = decryptProxyPasswords(proxy)
	}

	// Repair duplicate rule ids on every read. A config with two rules sharing
	// one id makes a rule appear twice in the UI, uneditable/undeletable past
	// the first copy. dedupeRuleIds reassigns a fresh id to each later
	// duplicate so both become independent. Done in-memory here (Read holds a
	// read lock and cannot persist); the next mutation's Write makes it durable.
	dedupeRuleIds(config)

	// Derive the broken flag on every read instead of trusting what is on disk.
	//
	// Broken is computed state: it means "the proxy this rule targets is gone".
	// It was only recomputed when rules were mutated, so a rule marked broken
	// once stayed broken forever, and effectiveFrom skips broken rules outright.
	// Three live rules targeting an existing proxy were excluded from evaluation
	// for exactly this reason -- their flag was written during migration, before
	// the proxy id could be resolved, and nothing ever revisited it. Their
	// traffic silently fell through to the default policy instead.
	markBroken(config)

	return *config, nil
}

func Write(c Config) error {
	mux.Lock()
	defer mux.Unlock()

	// Encrypt passwords before persisting to disk
	encrypted := c
	encrypted.Proxy = make([]map[string]any, len(c.Proxy))
	for i, proxy := range c.Proxy {
		encrypted.Proxy[i] = encryptProxyPasswords(proxy)
	}

	err := writeFile(encrypted)
	if err != nil {
		return fmt.Errorf("fail to write file: %v", err)
	}
	return nil
}

func Reset() error {
	mux.Lock()
	defer mux.Unlock()
	return write(defaultConfigContent)
}

func SetConfigFilePath(path string) {
	configFilePath.Store(path)
}

func GetConfigFilePath() (string, error) {
	return configFilePath.Load(), nil
}

func readFile() (*Config, error) {
	createdDefault := false
	if !fileExists(configFilePath.Load()) {
		if seedData, seedHash, ok := loadSanitizedSeedConfig(); ok {
			if err := write(seedData); err != nil {
				return nil, err
			}
			if err := writeSeedAppliedHash(seedHash); err != nil {
				log.Warnln(log.FormatLog(log.ConfigurationPrefix, "failed to record seed_applied.sha256: %v"), err)
			}
			log.Infoln("%s", log.FormatLog(log.ConfigurationPrefix, "seeded config.json from seed_config.json"))
		} else {
			err := write(defaultConfigContent)
			if err != nil {
				return nil, err
			}
			createdDefault = true
			log.Infoln("%s", log.FormatLog(log.ConfigurationPrefix, "created the default config file"))
		}
	}
	c := &Config{}
	data, err := os.ReadFile(configFilePath.Load())
	if err != nil {
		return nil, fmt.Errorf("fail to read config file, path:%v, err:%v", configFilePath.Load(), err)
	}
	err = json.Unmarshal(data, c)
	if err != nil {
		log.Errorln("fail to parse config file, path:%v, err:%v, using default file", configFilePath.Load(), err)
		err = json.Unmarshal(defaultConfigContent, c)
		if err != nil {
			return nil, fmt.Errorf("fail to parse defalut config file: %v", err)
		}
	}

	if createdDefault {
		if compat := oscompat.Current(); compat.IsLegacy && compat.GOOS == "windows" && compat.RecommendedMode == "system" {
			c.Setting.Mode = "system"
			_ = writeFile(*c)
			log.Infoln(log.FormatLog(log.ConfigurationPrefix, "legacy Windows detected (%s): defaulted proxy mode to system"), compat.OSName)
		}
	}

	for _, p := range c.Proxy {
		if s, ok := p["server"].(string); ok {
			p["server"] = strings.TrimSpace(s)
		}
		if u, ok := p["username"].(string); ok {
			p["username"] = strings.TrimSpace(u)
		}
		if n, ok := p["name"].(string); ok {
			p["name"] = strings.TrimSpace(n)
		}
	}


	// Validate critical settings — bad values in config.json cause broken startup.
	switch c.Setting.Stack {
	case "system", "gvisor", "mixed", "":
		// valid
	default:
		log.Warnln("config: invalid stack %q, resetting to system", c.Setting.Stack)
		c.Setting.Stack = "system"
	}
	switch c.Setting.Mode {
	case "mixed", "tun", "system", "":
		// valid
	default:
		fallbackMode := oscompat.Current().RecommendedMode
		if fallbackMode == "" {
			fallbackMode = "mixed"
		}
		log.Warnln("config: invalid mode %q, resetting to %s", c.Setting.Mode, fallbackMode)
		c.Setting.Mode = fallbackMode
	}
	sanitizeLegacyChineseConfig(c)
	return c, nil
}

func isLegacyChineseDNS(entry string) bool {
	s := strings.TrimSpace(entry)
	return strings.Contains(s, "114.114.114.114") ||
		strings.Contains(s, "119.29.29.29") ||
		strings.Contains(s, "223.5.5.5") ||
		strings.Contains(s, "223.6.6.6")
}

func cleanDNSList(list []string, ensureSystemFirst bool, fallback []string) ([]string, bool) {
	changed := false
	cleaned := make([]string, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, item := range list {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || isLegacyChineseDNS(trimmed) {
			changed = true
			continue
		}
		if !seen[trimmed] {
			seen[trimmed] = true
			cleaned = append(cleaned, trimmed)
		}
	}
	if ensureSystemFirst {
		if len(cleaned) == 0 {
			cleaned = append([]string(nil), fallback...)
			changed = true
		} else if cleaned[0] != "system://auto" {
			reordered := make([]string, 0, len(cleaned)+1)
			reordered = append(reordered, "system://auto")
			for _, s := range cleaned {
				if s != "system://auto" {
					reordered = append(reordered, s)
				}
			}
			cleaned = reordered
			changed = true
		}
	} else if len(cleaned) == 0 && len(fallback) > 0 {
		cleaned = append([]string(nil), fallback...)
		changed = true
	}
	if len(cleaned) != len(list) {
		changed = true
	}
	return cleaned, changed
}

// sanitizeLegacyChineseConfig strips legacy Chinese DNS resolvers (114.114.114.114,
// 119.29.29.29, etc.) and removed Chinese/GFW ruleset selections (bypass_cn,
// proxy_gfw) so existing users upgrade cleanly without corporate DNS timeouts.
func sanitizeLegacyChineseConfig(c *Config) bool {
	changed := false
	if boost, mod := cleanDNSList(c.Setting.Dns.Server.Boost, true, []string{"system://auto", "tcp://1.1.1.1:53", "tcp://8.8.8.8:53"}); mod {
		c.Setting.Dns.Server.Boost = boost
		changed = true
	}
	if local, mod := cleanDNSList(c.Setting.Dns.Server.Local, true, []string{"system://auto"}); mod {
		c.Setting.Dns.Server.Local = local
		changed = true
	}
	if remote, mod := cleanDNSList(c.Setting.Dns.Server.Remote, false, []string{"tcp://1.1.1.1:53", "tcp://8.8.8.8:53"}); mod {
		c.Setting.Dns.Server.Remote = remote
		changed = true
	}

	if c.Selected.Rule == "bypass_cn" || c.Selected.Rule == "proxy_gfw" {
		// custom_rules is the default mode: it honors every user-authored rule
		// (including PROXY/named-proxy) so an explicit rule can always override
		// PAC, while its built-in set stays identical to proxy_all.
		c.Selected.Rule = "custom_rules"
		changed = true
	}
	if c.SelectedRuleset == "bypass_cn" || c.SelectedRuleset == "proxy_gfw" {
		c.SelectedRuleset = c.Selected.Rule
		if c.SelectedRuleset == "" {
			c.SelectedRuleset = "custom_rules"
		}
		changed = true
	}
	return changed
}

// MigrateLegacyChineseConfig persists the removal of legacy Chinese DNS servers
// and removed Chinese/GFW rulesets from config.json on startup.
func MigrateLegacyChineseConfig() error {
	mux.Lock()
	defer mux.Unlock()
	if !fileExists(configFilePath.Load()) {
		return nil
	}
	data, err := os.ReadFile(configFilePath.Load())
	if err != nil {
		return err
	}
	c := &Config{}
	if err := json.Unmarshal(data, c); err != nil {
		return nil
	}
	if !sanitizeLegacyChineseConfig(c) {
		return nil
	}
	if err := writeFile(*c); err != nil {
		return err
	}
	log.Infoln("%s", log.FormatLog(log.ConfigurationPrefix, "migrated legacy Chinese DNS/ruleset entries out of config.json"))
	return nil
}

func writeFile(config Config) error {
	buf, err := json.MarshalIndent(config, "", " ")
	if err != nil {
		return fmt.Errorf("fail to marchal json, err:%v", err)
	}
	err = write(buf)
	if err != nil {
		return err
	}
	mirrorLegacyWindowsConfig(buf)
	return nil
}

func mirrorLegacyWindowsConfig(data []byte) {
	if runtime.GOOS != "windows" {
		return
	}
	cfgPath := configFilePath.Load()
	var legacyDir string
	if cfgPath != "" && strings.Contains(cfgPath, filepath.Join("com.github.igoogolx", "lux")) {
		home := filepath.Dir(cfgPath)
		parent := filepath.Dir(filepath.Dir(filepath.Dir(home)))
		legacyDir = filepath.Join(parent, "com.github.igoogolx.lux", filepath.Base(home))
	} else {
		userConfigDir, err := os.UserConfigDir()
		if err != nil || userConfigDir == "" {
			return
		}
		legacyDir = filepath.Join(userConfigDir, "com.github.igoogolx.lux", "1.0")
	}
	if fi, err := os.Stat(legacyDir); err == nil && fi.IsDir() {
		legacyFile := filepath.Join(legacyDir, "config.json")
		_ = os.WriteFile(legacyFile, data, 0666)
	}
}

func write(data []byte) error {
	f, err := os.OpenFile(configFilePath.Load(), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0666)
	if err != nil {
		return fmt.Errorf("fail to open file:%v, err:%v", configFilePath.Load(), err)
	}
	defer func(f *os.File) {
		err := f.Close()
		if err != nil {
			log.Warnln(log.FormatLog(log.ConfigurationPrefix, "fail to close file: %v, err: %v"), configFilePath.Load(), err)
		}
	}(f)
	_, err = f.Write(data)
	if err != nil {
		return fmt.Errorf("fail to write file:%v, err:%v", configFilePath.Load(), err)
	}
	policy.ChownToSudoUser(configFilePath.Load())
	return nil
}

const seedAppliedHashFileName = "seed_applied.sha256"

func seedAppliedHashPath() string {
	cfgPath := configFilePath.Load()
	if cfgPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cfgPath), seedAppliedHashFileName)
}

func readSeedAppliedHash() string {
	p := seedAppliedHashPath()
	if p == "" {
		return ""
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func writeSeedAppliedHash(hash string) error {
	p := seedAppliedHashPath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(hash+"\n"), 0644); err != nil {
		return err
	}
	policy.ChownToSudoUser(p)
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func loadSanitizedSeedConfig() ([]byte, string, bool) {
	pol, managed, _ := policy.Load()
	if !managed {
		return nil, "", false
	}
	seedPath := policy.SeedConfigPath()
	raw, err := os.ReadFile(seedPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Warnln(log.FormatLog(log.ConfigurationPrefix, "failed to read seed_config.json (%s): %v"), seedPath, err)
		}
		return nil, "", false
	}
	hash := sha256Hex(raw)
	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	var seed Config
	if err := json.Unmarshal(trimmed, &seed); err != nil {
		log.Warnln(log.FormatLog(log.ConfigurationPrefix, "malformed seed_config.json (%s): %v"), seedPath, err)
		return nil, "", false
	}

	// Defense in depth: always strip http/socks5 username and password fields.
	seed.Proxy = StripProxyCredentials(seed.Proxy, true)
	// Encrypt any remaining non-http/socks5 passwords before persisting.
	for i, p := range seed.Proxy {
		seed.Proxy[i] = encryptProxyPasswords(p)
	}

	if pol.DefaultMode != "" {
		seed.Setting.Mode = pol.DefaultMode
	}

	buf, err := json.MarshalIndent(seed, "", " ")
	if err != nil {
		log.Warnln(log.FormatLog(log.ConfigurationPrefix, "failed to marshal seeded config: %v"), err)
		return nil, "", false
	}
	return buf, hash, true
}

// SyncSeedIfUpdated re-syncs a restricted user's config.json from the
// machine-wide seed_config.json whenever the seed file's SHA-256 differs from
// <homeDir>/seed_applied.sha256.
//
// When effective promptCredsOnLogin is "off", existing http/socks5 username
// and password fields are preserved for matching proxy IDs. Otherwise they are
// stripped.
func SyncSeedIfUpdated(restricted bool) error {
	if !restricted {
		return nil
	}
	cfgPath := configFilePath.Load()
	if cfgPath == "" {
		return nil
	}
	seedPath := policy.SeedConfigPath()
	rawSeed, err := os.ReadFile(seedPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read seed_config.json: %w", err)
	}
	newHash := sha256Hex(rawSeed)
	if readSeedAppliedHash() == newHash {
		return nil
	}

	mux.Lock()
	defer mux.Unlock()

	trimmedSeed := bytes.TrimPrefix(rawSeed, []byte{0xEF, 0xBB, 0xBF})
	var seed Config
	if err := json.Unmarshal(trimmedSeed, &seed); err != nil {
		return fmt.Errorf("parse seed_config.json: %w", err)
	}

	// If config.json doesn't exist yet, readFile() will seed it cleanly on first Read().
	if !fileExists(cfgPath) {
		return nil
	}
	rawCurrent, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("read current config.json: %w", err)
	}
	var current Config
	if err := json.Unmarshal(bytes.TrimPrefix(rawCurrent, []byte{0xEF, 0xBB, 0xBF}), &current); err != nil {
		current = Config{}
	}

	pol, managed, _ := policy.Load()
	effectivePrompt := policy.EffectivePromptCredsOnLogin(current.Setting.PromptCredsOnLogin)
	preserveCreds := effectivePrompt == "off"

	// Index existing http/socks5 creds by proxy ID (decrypted only if preserving).
	existingCreds := map[string]map[string]any{}
	if preserveCreds {
		for _, p := range current.Proxy {
			if p == nil || !isHttpOrSocks5Proxy(p) {
				continue
			}
			id, _ := p["id"].(string)
			if id == "" {
				continue
			}
			dec := decryptProxyPasswords(p)
			creds := map[string]any{}
			if u, ok := dec["username"].(string); ok && u != "" {
				creds["username"] = u
			}
			for _, field := range passwordFields {
				if val, ok := dec[field].(string); ok && val != "" {
					creds[field] = val
				}
			}
			if len(creds) > 0 {
				existingCreds[id] = creds
			}
		}
	}

	// Always start from stripped seed proxies.
	syncedProxies := StripProxyCredentials(seed.Proxy, true)
	validIDs := map[string]bool{}
	for i, p := range syncedProxies {
		if p == nil {
			continue
		}
		id, _ := p["id"].(string)
		if id != "" {
			validIDs[id] = true
		}
		if preserveCreds && id != "" && isHttpOrSocks5Proxy(p) {
			if creds, ok := existingCreds[id]; ok {
				for k, v := range creds {
					p[k] = v
				}
			}
		}
		syncedProxies[i] = encryptProxyPasswords(p)
	}

	current.Proxy = syncedProxies
	current.Rules = seed.Rules
	current.CustomizedRules = seed.CustomizedRules
	current.RuleGroups = seed.RuleGroups
	current.NextRuleId = seed.NextRuleId
	current.NextGroupId = seed.NextGroupId
	current.SelectedRuleset = seed.SelectedRuleset
	current.QuarantinedRules = seed.QuarantinedRules
	current.Selected.Rule = seed.Selected.Rule
	current.Setting = seed.Setting
	if managed && pol.DefaultMode != "" {
		current.Setting.Mode = pol.DefaultMode
	}
	if current.Selected.Proxy == "" || !validIDs[current.Selected.Proxy] {
		current.Selected.Proxy = seed.Selected.Proxy
	}

	if err := writeFile(current); err != nil {
		return fmt.Errorf("write synced config.json: %w", err)
	}
	if err := writeSeedAppliedHash(newHash); err != nil {
		return fmt.Errorf("write seed_applied.sha256: %w", err)
	}
	log.Infoln(log.FormatLog(log.ConfigurationPrefix, "re-synced config.json from updated seed_config.json (sha256=%s)"), newHash[:12])
	return nil
}

func fileExists(filename string) bool {
	info, err := os.Stat(filename)
	if os.IsNotExist(err) {
		return false
	}
	return !info.IsDir()
}

// Init performs one-time initialization including encrypting any plaintext passwords
// and clearing expired timed passwords.
func Init() {
	// Initialize the blackbox incident recorder so it can persist events.
	blackbox.Init()

	// Rules migrate before anything reads them, so the engine is only ever built
	// from the structured store. A failure here is logged rather than fatal: the
	// legacy Rules field is still intact, so the app stays usable.
	if err := MigrateRules(); err != nil {
		log.Warnln(log.FormatLog(log.ConfigurationPrefix, "failed to migrate rules: %v"), err)
	}
	if err := MigrateLegacyChineseConfig(); err != nil {
		log.Warnln(log.FormatLog(log.ConfigurationPrefix, "failed to migrate legacy DNS/ruleset config: %v"), err)
	}
	if err := MigrateEncryptPasswords(); err != nil {
		log.Warnln(log.FormatLog(log.ConfigurationPrefix, "failed to migrate passwords: %v"), err)
	}
	if err := ClearExpiredPasswords(); err != nil {
		log.Warnln(log.FormatLog(log.ConfigurationPrefix, "failed to clear expired passwords: %v"), err)
	}
	// Background goroutine: check and clear expired timed passwords every minute
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			if err := ClearExpiredPasswords(); err != nil {
				log.Warnln(log.FormatLog(log.ConfigurationPrefix, "periodic expiry check failed: %v"), err)
			}
		}
	}()
}
