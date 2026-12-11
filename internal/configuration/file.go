package configuration

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/internal/blackbox"
	"github.com/igoogolx/itun2socks/internal/oscompat"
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
		err := write(defaultConfigContent)
		if err != nil {
			return nil, err
		}
		createdDefault = true
		log.Infoln("%s", log.FormatLog(log.ConfigurationPrefix, "created the default config file"))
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
