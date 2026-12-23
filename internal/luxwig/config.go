package luxwig

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/igoogolx/itun2socks/internal/policy"
)

const (
	// ConfigFileName stores LuxWig state isolated from normal users' config.json.
	ConfigFileName = "luxwig.json"
	// PolicyCacheFileName stores the last-known-good remote policy bundle for offline resilience.
	PolicyCacheFileName = "luxwig_policy_cache.json"
	// EnvEnableKey is the easter-egg environment variable that auto-enables LuxWig when set to "1".
	EnvEnableKey = "LUXWIG"
)

// ErrInvalidConfig is returned when a LuxWig configuration fails validation.
var ErrInvalidConfig = errors.New("invalid luxwig configuration")

// Config is the complete persisted LuxWig configuration stored in luxwig.json.
type Config struct {
	Enabled     bool             `json:"enabled"`
	TenantRules []HeaderRule     `json:"tenantRules"`
	DLPRules    []DLPRule        `json:"dlpRules"`
	PolicySync  PolicySyncConfig `json:"policySync"`
	Audit       AuditConfig      `json:"audit"`
	Tamper      TamperState      `json:"tamper"`
}

// ConfigUpdate is a partial or full update payload accepted by POST /luxwig/config.
type ConfigUpdate struct {
	Enabled     *bool             `json:"enabled,omitempty"`
	TenantRules *[]HeaderRule     `json:"tenantRules,omitempty"`
	DLPRules    *[]DLPRule        `json:"dlpRules,omitempty"`
	PolicySync  *PolicySyncConfig `json:"policySync,omitempty"`
	Audit       *AuditConfig      `json:"audit,omitempty"`
}

// PublicPolicySyncConfig is the secret-redacted view of PolicySyncConfig returned by GET /luxwig/config.
type PublicPolicySyncConfig struct {
	URL              string `json:"url"`
	IntervalSec      int    `json:"intervalSec"`
	RequireSignature bool   `json:"requireSignature"`
	HasHMACSecret    bool   `json:"hasHmacSecret"`
}

// PublicAuditConfig is the secret-redacted view of AuditConfig returned by GET /luxwig/config.
type PublicAuditConfig struct {
	AuditURL         string `json:"auditUrl"`
	BatchSize        int    `json:"batchSize"`
	FlushIntervalSec int    `json:"flushIntervalSec"`
	RingSize         int    `json:"ringSize"`
	HasBearerToken   bool   `json:"hasBearerToken"`
	HasHMACSecret    bool   `json:"hasHmacSecret"`
}

// PublicConfig is the secret-redacted view returned by GET /luxwig/config.
type PublicConfig struct {
	Enabled     bool                   `json:"enabled"`
	Locked      bool                   `json:"locked"`
	HasPin      bool                   `json:"hasPin"`
	TenantRules []HeaderRule           `json:"tenantRules"`
	DLPRules    []DLPRule              `json:"dlpRules"`
	PolicySync  PublicPolicySyncConfig `json:"policySync"`
	Audit       PublicAuditConfig      `json:"audit"`
}

// StatusSnapshot is the safe runtime summary returned by GET /luxwig/status.
type StatusSnapshot struct {
	Enabled         bool   `json:"enabled"`
	Locked          bool   `json:"locked"`
	HasPin          bool   `json:"hasPin"`
	TenantRuleCount int    `json:"tenantRuleCount"`
	DLPRuleCount    int    `json:"dlpRuleCount"`
	LastPolicySync  string `json:"lastPolicySync,omitempty"`
	LastPolicyError string `json:"lastPolicyError,omitempty"`
	AuditBuffered   int    `json:"auditBuffered"`
	AuditSent       int64  `json:"auditSent"`
}

// DefaultConfig returns a clean disabled-by-default LuxWig configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:     false,
		TenantRules: []HeaderRule{},
		DLPRules:    []DLPRule{},
		Audit: AuditConfig{
			BatchSize:        DefaultAuditBatchSize,
			FlushIntervalSec: DefaultAuditFlushSec,
			RingSize:         DefaultAuditRingSize,
		},
	}
}

func cloneConfig(cfg Config) Config {
	cp := cfg
	cp.TenantRules = make([]HeaderRule, len(cfg.TenantRules))
	for i, r := range cfg.TenantRules {
		cpRule := r
		if r.HostSuffixes != nil {
			cpRule.HostSuffixes = append([]string(nil), r.HostSuffixes...)
		}
		if r.AddHeaders != nil {
			cpRule.AddHeaders = make(map[string]string, len(r.AddHeaders))
			for k, v := range r.AddHeaders {
				cpRule.AddHeaders[k] = v
			}
		}
		cp.TenantRules[i] = cpRule
	}
	cp.DLPRules = make([]DLPRule, len(cfg.DLPRules))
	for i, r := range cfg.DLPRules {
		cpRule := r
		if r.Directions != nil {
			cpRule.Directions = append([]string(nil), r.Directions...)
		}
		if r.HostSuffixes != nil {
			cpRule.HostSuffixes = append([]string(nil), r.HostSuffixes...)
		}
		if r.ContentTypes != nil {
			cpRule.ContentTypes = append([]string(nil), r.ContentTypes...)
		}
		if r.BlockedExtensions != nil {
			cpRule.BlockedExtensions = append([]string(nil), r.BlockedExtensions...)
		}
		if r.Patterns != nil {
			cpRule.Patterns = append([]string(nil), r.Patterns...)
		}
		cp.DLPRules[i] = cpRule
	}
	return cp
}

// ValidateConfig checks rule actions, directions, and regex patterns.
func ValidateConfig(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("%w: nil config", ErrInvalidConfig)
	}
	for i, rule := range cfg.DLPRules {
		action := strings.ToLower(strings.TrimSpace(rule.Action))
		if action != "" && action != "block" && action != "redact" && action != "audit" {
			return fmt.Errorf("%w: dlp rule %d (%s) has invalid action %q", ErrInvalidConfig, i, rule.ID, rule.Action)
		}
		for _, dir := range rule.Directions {
			d := strings.ToLower(strings.TrimSpace(dir))
			if d != "request" && d != "response" && d != "ws_client" && d != "ws_server" {
				return fmt.Errorf("%w: dlp rule %d (%s) has invalid direction %q", ErrInvalidConfig, i, rule.ID, dir)
			}
		}
		for _, pat := range rule.Patterns {
			if strings.TrimSpace(pat) == "" {
				continue
			}
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("%w: dlp rule %d (%s) invalid regex %q: %v", ErrInvalidConfig, i, rule.ID, pat, err)
			}
		}
	}
	return nil
}

func loadConfigFile(path string) (Config, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultConfig(), false, nil
		}
		return DefaultConfig(), false, err
	}
	cfg := DefaultConfig()
	if len(strings.TrimSpace(string(data))) == 0 {
		return cfg, true, nil
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return DefaultConfig(), true, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.TenantRules == nil {
		cfg.TenantRules = []HeaderRule{}
	}
	if cfg.DLPRules == nil {
		cfg.DLPRules = []DLPRule{}
	}
	return cfg, true, nil
}

func saveConfigFile(path string, cfg Config) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		policy.ChownToSudoUser(dir)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		if err2 := os.WriteFile(path, data, 0600); err2 != nil {
			return err2
		}
	}
	policy.ChownToSudoUser(path)
	return nil
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h
}

func normalizeHostSuffix(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	return s
}

func matchHostSuffix(host, suffix string) bool {
	h := normalizeHost(host)
	s := normalizeHostSuffix(suffix)
	if h == "" || s == "" {
		return false
	}
	if s == "*" {
		return true
	}
	return h == s || strings.HasSuffix(h, "."+s)
}

func hostMatchesAnySuffix(host string, suffixes []string, emptyMatchesAll bool) bool {
	if len(suffixes) == 0 {
		return emptyMatchesAll
	}
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, s := range suffixes {
		if matchHostSuffix(h, s) {
			return true
		}
	}
	return false
}
