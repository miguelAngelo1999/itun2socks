package luxwig

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/igoogolx/itun2socks/internal/policy"
)

const (
	maxPolicyBundleBytes = 4 << 20 // 4 MB safety limit for remote policy bundles
	policySigHeader      = "X-LuxWig-Sig"
)

var (
	// ErrInvalidSignature is returned when a remote policy bundle fails HMAC-SHA256 verification.
	ErrInvalidSignature = errors.New("invalid policy signature")
	// ErrPolicySyncNotConfigured is returned when SyncNow is called without a policySync.url.
	ErrPolicySyncNotConfigured = errors.New("policy sync URL is not configured")
)

// PolicySyncConfig configures periodic and on-demand signed remote policy pull.
type PolicySyncConfig struct {
	URL              string `json:"url"`
	IntervalSec      int    `json:"intervalSec"`
	HMACSecret       string `json:"hmacSecret,omitempty"`
	RequireSignature bool   `json:"requireSignature"`
}

// PolicyBundle is the JSON payload served by a LuxWig central policy server.
type PolicyBundle struct {
	Version     string       `json:"version,omitempty"`
	TenantRules []HeaderRule `json:"tenantRules"`
	DLPRules    []DLPRule    `json:"dlpRules"`
	Locked      *bool        `json:"locked,omitempty"`
	AuditConfig *AuditConfig `json:"auditConfig,omitempty"`
}

// PolicySyncResult summarizes a SyncNow execution.
type PolicySyncResult struct {
	Synced          bool   `json:"synced"`
	NotModified     bool   `json:"notModified"`
	ETag            string `json:"etag,omitempty"`
	TenantRuleCount int    `json:"tenantRuleCount"`
	DLPRuleCount    int    `json:"dlpRuleCount"`
	Timestamp       string `json:"timestamp"`
}

// SignPolicyPayload returns the lowercase hex HMAC-SHA256 signature of body using secret.
func SignPolicyPayload(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyPolicySignature verifies sigHeader (hex HMAC-SHA256, optional "sha256=" prefix)
// against body and secret using constant-time comparison.
func VerifyPolicySignature(body []byte, sigHeader, secret string) bool {
	if secret == "" {
		return false
	}
	sig := strings.TrimSpace(sigHeader)
	if sig == "" {
		return false
	}
	if strings.HasPrefix(strings.ToLower(sig), "sha256=") {
		sig = strings.TrimSpace(sig[7:])
	}
	got, err := hex.DecodeString(sig)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := mac.Sum(nil)
	return subtle.ConstantTimeCompare(got, expected) == 1
}

// SyncNow fetches, verifies, caches, and applies the remote policy bundle immediately.
func (e *Engine) SyncNow(ctx context.Context) (*PolicySyncResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	e.mu.RLock()
	psCfg := e.cfg.PolicySync
	etag := e.lastPolicyETag
	client := e.httpClient
	e.mu.RUnlock()

	if strings.TrimSpace(psCfg.URL) == "" {
		return nil, ErrPolicySyncNotConfigured
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, psCfg.URL, nil)
	if err != nil {
		e.recordPolicySyncFailure(psCfg.URL, err)
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := client.Do(req)
	if err != nil {
		e.recordPolicySyncFailure(psCfg.URL, err)
		return nil, err
	}
	defer resp.Body.Close()

	nowStr := time.Now().UTC().Format(time.RFC3339)

	if resp.StatusCode == http.StatusNotModified {
		e.mu.Lock()
		e.lastPolicySync = nowStr
		e.lastPolicyError = ""
		tCount := len(e.cfg.TenantRules)
		dCount := len(e.cfg.DLPRules)
		e.mu.Unlock()

		e.RecordAudit(AuditEvent{
			Kind:   "policy_sync",
			URL:    psCfg.URL,
			Action: "not_modified",
			Detail: "remote policy unchanged (304)",
		})
		return &PolicySyncResult{
			Synced:          true,
			NotModified:     true,
			ETag:            etag,
			TenantRuleCount: tCount,
			DLPRuleCount:    dCount,
			Timestamp:       nowStr,
		}, nil
	}

	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("policy server returned HTTP %d", resp.StatusCode)
		e.recordPolicySyncFailure(psCfg.URL, err)
		return nil, err
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBundleBytes+1))
	if err != nil {
		e.recordPolicySyncFailure(psCfg.URL, err)
		return nil, err
	}
	if len(rawBody) > maxPolicyBundleBytes {
		err := fmt.Errorf("policy bundle exceeds %d byte limit", maxPolicyBundleBytes)
		e.recordPolicySyncFailure(psCfg.URL, err)
		return nil, err
	}

	sigHeader := strings.TrimSpace(resp.Header.Get(policySigHeader))
	if psCfg.RequireSignature {
		if psCfg.HMACSecret == "" {
			err := fmt.Errorf("%w: requireSignature enabled without hmacSecret", ErrInvalidSignature)
			e.recordPolicySyncFailure(psCfg.URL, err)
			return nil, err
		}
		if !VerifyPolicySignature(rawBody, sigHeader, psCfg.HMACSecret) {
			e.recordPolicySyncFailure(psCfg.URL, ErrInvalidSignature)
			return nil, ErrInvalidSignature
		}
	} else if sigHeader != "" && psCfg.HMACSecret != "" {
		if !VerifyPolicySignature(rawBody, sigHeader, psCfg.HMACSecret) {
			e.recordPolicySyncFailure(psCfg.URL, ErrInvalidSignature)
			return nil, ErrInvalidSignature
		}
	}

	bundle, err := parseAndValidatePolicyBundle(rawBody)
	if err != nil {
		e.recordPolicySyncFailure(psCfg.URL, err)
		return nil, err
	}

	newETag := strings.TrimSpace(resp.Header.Get("ETag"))
	if err := e.applyPolicyBundle(bundle, newETag, nowStr); err != nil {
		e.recordPolicySyncFailure(psCfg.URL, err)
		return nil, err
	}

	// Cache last-known-good bundle on disk for offline resilience.
	if cachePath := e.policyCachePath(); cachePath != "" {
		_ = writePolicyCacheFile(cachePath, rawBody)
	}

	e.RecordAudit(AuditEvent{
		Kind:   "policy_sync",
		URL:    psCfg.URL,
		Action: "applied",
		Detail: fmt.Sprintf("tenantRules=%d dlpRules=%d version=%s", len(bundle.TenantRules), len(bundle.DLPRules), bundle.Version),
	})

	return &PolicySyncResult{
		Synced:          true,
		NotModified:     false,
		ETag:            newETag,
		TenantRuleCount: len(bundle.TenantRules),
		DLPRuleCount:    len(bundle.DLPRules),
		Timestamp:       nowStr,
	}, nil
}

func parseAndValidatePolicyBundle(raw []byte) (PolicyBundle, error) {
	var bundle PolicyBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return PolicyBundle{}, fmt.Errorf("invalid policy bundle JSON: %w", err)
	}
	if bundle.TenantRules == nil {
		bundle.TenantRules = []HeaderRule{}
	}
	if bundle.DLPRules == nil {
		bundle.DLPRules = []DLPRule{}
	}
	if _, err := compileDLPRules(bundle.DLPRules); err != nil {
		return PolicyBundle{}, err
	}
	return bundle, nil
}

func (e *Engine) applyPolicyBundle(bundle PolicyBundle, etag, syncTime string) error {
	compiled, err := compileDLPRules(bundle.DLPRules)
	if err != nil {
		return err
	}

	e.mu.Lock()
	e.cfg.TenantRules = append([]HeaderRule(nil), bundle.TenantRules...)
	e.cfg.DLPRules = append([]DLPRule(nil), bundle.DLPRules...)
	e.compiledDLP = compiled
	if bundle.Locked != nil {
		e.cfg.Tamper.Locked = *bundle.Locked
		e.locked.Store(*bundle.Locked)
	}
	auditUpdated := false
	if bundle.AuditConfig != nil {
		merged := *bundle.AuditConfig
		if merged.BearerToken == "" {
			merged.BearerToken = e.cfg.Audit.BearerToken
		}
		if merged.HMACSecret == "" {
			merged.HMACSecret = e.cfg.Audit.HMACSecret
		}
		e.cfg.Audit = merged
		auditUpdated = true
	}
	if etag != "" {
		e.lastPolicyETag = etag
	}
	if syncTime != "" {
		e.lastPolicySync = syncTime
	}
	e.lastPolicyError = ""
	cfgSnapshot := cloneConfig(e.cfg)
	cfgPath := e.configPathLocked()
	e.mu.Unlock()

	if auditUpdated {
		e.audit.UpdateConfig(cfgSnapshot.Audit)
		e.reconcileWorkers()
	}
	if cfgPath != "" {
		_ = saveConfigFile(cfgPath, cfgSnapshot)
	}
	return nil
}

func (e *Engine) loadCachedPolicyFromDisk() bool {
	cachePath := e.policyCachePath()
	if cachePath == "" {
		return false
	}
	raw, err := os.ReadFile(cachePath)
	if err != nil || len(raw) == 0 {
		return false
	}
	bundle, err := parseAndValidatePolicyBundle(raw)
	if err != nil {
		return false
	}
	if err := e.applyPolicyBundle(bundle, "", ""); err != nil {
		return false
	}
	return true
}

func (e *Engine) recordPolicySyncFailure(syncURL string, err error) {
	e.mu.Lock()
	e.lastPolicyError = err.Error()
	e.mu.Unlock()

	e.RecordAudit(AuditEvent{
		Kind:   "policy_sync",
		URL:    syncURL,
		Action: "error",
		Detail: err.Error(),
	})
}

func writePolicyCacheFile(path string, raw []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		policy.ChownToSudoUser(dir)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		if err2 := os.WriteFile(path, raw, 0600); err2 != nil {
			return err2
		}
	}
	policy.ChownToSudoUser(path)
	return nil
}
