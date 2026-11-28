package luxwig

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const pinHashIterations = 4096

var (
	// ErrLocked is returned when an operation is blocked by the LuxWig tamper lock.
	ErrLocked = errors.New("luxwig is locked: valid X-LuxWig-Pin header required to disable or loosen policies")
	// ErrInvalidPIN is returned when a supplied admin PIN fails verification or is empty.
	ErrInvalidPIN = errors.New("invalid admin PIN")
)

// TamperState persists the salted SHA-256 PIN digest and lock flag in luxwig.json.
type TamperState struct {
	Locked  bool   `json:"locked"`
	PinSalt string `json:"pinSalt,omitempty"`
	PinHash string `json:"pinHash,omitempty"`
}

func generateSaltHex() (string, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(salt[:]), nil
}

// hashPIN computes an iterated salted SHA-256 digest of pin.
func hashPIN(pin, saltHex string) string {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		salt = []byte(saltHex)
	}
	sum := sha256.Sum256(append(append([]byte(nil), salt...), []byte(":"+pin)...))
	buf := make([]byte, len(salt)+len(sum))
	for i := 1; i < pinHashIterations; i++ {
		copy(buf, salt)
		copy(buf[len(salt):], sum[:])
		sum = sha256.Sum256(buf)
	}
	return hex.EncodeToString(sum[:])
}

func verifyPINHash(pin, saltHex, expectedHashHex string) bool {
	if pin == "" || saltHex == "" || expectedHashHex == "" {
		return false
	}
	got, err1 := hex.DecodeString(hashPIN(pin, saltHex))
	want, err2 := hex.DecodeString(expectedHashHex)
	if err1 != nil || err2 != nil || len(got) == 0 || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// CheckTamperViolation returns ErrLocked if applying next over cur while locked
// would disable LuxWig or loosen any active policy, policy sync, or audit guard.
func CheckTamperViolation(cur, next Config) error {
	// 1. Disabling LuxWig while locked is always rejected.
	if cur.Enabled && !next.Enabled {
		return fmt.Errorf("%w: cannot disable luxwig", ErrLocked)
	}

	// 2. Every currently enabled Tenant HeaderRule must remain enabled and at least as strict.
	nextTenantByID := make(map[string]HeaderRule, len(next.TenantRules))
	for _, r := range next.TenantRules {
		if r.ID != "" {
			nextTenantByID[r.ID] = r
		}
	}
	for _, curRule := range cur.TenantRules {
		if !curRule.Enabled {
			continue
		}
		nr, ok := findMatchingTenantRule(curRule, nextTenantByID, next.TenantRules)
		if !ok || !nr.Enabled {
			return fmt.Errorf("%w: cannot remove or disable tenant rule %q", ErrLocked, curRule.ID)
		}
		if curRule.ForceSafeSearch && !nr.ForceSafeSearch {
			return fmt.Errorf("%w: cannot disable ForceSafeSearch on tenant rule %q", ErrLocked, curRule.ID)
		}
		if !stringSliceContainsAllNormalized(nr.HostSuffixes, curRule.HostSuffixes, normalizeHostSuffix) {
			return fmt.Errorf("%w: cannot remove host suffixes from tenant rule %q", ErrLocked, curRule.ID)
		}
		for k, v := range curRule.AddHeaders {
			if nv, exists := nr.AddHeaders[k]; !exists || nv != v {
				return fmt.Errorf("%w: cannot remove or modify header %q on tenant rule %q", ErrLocked, k, curRule.ID)
			}
		}
	}

	// 3. Every currently enabled DLPRule must remain enabled and at least as strict.
	nextDLPByID := make(map[string]DLPRule, len(next.DLPRules))
	for _, r := range next.DLPRules {
		if r.ID != "" {
			nextDLPByID[r.ID] = r
		}
	}
	for _, curRule := range cur.DLPRules {
		if !curRule.Enabled {
			continue
		}
		nr, ok := findMatchingDLPRule(curRule, nextDLPByID, next.DLPRules)
		if !ok || !nr.Enabled {
			return fmt.Errorf("%w: cannot remove or disable DLP rule %q", ErrLocked, curRule.ID)
		}
		if dlpActionRank(nr.Action) < dlpActionRank(curRule.Action) {
			return fmt.Errorf("%w: cannot downgrade DLP rule %q action from %q to %q", ErrLocked, curRule.ID, curRule.Action, nr.Action)
		}
		// Narrowing a global rule (empty host suffixes) to specific hosts loosens coverage.
		if len(curRule.HostSuffixes) == 0 && len(nr.HostSuffixes) > 0 {
			return fmt.Errorf("%w: cannot narrow global host scope on DLP rule %q", ErrLocked, curRule.ID)
		}
		if len(curRule.HostSuffixes) > 0 && len(nr.HostSuffixes) > 0 {
			if !stringSliceContainsAllNormalized(nr.HostSuffixes, curRule.HostSuffixes, normalizeHostSuffix) {
				return fmt.Errorf("%w: cannot remove host suffixes from DLP rule %q", ErrLocked, curRule.ID)
			}
		}
		if len(curRule.Directions) == 0 && len(nr.Directions) > 0 {
			return fmt.Errorf("%w: cannot narrow directions on DLP rule %q", ErrLocked, curRule.ID)
		}
		if len(curRule.Directions) > 0 && len(nr.Directions) > 0 {
			if !stringSliceContainsAllNormalized(nr.Directions, curRule.Directions, normalizeLowerTrim) {
				return fmt.Errorf("%w: cannot remove directions from DLP rule %q", ErrLocked, curRule.ID)
			}
		}
		if !stringSliceContainsAllNormalized(nr.Patterns, curRule.Patterns, strings.TrimSpace) {
			return fmt.Errorf("%w: cannot remove patterns from DLP rule %q", ErrLocked, curRule.ID)
		}
		if !stringSliceContainsAllNormalized(nr.BlockedExtensions, curRule.BlockedExtensions, normalizeExt) {
			return fmt.Errorf("%w: cannot remove blocked extensions from DLP rule %q", ErrLocked, curRule.ID)
		}
	}

	// 4. Cannot weaken or strip remote policy sync or central audit shipping.
	if cur.PolicySync.URL != "" && next.PolicySync.URL != cur.PolicySync.URL {
		return fmt.Errorf("%w: cannot change or clear policySync.url", ErrLocked)
	}
	if cur.PolicySync.RequireSignature && !next.PolicySync.RequireSignature {
		return fmt.Errorf("%w: cannot disable policySync.requireSignature", ErrLocked)
	}
	if cur.Audit.AuditURL != "" && next.Audit.AuditURL != cur.Audit.AuditURL {
		return fmt.Errorf("%w: cannot change or clear audit.auditUrl", ErrLocked)
	}

	return nil
}

func dlpActionRank(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "block":
		return 3
	case "redact":
		return 2
	default:
		return 1
	}
}

func findMatchingTenantRule(target HeaderRule, byID map[string]HeaderRule, list []HeaderRule) (HeaderRule, bool) {
	if target.ID != "" {
		r, ok := byID[target.ID]
		return r, ok
	}
	for _, r := range list {
		if r.ID == "" && stringSliceContainsAllNormalized(r.HostSuffixes, target.HostSuffixes, normalizeHostSuffix) {
			return r, true
		}
	}
	return HeaderRule{}, false
}

func findMatchingDLPRule(target DLPRule, byID map[string]DLPRule, list []DLPRule) (DLPRule, bool) {
	if target.ID != "" {
		r, ok := byID[target.ID]
		return r, ok
	}
	for _, r := range list {
		if r.ID == "" && r.Name == target.Name {
			return r, true
		}
	}
	return DLPRule{}, false
}

func normalizeLowerTrim(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func normalizeExt(s string) string {
	n := strings.ToLower(strings.TrimSpace(s))
	if n != "" && !strings.HasPrefix(n, ".") {
		n = "." + n
	}
	return n
}

func stringSliceContainsAllNormalized(haystack, needles []string, norm func(string) string) bool {
	if len(needles) == 0 {
		return true
	}
	set := make(map[string]struct{}, len(haystack))
	for _, item := range haystack {
		if n := norm(item); n != "" {
			set[n] = struct{}{}
		}
	}
	for _, want := range needles {
		n := norm(want)
		if n == "" {
			continue
		}
		if _, ok := set[n]; !ok {
			return false
		}
	}
	return true
}
