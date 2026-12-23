package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
)

const (
	// PolicyVersion is the schema version expected in policy.json.
	PolicyVersion = 1
)

// Policy defines machine-wide administrator policy stored in policy.json.
// When policy.json does not exist, Managed is false and backwards-compatible
// defaults apply.
type Policy struct {
	Version               int    `json:"version"`
	PromptCredsOnLogin    string `json:"promptCredsOnLogin"`
	PromptAdmins          bool   `json:"promptAdmins"`
	RestrictStandardUsers bool   `json:"restrictStandardUsers"`
	ClearCredsOnLogoff    bool   `json:"clearCredsOnLogoff"`
	AllowProxySwitching   bool   `json:"allowProxySwitching"`
	LockQuit              bool   `json:"lockQuit"`
	DefaultMode           string `json:"defaultMode"`
}

// Status reports the effective machine policy status for the current desktop session.
type Status struct {
	Managed      bool   `json:"managed"`
	IsAdmin      bool   `json:"isAdmin"`
	IsRestricted bool   `json:"isRestricted"`
	SeedPresent  bool   `json:"seedPresent"`
	OSSessionID  string `json:"osSessionId"`
	Policy       Policy `json:"policy"`
}

var (
	pathMu                 sync.RWMutex
	policyPathOverride     string
	seedConfigPathOverride string

	targetSIDMu   sync.RWMutex
	targetUserSID string

	adminCheckMu       sync.RWMutex
	adminCheckOverride func(userSID string) bool

	osSessionIDMu       sync.RWMutex
	osSessionIDOverride func(userSID string) string
)

// DefaultPolicy returns the backwards-compatible default policy used when no
// machine policy.json is present.
func DefaultPolicy() Policy {
	return Policy{
		Version:             PolicyVersion,
		PromptAdmins:        true,
		AllowProxySwitching: true,
	}
}

// failSafePolicy returns a defensive policy when policy.json exists on disk
// but cannot be read or parsed. Standard users fail closed while admins remain
// unrestricted.
func failSafePolicy() Policy {
	return Policy{
		Version:               PolicyVersion,
		PromptCredsOnLogin:    "login",
		PromptAdmins:          false,
		RestrictStandardUsers: true,
		ClearCredsOnLogoff:    true,
		AllowProxySwitching:   false,
		LockQuit:              false,
		DefaultMode:           "",
	}
}

// SetPolicyPath overrides the policy.json path (primarily for unit tests).
// Pass "" to restore the platform default.
func SetPolicyPath(path string) {
	pathMu.Lock()
	defer pathMu.Unlock()
	policyPathOverride = path
}

// SetSeedConfigPath overrides the seed_config.json path (primarily for unit tests).
// Pass "" to restore the platform default.
func SetSeedConfigPath(path string) {
	pathMu.Lock()
	defer pathMu.Unlock()
	seedConfigPathOverride = path
}

// PolicyPath returns the effective path to machine policy.json.
func PolicyPath() string {
	pathMu.RLock()
	override := policyPathOverride
	pathMu.RUnlock()
	if override != "" {
		return override
	}
	return defaultPolicyPath()
}

// SeedConfigPath returns the effective path to machine seed_config.json.
func SeedConfigPath() string {
	pathMu.RLock()
	override := seedConfigPathOverride
	pathMu.RUnlock()
	if override != "" {
		return override
	}
	return defaultSeedConfigPath()
}

func defaultPolicyPath() string {
	switch runtime.GOOS {
	case "windows":
		return `C:\ProgramData\Lux\policy.json`
	case "darwin":
		return "/Library/Application Support/Lux/policy.json"
	default:
		return "/etc/lux/policy.json"
	}
}

func defaultSeedConfigPath() string {
	switch runtime.GOOS {
	case "windows":
		return `C:\ProgramData\Lux\seed_config.json`
	case "darwin":
		return "/Library/Application Support/Lux/seed_config.json"
	default:
		return "/etc/lux/seed_config.json"
	}
}

// SetTargetUserSID stores the desktop user SID supplied via -user_sid so admin
// detection evaluates the desktop account rather than LocalSystem.
func SetTargetUserSID(sid string) {
	targetSIDMu.Lock()
	defer targetSIDMu.Unlock()
	targetUserSID = strings.TrimSpace(sid)
}

// GetTargetUserSID returns the configured desktop user SID (may be empty).
func GetTargetUserSID() string {
	targetSIDMu.RLock()
	defer targetSIDMu.RUnlock()
	return targetUserSID
}

// SetAdminCheckOverride overrides desktop admin detection for tests and returns
// a restore function. Pass nil to clear the override.
func SetAdminCheckOverride(fn func(userSID string) bool) func() {
	adminCheckMu.Lock()
	prev := adminCheckOverride
	adminCheckOverride = fn
	adminCheckMu.Unlock()
	return func() {
		adminCheckMu.Lock()
		adminCheckOverride = prev
		adminCheckMu.Unlock()
	}
}

// IsDesktopUserAdmin reports whether the target desktop user (identified by
// userSID on Windows, or SUDO_USER/uid/console owner on macOS) holds local
// Administrator privileges.
func IsDesktopUserAdmin(userSID string) bool {
	adminCheckMu.RLock()
	override := adminCheckOverride
	adminCheckMu.RUnlock()
	if override != nil {
		return override(userSID)
	}
	return isDesktopUserAdmin(userSID)
}

// SetOSSessionIDOverride overrides OS login session ID detection for tests and
// returns a restore function. Pass nil to clear the override.
func SetOSSessionIDOverride(fn func(userSID string) string) func() {
	osSessionIDMu.Lock()
	prev := osSessionIDOverride
	osSessionIDOverride = fn
	osSessionIDMu.Unlock()
	return func() {
		osSessionIDMu.Lock()
		osSessionIDOverride = prev
		osSessionIDMu.Unlock()
	}
}

// CurrentOSSessionID returns an identifier for the active OS login session
// (empty string if unavailable).
func CurrentOSSessionID(userSID string) string {
	osSessionIDMu.RLock()
	override := osSessionIDOverride
	osSessionIDMu.RUnlock()
	if override != nil {
		return override(userSID)
	}
	return currentOSSessionID(userSID)
}

// NormalizePromptCredsOnLogin normalizes promptCredsOnLogin values to "",
// "off", "login", or "always". Invalid values normalize to "".
func NormalizePromptCredsOnLogin(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off", "login", "always":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return ""
	}
}

// NormalizeDefaultMode normalizes defaultMode values to "", "mixed", "tun",
// or "system". Invalid values normalize to "".
func NormalizeDefaultMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "mixed", "tun", "system":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return ""
	}
}

// Load reads and parses machine policy.json.
// If policy.json does not exist, it returns DefaultPolicy(), managed=false, nil.
// If policy.json exists but is unreadable or malformed, it logs a warning and
// fails safe by returning failSafePolicy(), managed=true, err.
func Load() (Policy, bool, error) {
	p := PolicyPath()
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultPolicy(), false, nil
		}
		logrus.Warnf("[policy] failed to read %s: %v (failing safe as managed/restricted)", p, err)
		return failSafePolicy(), true, err
	}

	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	pol := DefaultPolicy()
	if err := json.Unmarshal(data, &pol); err != nil {
		logrus.Warnf("[policy] malformed policy file %s: %v (failing safe as managed/restricted)", p, err)
		return failSafePolicy(), true, err
	}

	if pol.Version <= 0 {
		pol.Version = PolicyVersion
	}
	pol.PromptCredsOnLogin = NormalizePromptCredsOnLogin(pol.PromptCredsOnLogin)
	pol.DefaultMode = NormalizeDefaultMode(pol.DefaultMode)
	return pol, true, nil
}

// EffectivePromptCredsOnLoginForAccount returns the machine policy's
// promptCredsOnLogin when managed, non-empty, and applicable to the account
// (standard user, or admin when promptAdmins is true); otherwise it returns
// the normalized user setting.
func EffectivePromptCredsOnLoginForAccount(userMode string, isAdmin bool) string {
	pol, managed, _ := Load()
	if managed && pol.PromptCredsOnLogin != "" && (!isAdmin || pol.PromptAdmins) {
		return pol.PromptCredsOnLogin
	}
	return NormalizePromptCredsOnLogin(userMode)
}

// EffectivePromptCredsOnLogin returns the effective promptCredsOnLogin mode
// for the configured desktop user account.
func EffectivePromptCredsOnLogin(userMode string) string {
	return EffectivePromptCredsOnLoginForAccount(userMode, IsDesktopUserAdmin(GetTargetUserSID()))
}

// ShouldClearCredsOnLogoffForAccount reports whether machine policy requires
// clearing saved proxy credentials on logoff/exit for the given account.
func ShouldClearCredsOnLogoffForAccount(pol Policy, managed bool, isAdmin bool) bool {
	return managed && pol.ClearCredsOnLogoff && (!isAdmin || pol.PromptAdmins)
}

// CurrentStatus computes the effective policy status for the current session.
func CurrentStatus() Status {
	pol, managed, _ := Load()
	sid := GetTargetUserSID()
	isAdmin := IsDesktopUserAdmin(sid)
	seedPresent := false
	if info, err := os.Stat(SeedConfigPath()); err == nil && !info.IsDir() {
		seedPresent = true
	}
	return Status{
		Managed:      managed,
		IsAdmin:      isAdmin,
		IsRestricted: managed && pol.RestrictStandardUsers && !isAdmin,
		SeedPresent:  seedPresent,
		OSSessionID:  CurrentOSSessionID(sid),
		Policy:       pol,
	}
}

// IsRestrictedSession reports whether the current session is restricted by
// machine policy (managed && restrictStandardUsers && !isAdmin).
func IsRestrictedSession() bool {
	return CurrentStatus().IsRestricted
}
